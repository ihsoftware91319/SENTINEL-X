"""Application factory."""

import asyncio
import base64
import contextlib
import hashlib
import logging
import re
from collections.abc import AsyncIterator
from pathlib import Path, PurePath

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, Response
from sentinel_core import private
from sqlalchemy import func, select
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, errors
from .api import (
    actions,
    agent,
    analyst,
    auth,
    devices,
    events,
    incidents,
    intel,
    leaks,
    network,
    overview,
    system,
    timeline,
    vault,
)
from .config import Settings
from .db import Database, sqlite_file
from .errors import ApiError
from .middleware import BodyLimit, SecurityHeaders
from .models import User
from .security import ServerKey
from .services import maintenance
from .state import AppState

log = logging.getLogger("sentinel")

API_CSP = "default-src 'none'; frame-ancestors 'none'"
_INLINE_SCRIPT = re.compile(rb"<script(?![^>]*\ssrc=)[^>]*>(.*?)</script>", re.S)


def find_dashboard(settings: Settings) -> Path | None:
    path = settings.dashboard_dir or Path(__file__).parents[2] / "dashboard" / "out"
    return path.resolve() if (path / "index.html").is_file() else None


class Dashboard:
    """Serves the exported dashboard with a CSP that allows only its own inline scripts."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.files = {self._url(p.relative_to(root)): p for p in root.rglob("*") if p.is_file()}
        self._csp = {url: self._policy(p) for url, p in self.files.items() if p.suffix == ".html"}

    @staticmethod
    def _url(file: PurePath) -> str:
        """Next.js asks for "__next.a.b.txt", but its export on Windows writes "__next.a/b.txt"."""
        head, marker, tail = ("/" + file.as_posix()).partition("/__next.")
        return head + marker + tail.replace("/", ".")

    @staticmethod
    def _policy(page: Path) -> str:
        hashes = {
            "'sha256-" + base64.b64encode(hashlib.sha256(body).digest()).decode() + "'"
            for body in _INLINE_SCRIPT.findall(page.read_bytes())
        }
        return "; ".join(
            [
                "default-src 'self'",
                "script-src " + " ".join(["'self'", *sorted(hashes)]),
                # Chart and motion libraries position elements with inline styles.
                "style-src 'self' 'unsafe-inline'",
                "img-src 'self' data:",
                # A security report is one file, so it brings its fonts along.
                "font-src 'self' data:",
                "object-src 'none'",
                "base-uri 'none'",
                "form-action 'self'",
                "frame-ancestors 'none'",
            ]
        )

    def resolve(self, path: str) -> str:
        """Map a URL to a known file. Lookup only: request paths never touch the filesystem."""
        clean = path.rstrip("/")
        for candidate in (path, f"{clean}.html", f"{clean}/index.html"):
            if candidate in self.files:
                return candidate
        return "/404.html"

    def csp(self, path: str) -> str:
        return self._csp.get(self.resolve(path), "default-src 'self'; frame-ancestors 'none'")

    def response(self, path: str) -> Response:
        name = self.resolve(path)
        if name not in self.files:
            return Response("Not found", 404)
        immutable = name.startswith("/_next/static/")
        return FileResponse(
            self.files[name],
            status_code=404 if name == "/404.html" else 200,
            headers={
                "Cache-Control": "public, max-age=31536000, immutable" if immutable else "no-cache"
            },
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    settings.ensure_data_dir()
    key = ServerKey.load_or_create(settings.data_dir / "server.key")
    if (file := sqlite_file(settings.db_url)) and file.exists():
        try:
            if private.encrypt(file, key.database):
                log.info("the database is encrypted from now on")
        except (private.dbapi2.Error, OSError) as exc:
            # Better readable than not running. Diagnostics says so, and the next start tries again.
            log.error("the database could not be encrypted: %s", type(exc).__name__)
    db = Database(settings.db_url, key.database)
    db.migrate()
    state = AppState(settings, db, key)
    with db.read() as session:
        if session.scalar(select(func.count()).select_from(User)):
            state.setup_token = None

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        state.hub.start()
        state.analyst.start(state)
        tasks = [
            asyncio.create_task(maintenance.run_forever(state)),
            asyncio.create_task(maintenance.look_up_forever(state)),
            asyncio.create_task(maintenance.lock_vault_forever(state)),
        ]
        if state.setup_token:
            # Printed, not logged, so it does not end up in a log file.
            print(f"\n  First run. Setup token: {state.setup_token}\n", flush=True)
        yield
        state.vault.lock()
        await state.analyst.close()
        for task in tasks:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        db.dispose()

    app = FastAPI(
        title="SENTINEL X API",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.sentinel = state
    errors.install(app)
    for module in (
        auth,
        devices,
        agent,
        events,
        incidents,
        intel,
        actions,
        analyst,
        timeline,
        network,
        leaks,
        vault,
        overview,
        system,
    ):
        app.include_router(module.router, prefix="/api/v1")

    root = find_dashboard(settings)
    dashboard = Dashboard(root) if root else None

    def csp_for(path: str) -> str:
        return dashboard.csp(path) if dashboard and not path.startswith("/api/") else API_CSP

    # HEAD as well: the dashboard router probes pages with it before prefetching them.
    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    def serve(request: Request, path: str) -> Response:
        if path == "api" or path.startswith("api/"):
            raise ApiError(404, "not_found", "No such endpoint.")
        if dashboard is None:
            raise ApiError(
                503, "dashboard_not_built", "The dashboard is not built. Run scripts/setup.sh."
            )
        return dashboard.response("/" + path if path else "/index.html")

    # Last added runs first: reject bad Host headers before anything reads the body.
    # Files for the vault are encrypted while they arrive, and counted there.
    app.add_middleware(
        BodyLimit, max_bytes=settings.max_body_bytes, streamed={("POST", "/api/v1/vault/files")}
    )
    app.add_middleware(SecurityHeaders, csp_for=csp_for, tls=settings.tls_enabled)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.host_names)
    return app

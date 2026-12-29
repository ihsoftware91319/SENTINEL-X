"""Objects shared by every request."""

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from importlib.resources import files
from typing import TYPE_CHECKING, Any

import httpx

from .config import Settings
from .db import Database
from .hub import Hub
from .security import ServerKey
from .services.analyst import Analyst
from .services.intel import Queue
from .services.online import Preview
from .services.ratelimit import RateLimiter
from .services.vault import Vault

if TYPE_CHECKING:
    from .phone import Door


def load_catalog() -> dict[str, Any]:
    return json.loads(files("sentinel_backend").joinpath("data/catalog.json").read_text("utf-8"))


@dataclass
class Job:
    """Work that repeats in the background, and how its last run went."""

    name: str
    problem: str | None = None


@dataclass
class AppState:
    settings: Settings
    db: Database
    key: ServerKey
    hub: Hub = field(default_factory=Hub)
    catalog: dict[str, Any] = field(default_factory=load_catalog)
    login_limit: RateLimiter = field(default_factory=lambda: RateLimiter(5, 300))
    login_ip_limit: RateLimiter = field(default_factory=lambda: RateLimiter(30, 300))
    enroll_limit: RateLimiter = field(default_factory=lambda: RateLimiter(10, 60))
    intel: Queue = field(default_factory=Queue)
    # Tests replace the network here. None means the real one.
    intel_transport: httpx.BaseTransport | None = None
    analyst: Analyst = field(default_factory=Analyst)
    analyst_limit: RateLimiter = field(default_factory=lambda: RateLimiter(20, 600))
    # Works for both kinds of client, like httpx.MockTransport.
    analyst_transport: Any = None
    online_transport: Any = None
    leaks_transport: httpx.BaseTransport | None = None
    leaks_limit: RateLimiter = field(default_factory=lambda: RateLimiter(30, 60))
    # For phones on the home network. None when it was not asked for.
    door: "Door | None" = None
    # Secrets shown to a user who has not typed a first code yet. In memory only.
    second_steps: dict[str, tuple[str, datetime]] = field(default_factory=dict)
    # What the owner is looking at before it is sent. In memory only.
    previews: dict[str, Preview] = field(default_factory=dict)
    # Held in memory and printed to the console. Proves the person claiming a fresh install
    # controls the machine it runs on. None once an owner exists.
    setup_token: str | None = field(default_factory=lambda: secrets.token_urlsafe(18))
    vault: Vault = field(init=False)
    jobs: dict[str, Job] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.vault = Vault(self.settings.data_dir / "vault")

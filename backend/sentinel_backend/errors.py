"""One error shape for every failure: {"error": {"code", "message"}}."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException


class ApiError(Exception):
    def __init__(
        self, status: int, code: str, message: str, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers


def too_many(wait: float) -> ApiError:
    seconds = int(wait) + 1
    return ApiError(
        429,
        "rate_limited",
        f"Too many attempts. Try again in {seconds} seconds.",
        {"Retry-After": str(seconds)},
    )


def body(code: str, message: str) -> dict[str, dict[str, str]]:
    return {"error": {"code": code, "message": message}}


def install(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(body(exc.code, exc.message), exc.status, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Echo which field failed, never its value: it may be a password.
        first = exc.errors()[0]
        field = ".".join(str(p) for p in first["loc"][1:])
        return JSONResponse(body("invalid_request", f"{field}: {first['msg']}".lstrip(": ")), 422)

    @app.exception_handler(HTTPException)
    async def _http(_: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(body("http_error", str(exc.detail)), exc.status_code, exc.headers)

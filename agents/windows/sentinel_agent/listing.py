"""What every collector returns."""

from dataclasses import dataclass, field
from typing import Any

from .capabilities import is_elevated

Item = dict[str, Any]


@dataclass(frozen=True)
class Listing:
    items: list[Item]
    detail: str
    status: str = "AVAILABLE"
    # What this account was allowed to see. The backend never compares lists of different scope.
    scope: str = field(default_factory=lambda: "admin" if is_elevated() else "user")


def text(value: Any, limit: int = 500) -> str | None:
    """Trimmed, valid text, or None when the system gave nothing."""
    if value is None:
        return None
    clean = str(value).replace("\0", "").encode("utf-8", "replace").decode().strip()
    return clean[:limit] or None

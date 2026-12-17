"""Central authorization primitives.

No mode bypasses authentication. The unrestricted mode intentionally has no
command allowlist; the *scope* is a host- and principal-specific timed grant.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class Mode(str, Enum):
    OBSERVE = "observe"
    MANAGED = "managed"
    ADMIN = "admin"
    UNRESTRICTED = "unrestricted"


class Action(str, Enum):
    READ = "read"
    RECIPE = "recipe"
    ADMIN = "admin"
    SHELL = "shell"


MINIMUM_MODE = {
    Action.READ: Mode.OBSERVE,
    Action.RECIPE: Mode.MANAGED,
    Action.ADMIN: Mode.ADMIN,
    Action.SHELL: Mode.UNRESTRICTED,
}
_LEVEL = {mode: n for n, mode in enumerate(Mode)}


@dataclass(frozen=True, slots=True)
class Grant:
    principal: str
    host_id: str
    mode: Mode
    expires_at: datetime

    def __post_init__(self) -> None:
        if not self.principal.strip() or not self.host_id.strip():
            raise ValueError("Grant requires an explicit principal and host")
        if self.expires_at.tzinfo is None:
            raise ValueError("Expiry must be timezone aware")


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str


def authorize(
    grant: Grant | None,
    *,
    authenticated_principal: str | None,
    target_host: str,
    action: Action,
    now: datetime | None = None,
) -> Decision:
    """Return a nonsecret decision; callers must audit it and enforce it before I/O."""
    if not authenticated_principal:
        return Decision(False, "unauthenticated")
    if not target_host:
        return Decision(False, "target_missing")
    if grant is None:
        return Decision(False, "grant_missing")
    if grant.principal != authenticated_principal or grant.host_id != target_host:
        return Decision(False, "scope_mismatch")
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Clock must be timezone aware")
    if now >= grant.expires_at:
        return Decision(False, "grant_expired")
    if _LEVEL[grant.mode] < _LEVEL[MINIMUM_MODE[action]]:
        return Decision(False, "insufficient_mode")
    return Decision(True, "authorized")

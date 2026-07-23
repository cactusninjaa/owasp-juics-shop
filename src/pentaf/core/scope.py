"""Authorization gate.

The single most important safety control in PentAF: no tool runs against a host
that is not explicitly listed in scope.yaml. Testing an unauthorized host is
illegal, so this check is deliberately strict and fails closed.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..config import SETTINGS, Settings, Target


class ScopeError(PermissionError):
    """Raised when a target is not within the authorized scope."""


def _extract_host(target: str) -> str:
    """Accept a hostname, host:port, or full URL and return the bare host."""
    candidate = target.strip()
    if "://" in candidate:
        candidate = urlparse(candidate).hostname or candidate
    else:
        # strip an optional :port
        candidate = candidate.split("/", 1)[0].rsplit(":", 1)[0]
    return candidate.lower()


def resolve_target(name_or_host: str, settings: Settings | None = None) -> Target:
    """Return the authorized Target matching a name, host, alias, or URL.

    Raises ScopeError if nothing in scope matches (when enforcement is on).
    """
    settings = settings or SETTINGS
    host = _extract_host(name_or_host)

    for t in settings.targets:
        if name_or_host == t.name:
            return t
        if host in {h.lower() for h in t.all_hosts}:
            return t

    if settings.enforce_allowlist:
        allowed = ", ".join(t.name for t in settings.targets) or "<none>"
        raise ScopeError(
            f"Target {name_or_host!r} (host={host!r}) is NOT in the authorized scope. "
            f"Authorized targets: {allowed}. Refusing to run."
        )

    # Enforcement disabled: synthesize a best-effort target (engagements with signed authz only).
    return Target(name=host, host=host, port=80, base_url=f"http://{host}", kind="web")


def is_in_scope(name_or_host: str, settings: Settings | None = None) -> bool:
    try:
        resolve_target(name_or_host, settings)
        return True
    except ScopeError:
        return False

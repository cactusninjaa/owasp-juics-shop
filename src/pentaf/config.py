"""Configuration loading: scope allowlist + runtime settings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCOPE_FILE = Path(os.environ.get("PENTAF_SCOPE", ROOT / "scope.yaml"))
DATA_DIR = Path(os.environ.get("PENTAF_DATA", ROOT / "data"))
REPORT_DIR = Path(os.environ.get("PENTAF_REPORTS", ROOT / "reports"))
DB_URL = os.environ.get("PENTAF_DB", f"sqlite:///{DATA_DIR / 'pentaf.db'}")


@dataclass(frozen=True)
class Target:
    name: str
    host: str
    port: int
    base_url: str
    kind: str = "web"
    aliases: tuple[str, ...] = ()
    notes: str = ""

    @property
    def all_hosts(self) -> set[str]:
        return {self.host, *self.aliases}


@dataclass(frozen=True)
class Settings:
    enforce_allowlist: bool = True
    default_timeout: int = 900
    targets: tuple[Target, ...] = field(default_factory=tuple)

    def target_by_name(self, name: str) -> Target | None:
        return next((t for t in self.targets if t.name == name), None)


def load_settings(scope_file: Path | None = None) -> Settings:
    """Parse scope.yaml into a Settings object. Raises on malformed scope."""
    path = Path(scope_file or SCOPE_FILE)
    data = yaml.safe_load(path.read_text()) if path.exists() else {}
    raw_targets = data.get("targets", []) or []
    targets = tuple(
        Target(
            name=t["name"],
            host=t["host"],
            port=int(t.get("port", 80)),
            base_url=t.get("base_url", f"http://{t['host']}:{t.get('port', 80)}"),
            kind=t.get("kind", "web"),
            aliases=tuple(t.get("aliases", []) or []),
            notes=t.get("notes", ""),
        )
        for t in raw_targets
    )
    s = data.get("settings", {}) or {}
    return Settings(
        enforce_allowlist=bool(s.get("enforce_allowlist", True)),
        default_timeout=int(s.get("default_timeout", 900)),
        targets=targets,
    )


# Loaded once at import; call load_settings() again in tests with a custom file.
SETTINGS = load_settings()

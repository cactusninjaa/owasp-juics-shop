"""The scope gate is the safety-critical component — test it hardest."""

import pytest

from pentaf.config import Settings, Target
from pentaf.core.scope import ScopeError, is_in_scope, resolve_target

JUICE = Target(
    name="juice-shop",
    host="juice-shop",
    port=3000,
    base_url="http://juice-shop:3000",
    aliases=("localhost", "127.0.0.1"),
)
SETTINGS = Settings(enforce_allowlist=True, targets=(JUICE,))


def test_resolve_by_name():
    assert resolve_target("juice-shop", SETTINGS).name == "juice-shop"


def test_resolve_by_host():
    assert resolve_target("juice-shop", SETTINGS).port == 3000


def test_resolve_by_alias_and_url():
    assert resolve_target("http://localhost:3000/rest", SETTINGS).name == "juice-shop"
    assert resolve_target("127.0.0.1", SETTINGS).name == "juice-shop"


def test_off_scope_is_refused():
    with pytest.raises(ScopeError):
        resolve_target("example.com", SETTINGS)
    with pytest.raises(ScopeError):
        resolve_target("http://scanme.nmap.org/", SETTINGS)


def test_is_in_scope_helper():
    assert is_in_scope("juice-shop", SETTINGS) is True
    assert is_in_scope("8.8.8.8", SETTINGS) is False


def test_enforcement_disabled_synthesizes_target():
    permissive = Settings(enforce_allowlist=False, targets=(JUICE,))
    t = resolve_target("10.0.0.5", permissive)
    assert t.host == "10.0.0.5"

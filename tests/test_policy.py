"""Tests for scope enforcement and caching."""

from __future__ import annotations

from pathlib import Path

import pytest

from rankle_mcp.policy import Policy


@pytest.fixture
def policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Policy:
    """Create an isolated policy using a temporary state directory."""
    monkeypatch.setenv("RANKLE_MCP_STATE_DIR", str(tmp_path / "state"))
    return Policy()


def test_validate_target_rejects_shell_characters() -> None:
    """Shell metacharacters must never reach an adapter."""
    assert Policy.validate_target("192.168.1.1") is None
    assert Policy.validate_target("example.com") is None
    assert Policy.validate_target("192.168.1.1; nc evil 4444") is not None


def test_out_of_scope_target_is_rejected(policy: Policy) -> None:
    """Only targets listed in the session scope can be scanned."""
    session = policy.open_session(["192.168.1.1"])
    assert policy.check_target(session, "192.168.1.1") is None
    assert "out_of_scope" in (policy.check_target(session, "10.0.0.1") or "")


def test_expired_scope_is_rejected(policy: Policy) -> None:
    """An expired scope cannot authorize new commands."""
    session = policy.open_session(["192.168.1.1"], expires_at="2099-01-01T00:00:00Z")
    session.scope.expires_at = Policy.parse_expiry("2020-01-01T00:00:00Z")
    policy.save_session(session)
    assert "scope_expired" in (policy.check_target(session, "192.168.1.1") or "")


def test_cache_key_is_deterministic() -> None:
    """The same target and profile always produce the same key."""
    first = Policy.cache_key("192.168.1.1", "port_scan", "standard")
    second = Policy.cache_key("192.168.1.1", "port_scan", "standard")
    assert first == second
    assert Policy.cache_key("192.168.1.2", "port_scan", "standard") != first


def test_session_round_trip(policy: Policy) -> None:
    """A persisted session keeps its scope and target list."""
    session = policy.open_session(["192.168.1.1"], rules=["passive only"])
    loaded = policy.load_session(session.id)
    assert loaded is not None
    assert loaded.scope.targets == ["192.168.1.1"]
    assert loaded.scope.rules == ["passive only"]

"""Scope enforcement, session storage and result caching."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .schema import CallRecord, Scope, Session

DEFAULT_STATE_DIR = Path("/tmp/opencode/rankle-mcp")
TARGET_RE = re.compile(r"[A-Za-z0-9.:\-\[\]]{1,253}\Z")
SESSION_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


class Policy:
    """Own the authorized scope and the local state for every tool call."""

    def __init__(self, state_dir: Path | None = None) -> None:
        configured = os.getenv("RANKLE_MCP_STATE_DIR")
        self.state_dir = Path(configured) if configured else (state_dir or DEFAULT_STATE_DIR)
        for name in ("sessions", "artifacts", "cache"):
            (self.state_dir / name).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def validate_target(target: str) -> str | None:
        """Return an error message when the target contains unsafe characters."""
        if not TARGET_RE.fullmatch(target):
            return "invalid target: use a hostname or IP address without spaces or shell characters"
        return None

    @staticmethod
    def parse_expiry(value: str | None) -> datetime | None:
        """Parse an ISO 8601 expiry, assuming UTC for naive values."""
        if value is None:
            return None
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    def open_session(
        self,
        targets: list[str],
        rules: list[str] | None = None,
        owner: str = "user",
        expires_at: str | None = None,
    ) -> Session:
        """Create and persist a session after validating every target."""
        if not targets:
            raise ValueError("targets must contain at least one hostname or IP address")
        for target in targets:
            error = self.validate_target(target)
            if error:
                raise ValueError(f"{error}: {target!r}")
        expiry = self.parse_expiry(expires_at)
        if expiry and expiry <= datetime.now(UTC):
            raise ValueError("expires_at must be in the future")
        session = Session(
            id=f"ses_{uuid4().hex[:12]}",
            scope=Scope(
                targets=list(dict.fromkeys(targets)),
                rules=list(rules or []),
                owner=owner,
                expires_at=expiry,
            ),
        )
        self.save_session(session)
        return session

    def _session_path(self, session_id: str) -> Path:
        if not SESSION_ID_RE.fullmatch(session_id):
            raise ValueError("invalid session id")
        return self.state_dir / "sessions" / f"{session_id}.json"

    def save_session(self, session: Session) -> None:
        """Persist a session as JSON."""
        path = self._session_path(session.id)
        path.write_text(session.model_dump_json(indent=2), encoding="utf-8")

    def load_session(self, session_id: str) -> Session | None:
        """Load a session, returning None when it does not exist."""
        path = self._session_path(session_id)
        if not path.exists():
            return None
        return Session.model_validate_json(path.read_text(encoding="utf-8"))

    def check_target(self, session: Session, target: str) -> str | None:
        """Return an error when the target is malformed or outside the scope."""
        error = self.validate_target(target)
        if error:
            return error
        if target not in session.scope.targets:
            return f"out_of_scope: {target} is not listed in session {session.id}"
        if session.scope.expires_at and session.scope.expires_at <= datetime.now(UTC):
            return "scope_expired: open a new session before scanning"
        return None

    @staticmethod
    def cache_key(target: str, tool: str, profile: str) -> str:
        """Build a deterministic key for one target, tool and profile."""
        payload = f"{target}|{tool}|{profile}|v1"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

    def _cache_path(self, key: str) -> Path:
        if not re.fullmatch(r"[A-Fa-f0-9]{24}", key):
            raise ValueError("invalid cache key")
        return self.state_dir / "cache" / f"{key}.json"

    def load_cache(self, key: str) -> dict[str, Any] | None:
        """Return a cached result, or None on a miss."""
        path = self._cache_path(key)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def save_cache(self, key: str, result: dict[str, Any]) -> None:
        """Persist a result for later reuse."""
        self._cache_path(key).write_text(
            json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
        )

    def artifact_path(self, key: str, filename: str) -> Path:
        """Return a safe path under the artifacts directory."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", filename):
            raise ValueError("invalid artifact filename")
        return self.state_dir / "artifacts" / f"{key}-{filename}"

    def record_call(self, session: Session, record: CallRecord) -> None:
        """Append an audit entry and save the session."""
        session.calls.append(record)
        self.save_session(session)

"""Shared data models for MCP results."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class Scope(BaseModel):
    """Authorized targets and rules for one engagement."""

    targets: list[str]
    rules: list[str] = Field(default_factory=list)
    owner: str = "user"
    expires_at: datetime | None = None


class CallRecord(BaseModel):
    """Audit entry for one adapter invocation."""

    tool: str
    target: str
    command: list[str]
    exit_code: int
    duration_ms: int
    cache_hit: bool = False
    artifact: str = ""
    at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Finding(BaseModel):
    """Normalized result shared by every adapter."""

    id: str
    source: str
    tool: str
    target: str
    category: str
    severity: str = "info"
    confidence: int = 100
    evidence: dict[str, Any] = Field(default_factory=dict)
    mitre: list[str] = Field(default_factory=list)
    raw_ref: str = ""
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Session(BaseModel):
    """One engagement, shared by rankle, puck and shadow."""

    id: str
    scope: Scope
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    calls: list[CallRecord] = Field(default_factory=list)
    results: list[dict[str, Any]] = Field(default_factory=list)

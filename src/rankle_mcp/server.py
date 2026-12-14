"""MCP tools exposing a fixed, auditable reconnaissance workflow."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from . import __version__
from .adapters import nmap
from .policy import Policy
from .schema import CallRecord, Session

PROFILES_DIR = Path(__file__).parent / "profiles"
POLICY = Policy()

server = MCPServer(
    name="rankle-mcp",
    version=__version__,
    instructions=(
        "Call roe_open first and pass its session_id to every other tool. "
        "Use dry_run before port_scan. Only targets listed in the session scope are accepted."
    ),
)


def load_profile(name: str) -> dict[str, Any]:
    """Load a pinned command profile by name."""
    if not name.isalnum() or name not in {"standard"}:
        raise ValueError(f"unknown profile: {name}")
    path = PROFILES_DIR / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@server.prompt(name="recon_standard")
def recon_standard(target: str) -> str:
    """Return the standard playbook for one assigned target."""
    error = Policy.validate_target(target)
    if error:
        raise ValueError(error)
    return (
        f"Authorized target: {target}. "
        "1) Call roe_open with this target and keep its session_id. "
        "2) Call dry_run with that session_id before any scan. "
        "3) Only @rankle and @shadow may call port_scan. "
        "4) Call findings_summarize, then report_export. "
        "Never scan a target outside the session scope."
    )


def _guard(session_id: str, target: str) -> Session | dict[str, Any]:
    """Return the session, or an error dict when the target is not authorized."""
    session = POLICY.load_session(session_id)
    if session is None:
        return {"ok": False, "error": f"unknown_session: {session_id}"}
    error = POLICY.check_target(session, target)
    if error:
        return {"ok": False, "error": error}
    return session


@server.tool(name="roe_open", structured_output=False)
def roe_open(
    targets: list[str],
    rules: list[str] | None = None,
    owner: str = "user",
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Register the authorized targets for a new engagement session."""
    try:
        session = POLICY.open_session(targets, rules, owner, expires_at)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "session_id": session.id,
        "targets": session.scope.targets,
        "expires_at": session.scope.expires_at.isoformat() if session.scope.expires_at else None,
    }


@server.tool(name="roe_check", structured_output=False)
def roe_check(session_id: str, target: str) -> dict[str, Any]:
    """Check whether a target is in scope before any command runs."""
    session = _guard(session_id, target)
    if isinstance(session, dict):
        return {**session, "in_scope": False}
    return {"ok": True, "in_scope": True, "session_id": session.id, "target": target}


@server.tool(name="session_status", structured_output=False)
def session_status(session_id: str) -> dict[str, Any]:
    """Show scope, audit count and stored results for a session."""
    session = POLICY.load_session(session_id)
    if session is None:
        return {"ok": False, "error": f"unknown_session: {session_id}"}
    return {
        "ok": True,
        "session_id": session.id,
        "targets": session.scope.targets,
        "rules": session.scope.rules,
        "owner": session.scope.owner,
        "expires_at": session.scope.expires_at.isoformat() if session.scope.expires_at else None,
        "calls": len(session.calls),
        "results": len(session.results),
        "state_dir": str(POLICY.state_dir),
    }


@server.tool(name="dry_run", structured_output=False)
def dry_run(session_id: str, target: str, profile: str = "standard") -> dict[str, Any]:
    """Return the exact command a tool would run, without executing it."""
    guard = _guard(session_id, target)
    if isinstance(guard, dict):
        return guard
    try:
        settings = load_profile(profile)["tools"]["port_scan"]
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)}
    preview = POLICY.artifact_path("dryrun", "nmap.xml")
    return {
        "ok": True,
        "profile": profile,
        "command": nmap.build_command(target, preview, settings["flags"]),
        "timeout_seconds": settings["timeout_seconds"],
        "mitre": settings["mitre"],
        "executed": False,
    }


@server.tool(name="port_scan", structured_output=False)
def port_scan(session_id: str, target: str, profile: str = "standard") -> dict[str, Any]:
    """Run the pinned unprivileged Nmap scan and return normalized findings."""
    session = _guard(session_id, target)
    if isinstance(session, dict):
        return session
    try:
        settings = load_profile(profile)["tools"]["port_scan"]
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)}
    key = POLICY.cache_key(target, "port_scan", profile)
    cached = POLICY.load_cache(key)
    if cached is not None:
        POLICY.record_call(
            session,
            CallRecord(
                tool="port_scan",
                target=target,
                command=cached["command"],
                exit_code=cached["exit_code"],
                duration_ms=0,
                cache_hit=True,
                artifact=cached["artifact"],
            ),
        )
        return {**cached, "cache_hit": True, "session_id": session.id}
    artifact = POLICY.artifact_path(key, "nmap.xml")
    result = nmap.run_scan(
        target,
        artifact,
        settings["flags"],
        settings["timeout_seconds"],
        settings["mitre"],
    )
    record = CallRecord(
        tool="port_scan",
        target=target,
        command=result.get("command", []),
        exit_code=result.get("exit_code", -1),
        duration_ms=result.get("duration_ms", 0),
        cache_hit=False,
        artifact=result.get("artifact", ""),
    )
    POLICY.record_call(session, record)
    if not result.get("ok"):
        return {**result, "session_id": session.id}
    session.results.append(result)
    POLICY.save_session(session)
    POLICY.save_cache(key, result)
    return {**result, "cache_hit": False, "session_id": session.id}


@server.tool(name="findings_summarize", structured_output=False)
def findings_summarize(session_id: str) -> dict[str, Any]:
    """Deduplicate and group every finding collected in a session."""
    session = POLICY.load_session(session_id)
    if session is None:
        return {"ok": False, "error": f"unknown_session: {session_id}"}
    unique: dict[str, dict[str, Any]] = {}
    for result in session.results:
        for finding in result.get("findings", []):
            unique[finding["id"]] = finding
    findings = list(unique.values())
    by_severity: dict[str, int] = {}
    mitre: set[str] = set()
    for finding in findings:
        by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
        mitre.update(finding.get("mitre", []))
    return {
        "ok": True,
        "session_id": session.id,
        "count": len(findings),
        "by_severity": by_severity,
        "mitre": sorted(mitre),
        "findings": findings,
    }


@server.tool(name="report_export", structured_output=False)
def report_export(session_id: str, format: str = "md") -> dict[str, Any]:
    """Export the normalized findings as Markdown or JSON."""
    if format not in {"md", "json"}:
        return {"ok": False, "error": "format must be 'md' or 'json'"}
    summary = findings_summarize(session_id)
    if not summary.get("ok"):
        return summary
    if format == "json":
        content = json.dumps(summary, indent=2, sort_keys=True)
        filename = f"{session_id}-report.json"
    else:
        lines = [f"# Recon report - {summary['session_id']}", ""]
        lines.append(f"Findings: {summary['count']}")
        lines.append("")
        for finding in summary["findings"]:
            evidence = finding.get("evidence", {})
            lines.append(
                f"- `{finding['id']}` {finding['category']} "
                f"{evidence.get('service', '')}/{evidence.get('port', '')} "
                f"on {finding['target']}"
            )
        lines.append("")
        content = "\n".join(lines)
        filename = f"{session_id}-report.md"
    path = POLICY.state_dir / "artifacts" / filename
    path.write_text(content, encoding="utf-8")
    return {"ok": True, "path": str(path), "format": format, "content": content}

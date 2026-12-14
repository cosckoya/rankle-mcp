"""Unprivileged Nmap TCP connect scan adapter."""

from __future__ import annotations

import re
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..schema import Finding


def build_command(target: str, output: Path, flags: list[str]) -> list[str]:
    """Build the exact argv list for a scan."""
    return ["nmap", *flags, "-oX", str(output), target]


def parse_report(
    report: Path, target: str, mitre: list[str] | None = None
) -> tuple[list[Finding], str]:
    """Convert an Nmap XML report into normalized findings."""
    root = ET.parse(report).getroot()
    findings: list[Finding] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        port_id = port.get("portid", "")
        service = port.find("service")
        name = service.get("name", "unknown") if service is not None else "unknown"
        slug = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{target}-{port_id}")
        findings.append(
            Finding(
                id=f"nmap-{slug}",
                source="nmap",
                tool="port_scan",
                target=target,
                category="open_port",
                severity="info",
                confidence=100,
                evidence={
                    "port": int(port_id),
                    "protocol": port.get("protocol", "tcp"),
                    "service": name,
                },
                mitre=list(mitre or []),
                raw_ref=str(report),
            )
        )
    finished = root.find("./runstats/finished")
    elapsed = finished.get("elapsed", "") if finished is not None else ""
    return findings, elapsed


def run_scan(
    target: str, output: Path, flags: list[str], timeout: int, mitre: list[str] | None = None
) -> dict[str, Any]:
    """Execute a scan and return a normalized result."""
    command = build_command(target, output, flags)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError:
        return {"ok": False, "error": "nmap binary not found", "command": command}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "nmap timed out", "command": command}
    duration_ms = int((time.monotonic() - started) * 1000)
    if completed.returncode != 0:
        return {
            "ok": False,
            "error": completed.stderr.strip() or f"nmap exit {completed.returncode}",
            "command": command,
            "exit_code": completed.returncode,
            "duration_ms": duration_ms,
        }
    findings, elapsed = parse_report(output, target, mitre)
    return {
        "ok": True,
        "tool": "nmap",
        "target": target,
        "command": command,
        "exit_code": completed.returncode,
        "duration_ms": duration_ms,
        "elapsed": elapsed,
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "artifact": str(output),
    }

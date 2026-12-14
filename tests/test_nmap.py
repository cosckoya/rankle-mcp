"""Tests for the Nmap adapter without network access."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from rankle_mcp.adapters import nmap

SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host><ports>
    <port protocol="tcp" portid="53">
      <state state="open" reason="syn-ack" />
      <service name="domain" method="table" conf="3" />
    </port>
    <port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack" />
      <service name="http" method="table" conf="3" />
    </port>
    <port protocol="tcp" portid="443">
      <state state="open" reason="syn-ack" />
      <service name="https" method="table" conf="3" />
    </port>
    <port protocol="tcp" portid="22">
      <state state="filtered" reason="no-response" />
    </port>
  </ports></host>
  <runstats><finished elapsed="1.79" /><hosts up="1" down="0" total="1" /></runstats>
</nmaprun>
"""

FLAGS = ["-sT", "-Pn", "-T3", "--top-ports", "20", "--open"]


def test_build_command_uses_argument_list(tmp_path: Path) -> None:
    """The command contains no shell string and keeps the pinned flags."""
    output = tmp_path / "scan.xml"
    command = nmap.build_command("192.168.1.1", output, FLAGS)
    assert command[:7] == ["nmap", *FLAGS]
    assert command[7:9] == ["-oX", str(output)]
    assert command[-1] == "192.168.1.1"


def test_parse_report_returns_normalized_findings(tmp_path: Path) -> None:
    """Only open ports become findings, with service and MITRE data."""
    report = tmp_path / "scan.xml"
    report.write_text(SAMPLE_XML, encoding="utf-8")
    findings, elapsed = nmap.parse_report(report, "192.168.1.1", ["T1046"])
    assert elapsed == "1.79"
    assert len(findings) == 3
    assert {f.evidence["port"] for f in findings} == {53, 80, 443}
    assert all(f.mitre == ["T1046"] for f in findings)
    assert all(f.evidence["service"] in {"domain", "http", "https"} for f in findings)


def test_run_scan_uses_subprocess_without_shell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A successful scan returns findings and the exact command."""
    output = tmp_path / "scan.xml"
    output.write_text(SAMPLE_XML, encoding="utf-8")
    captured: dict[str, Any] = {}

    def fake_run(
        command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        captured["command"] = command
        captured["shell"] = kwargs.get("shell", False)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("rankle_mcp.adapters.nmap.subprocess.run", fake_run)
    result = nmap.run_scan("192.168.1.1", output, FLAGS, 120, ["T1046"])
    assert result["ok"] is True
    assert len(result["findings"]) == 3
    assert captured["shell"] is False
    assert captured["command"] == nmap.build_command("192.168.1.1", output, FLAGS)


def test_missing_binary_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing nmap binary returns a clean error instead of raising."""

    def missing(*args: Any, **kwargs: Any) -> None:
        raise FileNotFoundError("nmap")

    monkeypatch.setattr("rankle_mcp.adapters.nmap.subprocess.run", missing)
    result = nmap.run_scan("192.168.1.1", tmp_path / "scan.xml", FLAGS, 120)
    assert result["ok"] is False
    assert result["error"] == "nmap binary not found"

# rankle-mcp

MCP orchestration layer that exposes a fixed, repeatable reconnaissance workflow to `@rankle`,
`@puck`, and `@shadow`. Agents never assemble scan commands themselves: they call stable tools
backed by pinned profiles and a scope guard.

## Status

- Phase 0: repository initialized. The `rankle`, `nuclei` and `toolbox` sources stay local under
  `code/`, which git ignores; their reference commits are in `manifest.yaml`.
- Phase 1 vertical slice: scope sessions, caching, an unprivileged Nmap tool, normalized findings,
  and Markdown/JSON export.

The `rankle` and `nuclei` adapters are not implemented yet. Their dependencies are missing from
the host (`Wappalyzer`, `mmh3`, `nuclei`), so `full_chain` is deferred.

## Requirements

- Python 3.11 or newer
- `uv`
- `nmap` in `PATH`

## Setup

```bash
uv sync --extra dev
uv run pytest
```

Register the server in the project's `opencode.jsonc` using `opencode.jsonc.example`, then check:

```bash
opencode mcp list
```

The example configuration also restricts tools by agent: `@puck` cannot run `port_scan`, while
`@shadow` and `@rankle` can.

## Tools

| Tool | Purpose |
|------|---------|
| `roe_open` | Register authorized targets and expiry for a session |
| `roe_check` | Verify a target is in scope before any command runs |
| `session_status` | Show scope, audit count and stored results |
| `dry_run` | Show the exact command without executing it |
| `port_scan` | Run the pinned unprivileged Nmap TCP connect scan |
| `findings_summarize` | Deduplicate findings and group by severity and MITRE tag |
| `report_export` | Export findings as Markdown or JSON |

A prompt is available as `/rankle_mcp:recon_standard <target>`.

## Example

```text
roe_open(["192.168.1.1"], expires_at="2099-01-01T00:00:00Z")
  -> session_id
dry_run(session_id, "192.168.1.1")
port_scan(session_id, "192.168.1.1")
findings_summarize(session_id)
report_export(session_id)
```

Repeating the same `port_scan` within the cache window returns `cache_hit: true` and runs no new
request. Every invocation is recorded in the session audit under `/tmp/opencode/rankle-mcp`.

## Scope and safety

Security testing is delegated to `@rankle`, which coordinates `@puck` and `@shadow`. The user's
assignment is the rules of engagement; an assigned target is in scope and is not questioned again.
Only passive or minimally invasive commands are enabled. See `AGENTS.md` and `manifest.yaml` for
the pinned commits and tool versions.

# AGENTS.md - rankle-mcp

## Scope

This repository is the MCP orchestration layer for the existing `rankle`, `nuclei`, and `toolbox`
repositories. Those three are kept locally under `code/`, which git ignores. Their reference
commits are recorded in `manifest.yaml`.

The server wraps their commands behind stable MCP tools. It does not reimplement reconnaissance.

## Rules

- Follow the global OpenCode base and the universal rules in `~/.config/opencode/rules`.
- English only in files, code, commits, and documentation.
- Read-only audits by default. Security testing requires an assigned target and is delegated to
  `@rankle`, which coordinates `@puck` and `@shadow`.
- Run adapters with `subprocess.run([...])`, never `shell=True`, with explicit timeouts.
- Write scripts and raw output only under `/tmp/opencode/rankle-mcp`.
- Never commit `.env` files, credentials, API keys, or generated artifacts.
- Git commits use author and committer `cosckoya <cosckoya@proton.me>` and include
  `Co-Authored-By: Roy Batty <roy.batty@cosckoya.bot>`.

## Layout

- `src/rankle_mcp/` - MCP server, schema, policy and adapters.
- `src/rankle_mcp/profiles/` - canonical command definitions, currently `standard.json`.
- `opencode.jsonc.example` - MCP registration and per-agent tool permissions.
- `manifest.yaml` - pinned submodule commits and observed tool versions.

# rankle-mcp

MCP orchestration layer that exposes a fixed, repeatable reconnaissance workflow to `@rankle`,
`@puck`, and `@shadow`.

## Purpose

Agents do not assemble scan commands themselves. They call stable MCP tools, and the server runs
canonical commands from pinned profiles against the three submodules:

- `rankle/` - passive web infrastructure reconnaissance.
- `nuclei/` - templates and workflows for vulnerability validation.
- `toolbox/` - container base for the tools.

## Status

Phase 0 (repository structure) is in place. The MCP server is not implemented yet.

See `manifest.yaml` for pinned commits and `AGENTS.md` for contribution rules.

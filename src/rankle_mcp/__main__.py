"""Stdio entry point for OpenCode."""

from .server import server


def main() -> None:
    """Start the MCP server over stdio."""
    server.run("stdio")


if __name__ == "__main__":
    main()

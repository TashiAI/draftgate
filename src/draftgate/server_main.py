"""Entry point for the agent-facing MCP process (``draftgate-mcp``).

Imports only the agent-side modules. Phase 1 has no authentication, so the
streamable-http transport refuses to bind to anything but loopback.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from mcp.server.transport_security import TransportSecuritySettings

from draftgate.config import Settings
from draftgate.server import AGENT_ID_RE, build_server

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="draftgate-mcp", description="Draft-only MCP server.")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1", help="loopback only (no auth in Phase 1)")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--home", default=None, help="data dir (default: $DRAFTGATE_HOME or ~/.draftgate)"
    )
    parser.add_argument(
        "--agent-id", default="agent", help="identity recorded on drafts and in the audit log"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not AGENT_ID_RE.match(args.agent_id):
        print("draftgate-mcp: --agent-id must match ^[a-z0-9][a-z0-9_-]{0,31}$", file=sys.stderr)
        return 2
    if args.transport == "streamable-http" and args.host not in LOOPBACK_HOSTS:
        print(
            "draftgate-mcp: refusing to bind a non-loopback host; Phase 1 has no authentication",
            file=sys.stderr,
        )
        return 2
    settings = Settings.resolve(args.home)
    if not settings.db_path.exists():
        print(
            f"draftgate-mcp: no database at {settings.db_path}; run `draftgate init` first",
            file=sys.stderr,
        )
        return 2
    server = build_server(settings, agent_id=args.agent_id)
    if args.transport == "stdio":
        server.run("stdio")
    else:
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[
                f"127.0.0.1:{args.port}",
                f"localhost:{args.port}",
                f"[::1]:{args.port}",
            ],
            allowed_origins=[
                f"http://127.0.0.1:{args.port}",
                f"http://localhost:{args.port}",
            ],
        )
        server.run(
            "streamable-http",
            host=args.host,
            port=args.port,
            streamable_http_path="/mcp",
            transport_security=security,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

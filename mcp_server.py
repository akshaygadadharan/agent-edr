"""
mcp_server.py - Hardened MCP (Model Context Protocol) JSON-RPC 2.0 Server protected by AgentEDR.

Supports both standard MCP transports with zero external dependencies:
  - stdio mode (default): newline-delimited JSON-RPC 2.0 for Claude Desktop / Cursor / MCP clients
  - HTTP mode (--http):   POST /mcp and GET /health on 127.0.0.1:8090

Every `tools/call` request is intercepted by AgentEDRProxy before execution, bound to a
server-trusted session identity (preventing client-side session_id spoofing), logged to the
audit chain, and rejected with JSON-RPC error -32001 (Policy Blocked) or -32002 (Kill-Switch).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agent_edr import AgentEDRProxy
from anchor_sinks import (
    AnchorSink,
    build_composite_anchor_sink,
    build_syslog_anchor_sink,
    build_webhook_anchor_sink,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_HTTP_PAYLOAD_BYTES = 1_048_576
HTTP_SOCKET_TIMEOUT_SECONDS = 10.0

TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "read_file",
        "description": "Read a text file strictly inside the allowed ./workspace root.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "shell_exec",
        "description": "Run an allow-listed read-only shell command confined to ./workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
    {
        "name": "http_fetch",
        "description": "Fetch an approved HTTPS endpoint (private/IMDS/DNS-rebinding IPs blocked).",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "sql_query",
        "description": "Execute a read-only SELECT or WITH query.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
]


def handle_mcp_request(
    proxy: AgentEDRProxy,
    request: dict[str, Any],
    default_session: str = "mcp-default",
    trusted_session: str | None = None,
) -> dict[str, Any] | None:
    """
    Process a single JSON-RPC 2.0 MCP request and return a JSON-RPC 2.0 response.
    Returns None for JSON-RPC 2.0 notifications (requests without an `id` field).

    When `trusted_session` is supplied by the transport layer, any client-supplied
    `params.session_id` is strictly ignored to prevent kill-switch bypass via spoofing.
    """
    if not isinstance(request, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
        }

    has_id = "id" in request
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") if request.get("params") is not None else {}

    if request.get("jsonrpc") != "2.0" or not isinstance(method, str) or not isinstance(params, dict):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
        }

    if method == "initialize":
        resp: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {"name": "agent-edr-mcp-proxy", "version": "2.0.0"},
                "capabilities": {"tools": {}},
            },
        }
        return resp if has_id else None

    if method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_CATALOG}}
        return resp if has_id else None

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") if params.get("arguments") is not None else {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be a JSON object"},
            }

        # Enforce server-side session binding when provided by transport.
        session_id = trusted_session if trusted_session is not None else str(params.get("session_id", default_session))

        res = proxy.intercept_mcp_call(
            session_id=session_id,
            request_id=str(req_id if has_id and req_id is not None else "notif"),
            tool_name=tool_name,
            arguments=arguments,
        )

        if not has_id:
            return None

        if res.status == "ALLOWED":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res.output)}],
                    "isError": False,
                    "_meta": {"audit_hash": res.audit_hash, "rule_id": res.decision.rule_id},
                },
            }

        error_code = -32002 if res.status == "KILL_SWITCH_ACTIVE" else -32001
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": error_code,
                "message": res.decision.reason,
                "data": {
                    "status": res.status,
                    "rule_id": res.decision.rule_id,
                    "severity": res.decision.severity,
                    "owasp_llm": res.decision.owasp_llm,
                    "mitre_atlas": res.decision.mitre_atlas,
                    "audit_hash": res.audit_hash,
                },
            },
        }

    if not has_id:
        return None

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server(proxy: AgentEDRProxy, session_id: str = "mcp-stdio-session") -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP proxy over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            # One immutable server-trusted session per stdio transport process.
            resp = handle_mcp_request(proxy, req, trusted_session=session_id)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def create_mcp_handler(
    proxy: AgentEDRProxy,
    api_key: str | None = None,
    quiet: bool = False,
) -> type[BaseHTTPRequestHandler]:
    """Create a hardened BaseHTTPRequestHandler class bound to `proxy` (reusable in tests/demos)."""

    class MCPHandler(BaseHTTPRequestHandler):
        timeout = HTTP_SOCKET_TIMEOUT_SECONDS

        def _write_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authenticate(self) -> str | None:
            """Return derived trusted session ID, or None if unauthorized."""
            if not api_key:
                header_session = (self.headers.get("X-Agent-Session") or "mcp-http").strip()
                return header_session or "mcp-http"

            auth_header = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth_header.startswith(prefix):
                return None
            provided = auth_header[len(prefix):].strip()
            if not hmac.compare_digest(provided, api_key):
                return None
            token_fingerprint = hashlib.sha256(provided.encode("utf-8")).hexdigest()[:12]
            return f"auth-{token_fingerprint}"

        def do_GET(self) -> None:
            if self.path == "/health":
                self._write_json(200, {"status": "ok", "service": "agent-edr-mcp-proxy", "version": "2.0.0"})
                return
            self._write_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/mcp":
                self._write_json(404, {"error": "not_found"})
                return

            trusted_session = self._authenticate()
            if trusted_session is None:
                self._write_json(401, {"error": "unauthorized"})
                return

            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._write_json(400, {"error": "invalid_content_length"})
                return

            if length <= 0 or length > MAX_HTTP_PAYLOAD_BYTES:
                self._write_json(400, {"error": "invalid_payload_size"})
                return

            try:
                req = json.loads(self.rfile.read(length).decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                self._write_json(
                    400,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                )
                return

            resp = handle_mcp_request(proxy, req, trusted_session=trusted_session)
            if resp is None:
                self.send_response(204)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                return
            self._write_json(200, resp)

        def log_message(self, format: str, *args: Any) -> None:
            if not quiet:
                print(f"[mcp-http] {self.address_string()} - {format % args}")

    return MCPHandler


def run_http_server(
    proxy: AgentEDRProxy,
    host: str,
    port: int,
    api_key: str | None = None,
) -> None:
    handler_cls = create_mcp_handler(proxy, api_key=api_key)
    server = ThreadingHTTPServer((host, port), handler_cls)
    print(f"AgentEDR MCP JSON-RPC proxy listening on http://{host}:{port}/mcp (auth={'on' if api_key else 'off'})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentEDR MCP JSON-RPC 2.0 Security Proxy")
    parser.add_argument("--http", action="store_true", help="Run as HTTP server instead of stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="HTTP bind port (default: 8090)")
    parser.add_argument(
        "--no-resolve-dns",
        action="store_true",
        help="Disable live DNS-rebinding SSRF verification (for offline testing only)",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("AGENT_EDR_API_KEY"),
        help="Optional Bearer token for HTTP /mcp auth (defaults to AGENT_EDR_API_KEY)",
    )
    parser.add_argument(
        "--audit-key",
        default=os.environ.get("AGENT_EDR_AUDIT_KEY"),
        help="Optional HMAC-SHA256 key for tamper-resistant audit log (defaults to AGENT_EDR_AUDIT_KEY)",
    )
    parser.add_argument(
        "--state-file",
        default=None,
        help="Optional JSON file to persist killed sessions across restarts",
    )
    parser.add_argument(
        "--anchor-file",
        default=None,
        help="Optional external anchor checkpoint file for tail-truncation detection",
    )
    parser.add_argument(
        "--anchor-webhook-url",
        default=os.environ.get("AGENT_EDR_ANCHOR_WEBHOOK_URL"),
        help="Optional HTTPS webhook/SIEM URL for off-box anchor checkpoints",
    )
    parser.add_argument(
        "--anchor-webhook-token",
        default=os.environ.get("AGENT_EDR_ANCHOR_WEBHOOK_TOKEN"),
        help="Optional Bearer token for --anchor-webhook-url",
    )
    parser.add_argument(
        "--anchor-syslog-host",
        default=os.environ.get("AGENT_EDR_ANCHOR_SYSLOG_HOST"),
        help="Optional TLS syslog host for off-box anchor checkpoints",
    )
    parser.add_argument(
        "--anchor-syslog-port",
        type=int,
        default=int(os.environ.get("AGENT_EDR_ANCHOR_SYSLOG_PORT", "6514")),
        help="Port for --anchor-syslog-host (default: 6514)",
    )
    args = parser.parse_args()

    sinks: list[AnchorSink] = []
    if args.anchor_webhook_url:
        sinks.append(
            build_webhook_anchor_sink(args.anchor_webhook_url, bearer_token=args.anchor_webhook_token)
        )
    if args.anchor_syslog_host:
        sinks.append(build_syslog_anchor_sink(args.anchor_syslog_host, port=args.anchor_syslog_port))
    anchor_cb: AnchorSink | None = build_composite_anchor_sink(*sinks) if sinks else None

    base = Path(__file__).parent
    proxy = AgentEDRProxy(
        policy_path=base / "policy.json",
        audit_log_path=base / "logs" / "audit_log.jsonl",
        siem_alert_path=base / "logs" / "siem_alerts.jsonl",
        base_dir=base,
        resolve_dns=not args.no_resolve_dns,
        audit_hmac_key=args.audit_key,
        state_path=args.state_file,
        anchor_path=args.anchor_file,
        anchor_callback=anchor_cb,
    )
    if args.http:
        run_http_server(proxy, args.host, args.port, api_key=args.api_key)
    else:
        run_stdio_server(proxy)


if __name__ == "__main__":
    main()

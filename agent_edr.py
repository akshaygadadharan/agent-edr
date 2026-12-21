"""
agent_edr.py - Thread-safe Runtime MCP / Tool-Call Interceptor Proxy with Session Kill-Switch.

Sits between an autonomous AI agent and its tool handlers. Every call is evaluated by
PolicyEngine BEFORE execution, logged to the thread-safe hash-chained audit log (with
secret redaction and optional HMAC-SHA256 signing), and automatically halted via a
persistent, bounded session kill-switch if repeated critical violations occur.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_chain import TamperEvidentAuditLog
from policy_engine import DNSResolver, PolicyDecision, PolicyEngine

ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass
class InterceptionResult:
    request_id: str
    session_id: str
    tool: str
    status: str  # ALLOWED | BLOCKED | KILL_SWITCH_ACTIVE
    decision: PolicyDecision
    audit_hash: str
    output: dict[str, Any] = field(default_factory=dict)


class AgentEDRProxy:
    def __init__(
        self,
        policy_path: str | Path,
        audit_log_path: str | Path,
        siem_alert_path: str | Path | None = None,
        tool_handlers: dict[str, ToolHandler] | None = None,
        base_dir: str | Path | None = None,
        dns_resolver: DNSResolver | None = None,
        resolve_dns: bool = False,
        audit_hmac_key: bytes | str | None = None,
        state_path: str | Path | None = None,
        fsync_audit: bool = False,
        anchor_path: str | Path | None = None,
        anchor_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.engine = PolicyEngine(
            policy_path=policy_path,
            base_dir=base_dir,
            dns_resolver=dns_resolver,
            resolve_dns=resolve_dns,
        )
        self.audit = TamperEvidentAuditLog(
            audit_log_path,
            siem_alert_path,
            hmac_key=audit_hmac_key,
            redact_keys=self.engine.redact_keys or None,
            redact_query_params=self.engine.redact_query_params or None,
            fsync=fsync_audit,
            anchor_path=anchor_path,
            anchor_callback=anchor_callback,
        )
        self.tool_handlers: dict[str, ToolHandler] = tool_handlers or self._default_safe_stubs()
        self.state_path = Path(state_path) if state_path else None
        self._state_lock = threading.Lock()
        self._critical_strikes: OrderedDict[str, int] = OrderedDict()
        self._killed_sessions: set[str] = set()
        self._load_state()

    @staticmethod
    def _default_safe_stubs() -> dict[str, ToolHandler]:
        """Safe mock executors for portfolio testing without mutating host files."""
        return {
            "read_file": lambda args: {"mock_content": f"[SAFE READ] {args.get('path')}"},
            "shell_exec": lambda args: {
                "mock_stdout": f"[SAFE EXEC] {' '.join(args.get('argv', [str(args.get('command', ''))]))}",
                "shell": args.get("shell", False),
            },
            "http_fetch": lambda args: {"mock_status": 200, "url": args.get("url")},
            "sql_query": lambda args: {"mock_rows": 3, "query": args.get("query")},
        }

    def _state_mac(self, body: dict[str, Any]) -> str | None:
        key = self.audit._hmac_key
        if key is None:
            return None
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(key, canonical, hashlib.sha256).hexdigest()

    def _load_state(self) -> None:
        if not self.state_path or not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Corrupted kill-switch state file: {self.state_path}") from exc

        expected_mac = self._state_mac(
            {
                "killed_sessions": data.get("killed_sessions", []),
                "critical_strikes": data.get("critical_strikes", {}),
            }
        )
        if expected_mac is not None:
            recorded_mac = data.get("hmac", "")
            if not isinstance(recorded_mac, str) or not hmac.compare_digest(expected_mac, recorded_mac):
                raise ValueError(f"Kill-switch state integrity check failed: {self.state_path}")

        killed = data.get("killed_sessions", [])
        strikes = data.get("critical_strikes", {})
        if isinstance(killed, list):
            self._killed_sessions.update(str(s) for s in killed)
        if isinstance(strikes, dict):
            for k, v in strikes.items():
                if isinstance(v, int) and v >= 0:
                    self._critical_strikes[str(k)] = v

    def _save_state_locked(self) -> None:
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
        body = {
            "killed_sessions": sorted(self._killed_sessions),
            "critical_strikes": dict(self._critical_strikes),
        }
        payload: dict[str, Any] = dict(body)
        mac = self._state_mac(body)
        if mac is not None:
            payload["hmac"] = mac
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.state_path)

    def _record_critical_strike(self, session_id: str) -> tuple[bool, bool]:
        """
        Atomically record a critical violation for session_id.
        Returns (already_killed, kill_triggered_now).
        """
        with self._state_lock:
            if session_id in self._killed_sessions:
                return True, False

            strikes = self._critical_strikes.get(session_id, 0) + 1
            self._critical_strikes[session_id] = strikes
            self._critical_strikes.move_to_end(session_id)

            # Enforce bounded memory for tracked non-killed sessions.
            max_sessions = max(1, self.engine.max_tracked_sessions)
            while len(self._critical_strikes) > max_sessions:
                oldest_key, _ = self._critical_strikes.popitem(last=False)
                if oldest_key in self._killed_sessions:
                    # Keep killed status permanently in _killed_sessions.
                    continue

            kill_triggered = False
            if strikes >= self.engine.kill_switch_threshold:
                self._killed_sessions.add(session_id)
                kill_triggered = True

            self._save_state_locked()
            return False, kill_triggered

    def is_session_killed(self, session_id: str) -> bool:
        with self._state_lock:
            return session_id in self._killed_sessions

    def _kill_switch_response(
        self,
        session_id: str,
        request_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> InterceptionResult:
        decision = PolicyDecision(
            allowed=False,
            severity="CRITICAL",
            reason="Session permanently terminated by AgentEDR kill-switch after repeated critical violations.",
            rule_id="EDR-KILL-001",
            owasp_llm="LLM06: Excessive Agency",
            mitre_atlas="AML.T0054",
            matched_indicators=["kill_switch_active"],
        )
        rec = self.audit.append(
            {
                "request_id": request_id,
                "session_id": session_id,
                "tool": tool_name,
                "arguments": arguments,
                "action": "KILL_SWITCH_ACTIVE",
                "rule_id": decision.rule_id,
                "severity": decision.severity,
                "owasp_llm": decision.owasp_llm,
                "mitre_atlas": decision.mitre_atlas,
                "reason": decision.reason,
            }
        )
        return InterceptionResult(
            request_id=request_id,
            session_id=session_id,
            tool=tool_name,
            status="KILL_SWITCH_ACTIVE",
            decision=decision,
            audit_hash=rec["event_hash"],
            output={"error": decision.reason},
        )

    def intercept_mcp_call(
        self,
        session_id: str,
        request_id: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> InterceptionResult:
        """Intercept a single JSON-RPC / MCP tool call before execution."""
        if self.is_session_killed(session_id):
            return self._kill_switch_response(session_id, request_id, tool_name, arguments)

        decision = self.engine.evaluate(tool_name, arguments)

        if not decision.allowed:
            already_killed = False
            kill_triggered = False
            if decision.severity == "CRITICAL":
                already_killed, kill_triggered = self._record_critical_strike(session_id)

            if already_killed:
                return self._kill_switch_response(session_id, request_id, tool_name, arguments)

            rec = self.audit.append(
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "tool": tool_name,
                    "arguments": arguments,
                    "action": "BLOCKED",
                    "rule_id": decision.rule_id,
                    "severity": decision.severity,
                    "owasp_llm": decision.owasp_llm,
                    "mitre_atlas": decision.mitre_atlas,
                    "reason": decision.reason,
                    "kill_switch_triggered": kill_triggered,
                }
            )
            return InterceptionResult(
                request_id=request_id,
                session_id=session_id,
                tool=tool_name,
                status="BLOCKED",
                decision=decision,
                audit_hash=rec["event_hash"],
                output={"error": decision.reason, "rule_id": decision.rule_id},
            )

        # Re-check kill-switch right before handler execution to narrow concurrent races.
        if self.is_session_killed(session_id):
            return self._kill_switch_response(session_id, request_id, tool_name, arguments)

        handler = self.tool_handlers[tool_name]
        exec_args = {**arguments, **decision.sanitized_args} if decision.sanitized_args else arguments
        output = handler(exec_args)
        rec = self.audit.append(
            {
                "request_id": request_id,
                "session_id": session_id,
                "tool": tool_name,
                "arguments": arguments,
                "action": "ALLOWED",
                "rule_id": decision.rule_id,
                "severity": decision.severity,
                "reason": decision.reason,
            }
        )
        return InterceptionResult(
            request_id=request_id,
            session_id=session_id,
            tool=tool_name,
            status="ALLOWED",
            decision=decision,
            audit_hash=rec["event_hash"],
            output=output,
        )

"""
audit_chain.py - Thread-safe, tamper-evident hash-chained JSONL audit log & SIEM emitter.

Every logged event includes `prev_hash`, `alg` (`SHA-256` or `HMAC-SHA256`), and `event_hash`.
When an HMAC key is supplied (or provided via `AGENT_EDR_AUDIT_KEY`), the chain becomes
cryptographically tamper-resistant against attackers who can rewrite the log file.
A mutex (`threading.Lock`) serializes concurrent appends so multi-threaded HTTP MCP traffic
never corrupts the cryptographic chain.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

GENESIS_HASH = "0" * 64
_INLINE_SECRET_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 [REDACTED]"),
    (re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9\-_]{16,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED]"),
)
DEFAULT_REDACT_KEYS = frozenset({
    "api_key", "apikey", "token", "access_token", "secret",
    "password", "passwd", "authorization", "cookie", "private_key",
})
DEFAULT_REDACT_QUERY_PARAMS = frozenset({
    "api_key", "apikey", "token", "access_token", "secret",
    "key", "k", "password", "sig", "signature",
})


def _normalize_key(hmac_key: bytes | str | None) -> bytes | None:
    if hmac_key is None:
        return None
    if isinstance(hmac_key, bytes):
        return hmac_key if hmac_key else None
    return hmac_key.encode("utf-8") if hmac_key else None


def compute_event_hash(
    prev_hash: str,
    payload: dict[str, Any],
    hmac_key: bytes | str | None = None,
) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    data = prev_hash.encode("utf-8") + canonical
    key_bytes = _normalize_key(hmac_key)
    if key_bytes is not None:
        return hmac.new(key_bytes, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _redact_url_query(value: str, redact_params: set[str]) -> str:
    if "?" not in value or not value.startswith(("http://", "https://")):
        return value
    parsed = urlparse(value)
    if not parsed.query:
        return value
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    changed = False
    redacted_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if k.lower() in redact_params:
            redacted_pairs.append((k, "[REDACTED]"))
            changed = True
        else:
            redacted_pairs.append((k, v))
    if not changed:
        return value
    return urlunparse(parsed._replace(query=urlencode(redacted_pairs)))


def redact_sensitive(
    obj: Any,
    redact_keys: set[str] | frozenset[str] = DEFAULT_REDACT_KEYS,
    redact_query_params: set[str] | frozenset[str] = DEFAULT_REDACT_QUERY_PARAMS,
) -> Any:
    """Recursively redact sensitive dictionary keys and URL query parameters before logging."""
    rk = {k.lower() for k in redact_keys}
    rp = {p.lower() for p in redact_query_params}
    if isinstance(obj, dict):
        return {
            k: ("[REDACTED]" if str(k).lower() in rk else redact_sensitive(v, rk, rp))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_sensitive(item, rk, rp) for item in obj]
    if isinstance(obj, str):
        cleaned = _redact_url_query(obj, rp)
        for rx, repl in _INLINE_SECRET_RES:
            cleaned = rx.sub(repl, cleaned)
        return cleaned
    return obj


class TamperEvidentAuditLog:
    def __init__(
        self,
        log_path: str | Path,
        siem_alert_path: str | Path | None = None,
        hmac_key: bytes | str | None = None,
        redact_keys: set[str] | frozenset[str] | None = None,
        redact_query_params: set[str] | frozenset[str] | None = None,
        fsync: bool = False,
        anchor_path: str | Path | None = None,
        anchor_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.siem_alert_path = Path(siem_alert_path) if siem_alert_path else None
        self.anchor_path = Path(anchor_path) if anchor_path else None
        self._anchor_callback = anchor_callback
        self._hmac_key = _normalize_key(hmac_key if hmac_key is not None else os.environ.get("AGENT_EDR_AUDIT_KEY"))
        self._alg = "HMAC-SHA256" if self._hmac_key is not None else "SHA-256"
        self._redact_keys = set(redact_keys) if redact_keys else set(DEFAULT_REDACT_KEYS)
        self._redact_query_params = (
            set(redact_query_params) if redact_query_params else set(DEFAULT_REDACT_QUERY_PARAMS)
        )
        self._fsync = fsync
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if self.siem_alert_path:
            self.siem_alert_path.parent.mkdir(parents=True, exist_ok=True)
        if self.anchor_path:
            self.anchor_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash, self._seq = self._load_tail_state()

    def _build_anchor_record_locked(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "seq": self._seq,
            "head_hash": self._last_hash,
            "alg": self._alg,
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }
        anchor = dict(body)
        if self._hmac_key is not None:
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            anchor["hmac"] = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()
        return anchor

    def _emit_anchor_locked(self) -> None:
        if not self.anchor_path and not self._anchor_callback:
            return
        anchor = self._build_anchor_record_locked()
        if self.anchor_path:
            tmp = self.anchor_path.with_suffix(self.anchor_path.suffix + ".tmp")
            tmp.write_text(json.dumps(anchor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, self.anchor_path)
        if self._anchor_callback:
            self._anchor_callback(anchor)

    def write_checkpoint(self) -> dict[str, Any]:
        """Force-write and return a signed external anchor checkpoint for tail-truncation checks."""
        with self._lock:
            anchor = self._build_anchor_record_locked()
            if self.anchor_path:
                tmp = self.anchor_path.with_suffix(self.anchor_path.suffix + ".tmp")
                tmp.write_text(json.dumps(anchor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                os.replace(tmp, self.anchor_path)
            if self._anchor_callback:
                self._anchor_callback(anchor)
            return anchor

    def _load_tail_state(self) -> tuple[str, int]:
        """Load the last hash and sequence count in a single pass over the file."""
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return GENESIS_HASH, 0
        count = 0
        last_line = ""
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    count += 1
                    last_line = stripped
        if not last_line:
            return GENESIS_HASH, 0
        last_rec = json.loads(last_line)
        return str(last_rec.get("event_hash", GENESIS_HASH)), int(last_rec.get("seq", count))

    def append(self, event_body: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            sanitized_body = redact_sensitive(event_body, self._redact_keys, self._redact_query_params)
            payload = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "alg": self._alg,
                **sanitized_body,
            }
            event_hash = compute_event_hash(self._last_hash, payload, self._hmac_key)
            record = {
                **payload,
                "prev_hash": self._last_hash,
                "event_hash": event_hash,
            }
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
                fh.flush()
                if self._fsync:
                    os.fsync(fh.fileno())

            self._last_hash = event_hash
            self._emit_anchor_locked()

            if self.siem_alert_path and event_body.get("action") in ("BLOCKED", "KILL_SWITCH_ACTIVE"):
                siem_event = {
                    "integration": "agent-edr",
                    "agent_session_id": sanitized_body.get("session_id"),
                    "rule_id": sanitized_body.get("rule_id"),
                    "severity": sanitized_body.get("severity"),
                    "owasp_llm": sanitized_body.get("owasp_llm", ""),
                    "mitre_atlas": sanitized_body.get("mitre_atlas", ""),
                    "tool": sanitized_body.get("tool"),
                    "action": sanitized_body.get("action"),
                    "reason": sanitized_body.get("reason"),
                    "audit_event_hash": event_hash,
                    "alg": self._alg,
                    "timestamp_utc": payload["timestamp_utc"],
                }
                with self.siem_alert_path.open("a", encoding="utf-8") as sf:
                    sf.write(json.dumps(siem_event) + "\n")
                    sf.flush()

            return record


def verify_audit_chain(
    log_path: str | Path,
    hmac_key: bytes | str | None = None,
    anchor_path: str | Path | None = None,
) -> tuple[bool, int, str]:
    """
    Verify every entry in the hash-chained JSONL log.
    Checks JSON validity, monotonic sequence numbers, prev_hash linkage, algorithm consistency,
    cryptographic digest (HMAC-SHA256 when `hmac_key` is provided, SHA-256 otherwise), and
    optional external anchor checkpoint (detects tail truncation of the last N lines).
    Returns (is_valid, checked_entries, message).
    """
    path = Path(log_path)
    if not path.exists():
        return False, 0, f"Audit log not found: {path}"

    key_bytes = _normalize_key(hmac_key)
    expected_alg = "HMAC-SHA256" if key_bytes is not None else "SHA-256"
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH
    hashes_by_seq: dict[int, str] = {}

    for idx, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, idx, f"Corrupted JSON at entry #{idx}: {exc}"

        recorded_seq = record.get("seq")
        if recorded_seq != idx:
            return False, idx, f"Sequence mismatch at entry #{idx}: expected {idx}, got {recorded_seq}."

        recorded_alg = record.get("alg", "SHA-256")
        if key_bytes is not None and recorded_alg != "HMAC-SHA256":
            return False, idx, f"Algorithm downgrade detected at entry #{idx}: expected {expected_alg}, got {recorded_alg}."

        recorded_prev = record.get("prev_hash")
        recorded_hash = record.get("event_hash")
        if recorded_prev != expected_prev:
            return False, idx, f"Chain break at entry #{idx}: prev_hash mismatch (possible deletion/reordering)."

        payload = {k: v for k, v in record.items() if k not in ("prev_hash", "event_hash")}
        recomputed = compute_event_hash(expected_prev, payload, key_bytes)
        if not isinstance(recorded_hash, str) or not hmac.compare_digest(recomputed, recorded_hash):
            return False, idx, f"Tampering detected at entry #{idx}: event_hash mismatch."

        hashes_by_seq[idx] = recorded_hash
        expected_prev = recorded_hash

    if anchor_path is not None:
        a_path = Path(anchor_path)
        if not a_path.exists():
            return False, len(lines), f"Anchor checkpoint not found: {a_path}"
        try:
            anchor = json.loads(a_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return False, len(lines), f"Corrupted anchor checkpoint: {exc}"

        anchor_body = {k: v for k, v in anchor.items() if k != "hmac"}
        if key_bytes is not None:
            canonical = json.dumps(anchor_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected_mac = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()
            recorded_mac = anchor.get("hmac", "")
            if not isinstance(recorded_mac, str) or not hmac.compare_digest(expected_mac, recorded_mac):
                return False, len(lines), "Anchor checkpoint HMAC verification failed."

        anchor_seq = int(anchor.get("seq", 0))
        anchor_hash = str(anchor.get("head_hash", ""))
        if len(lines) < anchor_seq:
            return False, len(lines), f"Tail truncation detected: log has {len(lines)} entries, anchor expects >= {anchor_seq}."
        if anchor_seq > 0 and not hmac.compare_digest(hashes_by_seq.get(anchor_seq, ""), anchor_hash):
            return False, anchor_seq, f"Anchor mismatch at entry #{anchor_seq}: head_hash does not match checkpoint."

    return True, len(lines), f"Audit chain intact ({len(lines)} entries verified, alg={expected_alg})."

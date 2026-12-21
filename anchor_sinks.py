"""
anchor_sinks.py - Stdlib off-box anchor sinks for audit-chain checkpoints.

Ships signed anchor records (seq, head_hash, alg, timestamp_utc, hmac) off the host so an
attacker with local disk access cannot truncate both the audit log and its checkpoint.
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.request
from collections.abc import Callable
from typing import Any

AnchorSink = Callable[[dict[str, Any]], None]


def build_webhook_anchor_sink(
    url: str,
    *,
    bearer_token: str | None = None,
    timeout: float = 3.0,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> AnchorSink:
    """Return an AnchorSink that POSTs JSON checkpoints to an HTTPS webhook / SIEM collector."""
    if not url.startswith("https://"):
        raise ValueError("Webhook anchor sink URL must use https://.")

    def _send(anchor: dict[str, Any]) -> None:
        headers = {"Content-Type": "application/json"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        req = urllib.request.Request(
            url,
            data=json.dumps(anchor, sort_keys=True).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with opener(req, timeout=timeout) as resp:
            resp.read()

    return _send


def build_syslog_anchor_sink(
    host: str,
    port: int = 514,
    *,
    use_tls: bool = True,
    timeout: float = 3.0,
    socket_factory: Callable[..., socket.socket] = socket.create_connection,
) -> AnchorSink:
    """Return an AnchorSink that ships JSON checkpoints as syslog-framed TCP/TLS messages."""

    def _send(anchor: dict[str, Any]) -> None:
        payload = json.dumps(anchor, sort_keys=True, separators=(",", ":"))
        frame = f"<134>1 {anchor.get('timestamp_utc', '-')} agent-edr audit-anchor - - - {payload}\n".encode()
        sock = socket_factory((host, port), timeout=timeout)
        try:
            if use_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(frame)
        finally:
            sock.close()

    return _send


def build_composite_anchor_sink(*sinks: AnchorSink) -> AnchorSink:
    """Fan out checkpoints to multiple sinks in order."""
    active = [s for s in sinks if s is not None]

    def _send(anchor: dict[str, Any]) -> None:
        errors: list[Exception] = []
        for sink in active:
            try:
                sink(anchor)
            except Exception as exc:  # noqa: BLE001 - fan out to remaining sinks before raising
                errors.append(exc)
        if errors:
            raise RuntimeError(f"{len(errors)} anchor sink(s) failed: {errors[0]}")

    return _send

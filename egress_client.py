"""
egress_client.py - IP-pinned HTTP(S) egress client with manual redirect re-validation.

Eliminates DNS-rebinding TOCTOU by resolving each hostname once, validating every IP is
globally routable, and connecting directly to the pinned IP while preserving TLS SNI and
certificate hostname verification. Redirect targets are re-evaluated by PolicyEngine.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from policy_engine import PolicyEngine, _is_non_public_ip

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class EgressBlockedError(PermissionError):
    """Raised when an initial URL, resolved IP, or redirect target violates policy."""


@dataclass
class FetchResponse:
    url: str
    pinned_ip: str
    status: int
    headers: dict[str, str]
    body: bytes


ConnectionFactory = Callable[[str, int, str, bool, float], http.client.HTTPConnection]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects TCP directly to `pinned_ip` while verifying TLS cert for `sni_hostname`."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        sni_hostname: str,
        timeout: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host=sni_hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


def default_connection_factory(
    pinned_ip: str,
    port: int,
    hostname: str,
    use_tls: bool,
    timeout: float,
) -> http.client.HTTPConnection:
    if use_tls:
        ctx = ssl.create_default_context()
        return _PinnedHTTPSConnection(pinned_ip, port, hostname, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout)


def _select_validated_ip(engine: PolicyEngine, hostname: str) -> str:
    resolved = engine.dns_resolver(hostname)
    if not resolved:
        raise EgressBlockedError(f"DNS verification failed closed: unable to resolve '{hostname}'.")
    bad = [ip for ip in resolved if _is_non_public_ip(ip)]
    if bad:
        raise EgressBlockedError(f"DNS rebinding blocked: '{hostname}' resolved to non-public IP(s).")
    return resolved[0]


def safe_http_fetch(
    url: str,
    engine: PolicyEngine,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    max_redirects: int = 3,
    max_body_bytes: int = 1_048_576,
    timeout: float = 5.0,
    connection_factory: ConnectionFactory = default_connection_factory,
) -> FetchResponse:
    """
    Fetch `url` using policy validation, IP pinning (no DNS TOCTOU), and manual
    redirect validation (each hop must pass PolicyEngine independently).
    """
    current_url = url
    req_headers = dict(headers or {})

    for hop in range(max_redirects + 1):
        decision = engine.evaluate("http_fetch", {"url": current_url})
        if not decision.allowed:
            raise EgressBlockedError(f"{decision.rule_id}: {decision.reason}")

        parsed = urlparse(current_url)
        hostname = (parsed.hostname or "").lower()
        use_tls = parsed.scheme.lower() == "https"
        port = parsed.port or (443 if use_tls else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        pinned_ip = _select_validated_ip(engine, hostname)
        conn = connection_factory(pinned_ip, port, hostname, use_tls, timeout)
        try:
            send_headers = {**req_headers, "Host": hostname}
            conn.request(method, path, headers=send_headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status

            if status in _REDIRECT_STATUSES:
                location = resp_headers.get("location")
                if not location:
                    raise EgressBlockedError("Redirect response missing Location header.")
                if hop >= max_redirects:
                    raise EgressBlockedError(f"Exceeded max redirects ({max_redirects}).")
                next_url = urljoin(current_url, location)
                next_parsed = urlparse(next_url)
                next_port = next_parsed.port or (443 if next_parsed.scheme.lower() == "https" else 80)
                if (
                    next_parsed.scheme.lower() != parsed.scheme.lower()
                    or (next_parsed.hostname or "").lower() != hostname
                    or next_port != port
                ):
                    req_headers = {
                        k: v
                        for k, v in req_headers.items()
                        if k.lower() not in ("authorization", "cookie", "proxy-authorization")
                    }
                current_url = next_url
                continue

            body = resp.read(max_body_bytes + 1)
            if len(body) > max_body_bytes:
                raise EgressBlockedError(f"Response body exceeded limit ({max_body_bytes} bytes).")

            return FetchResponse(
                url=current_url,
                pinned_ip=pinned_ip,
                status=status,
                headers=resp_headers,
                body=body,
            )
        finally:
            conn.close()

    raise EgressBlockedError(f"Exceeded max redirects ({max_redirects}).")

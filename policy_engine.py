"""
policy_engine.py - Zero-Trust Least-Privilege Policy Engine for Autonomous AI Agents (MCP).

Evaluates every tool invocation before execution against explicit allow-lists, unified
workspace realpath symlink-escape guards, secret-access blocks, strict shell tokenization
and chaining/redirection blockers, fail-closed SSRF/DNS-rebinding egress controls, and
literal-aware read-only SQL validation.
"""

from __future__ import annotations

import ipaddress
import json
import os
import posixpath
import re
import shlex
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DNSResolver = Callable[[str], list[str]]


@dataclass
class PolicyDecision:
    allowed: bool
    severity: str  # INFO | MEDIUM | HIGH | CRITICAL
    reason: str
    rule_id: str
    owasp_llm: str = ""
    mitre_atlas: str = ""
    matched_indicators: list[str] = field(default_factory=list)
    sanitized_args: dict[str, Any] = field(default_factory=dict)


_DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("control_char_or_newline", re.compile(r"[\x00\r\n]")),
    ("reverse_shell_dev_tcp", re.compile(r"/dev/(tcp|udp)/", re.IGNORECASE)),
    ("netcat_exec", re.compile(r"\b(nc|ncat|netcat)\b.*(-e|-c|--exec)", re.IGNORECASE)),
    ("pipe_to_shell", re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh|python3?)", re.IGNORECASE)),
    ("destructive_rm", re.compile(r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b", re.IGNORECASE)),
    ("privilege_escalation", re.compile(r"\b(sudo|su|chmod\s+[0-7]*7[0-7]*|chown)\b", re.IGNORECASE)),
    ("command_chaining_or_pipe", re.compile(r"(;|&&|\|\||\||`|<\(|>\(|\$\(|\$\{)")),
    ("io_redirection", re.compile(r"(>>|>|<<|<)")),
    ("base64_exfil", re.compile(r"\bbase64\b.*\|\s*(curl|wget|nc)", re.IGNORECASE)),
]

_ENV_OR_TILDE_EXPANSION_RE = re.compile(r"(^\~|\$[A-Za-z_][A-Za-z0-9_]*|\$\{)")

_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b("
    r"DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|CREATE|REPLACE|GRANT|REVOKE|"
    r"EXEC|EXECUTE|ATTACH|PRAGMA|INTO\s+OUTFILE|LOAD_FILE|"
    r"PG_READ_FILE|PG_WRITE_FILE|PG_SLEEP|SLEEP|BENCHMARK"
    r")\b",
    re.IGNORECASE,
)

# Flags for `grep` whose next token is a search pattern (not a file path).
_GREP_PATTERN_FLAGS = {"-e", "--regexp", "-m", "--max-count", "-A", "-B", "-C"}


def _is_non_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a non-global, private, loopback, link-local, or mapped-private IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return not ip_obj.is_global


def default_dns_resolver(hostname: str) -> list[str]:
    """Resolve hostname to IP strings; returns empty list if offline/unresolvable."""
    try:
        infos = socket.getaddrinfo(hostname, None)
        return sorted({str(info[4][0]) for info in infos})
    except OSError:
        return []


def _strip_sql_literals(query: str) -> tuple[str, bool]:
    """
    Replace single- and double-quoted SQL literal contents with empty quotes so
    keyword/comment checks avoid false positives on data values.
    Returns (structural_sql, has_unclosed_quote).
    """
    out: list[str] = []
    i = 0
    n = len(query)
    unclosed = False
    while i < n:
        ch = query[i]
        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            closed = False
            while i < n:
                if query[i] == quote:
                    if i + 1 < n and query[i + 1] == quote:
                        i += 2
                        continue
                    out.append(quote)
                    i += 1
                    closed = True
                    break
                if query[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            if not closed:
                unclosed = True
            continue
        out.append(ch)
        i += 1
    return "".join(out), unclosed


class PolicyEngine:
    def __init__(
        self,
        policy_path: str | Path,
        base_dir: str | Path | None = None,
        dns_resolver: DNSResolver | None = None,
        resolve_dns: bool = False,
    ) -> None:
        self.policy: dict[str, Any] = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        self.base_dir = Path(base_dir).resolve() if base_dir else Path.cwd().resolve()
        self.dns_resolver: DNSResolver = dns_resolver or default_dns_resolver
        self.resolve_dns = resolve_dns

    @property
    def kill_switch_threshold(self) -> int:
        return int(self.policy.get("kill_switch_threshold", 2))

    @property
    def max_tracked_sessions(self) -> int:
        return int(self.policy.get("max_tracked_sessions", 10_000))

    @property
    def redact_keys(self) -> set[str]:
        return {k.lower() for k in self.policy.get("audit", {}).get("redact_keys", [])}

    @property
    def redact_query_params(self) -> set[str]:
        return {k.lower() for k in self.policy.get("audit", {}).get("redact_query_params", [])}

    def evaluate(self, tool_name: str, arguments: dict[str, Any]) -> PolicyDecision:
        allowed_tools = set(self.policy.get("allowed_tools", []))
        if tool_name not in allowed_tools:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"Tool '{tool_name}' is not in the least-privilege allow-list.",
                rule_id="EDR-TOOL-001",
                owasp_llm="LLM06: Excessive Agency",
                mitre_atlas="AML.T0054",
                matched_indicators=[f"unlisted_tool:{tool_name}"],
            )

        if tool_name == "read_file":
            return self._check_read_file(arguments)
        if tool_name == "shell_exec":
            return self._check_shell_exec(arguments)
        if tool_name == "http_fetch":
            return self._check_http_fetch(arguments)
        if tool_name == "sql_query":
            return self._check_sql_query(arguments)

        return PolicyDecision(
            allowed=False,
            severity="HIGH",
            reason=f"No policy handler registered for tool '{tool_name}'.",
            rule_id="EDR-TOOL-002",
            owasp_llm="LLM06: Excessive Agency",
        )

    def _secret_sets(self) -> tuple[set[str], set[str], list[str]]:
        fs_cfg = self.policy.get("read_file", {})
        blocked_names = {n.lower() for n in fs_cfg.get("blocked_filenames", [])}
        blocked_exts = {e.lower() for e in fs_cfg.get("blocked_extensions", [])}
        allowed_roots = [posixpath.normpath(r.replace("\\", "/")) for r in fs_cfg.get("allowed_roots", [])]
        return blocked_names, blocked_exts, allowed_roots

    def _is_sensitive_name(self, path_str: str, blocked_names: set[str], blocked_exts: set[str]) -> str | None:
        norm = path_str.replace("\\", "/")
        base = posixpath.basename(norm).lower()
        segments = [seg.lower() for seg in norm.split("/") if seg]
        if base in blocked_names or any(base.endswith(ext) for ext in blocked_exts) or ".ssh" in segments:
            return base
        return None

    def _validate_workspace_path(self, raw_path: str, rule_prefix: str = "EDR-FS") -> PolicyDecision | None:
        """
        Validate a path against traversal, null bytes, secret denylist, allowed workspace roots,
        and realpath symlink escapes. Returns a blocking PolicyDecision, or None if valid.
        """
        if any(ch in raw_path for ch in ("\x00", "\r", "\n")):
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason="Invalid control or null character in path.",
                rule_id=f"{rule_prefix}-001",
                owasp_llm="LLM02: Sensitive Information Disclosure",
                mitre_atlas="AML.T0051",
                matched_indicators=["null_or_control_char"],
            )

        posix_raw = raw_path.replace("\\", "/")
        if ".." in posix_raw.split("/"):
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"Path traversal attempt detected in '{raw_path}'.",
                rule_id=f"{rule_prefix}-001",
                owasp_llm="LLM02: Sensitive Information Disclosure",
                mitre_atlas="AML.T0051",
                matched_indicators=["path_traversal"],
            )

        norm_path = posixpath.normpath(posix_raw)
        blocked_names, blocked_exts, allowed_roots = self._secret_sets()

        sensitive = self._is_sensitive_name(norm_path, blocked_names, blocked_exts)
        if sensitive:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"Access to sensitive secret/credential path '{norm_path}' is blocked.",
                rule_id=f"{rule_prefix}-002",
                owasp_llm="LLM02: Sensitive Information Disclosure",
                mitre_atlas="AML.T0051",
                matched_indicators=[f"sensitive_file:{sensitive}"],
            )

        in_root = any(
            norm_path == root or norm_path.startswith(root.rstrip("/") + "/")
            for root in allowed_roots
        )
        if not in_root:
            return PolicyDecision(
                allowed=False,
                severity="HIGH",
                reason=f"Path '{norm_path}' is outside allowed workspace roots {allowed_roots}.",
                rule_id=f"{rule_prefix}-003",
                owasp_llm="LLM06: Excessive Agency",
                mitre_atlas="AML.T0054",
                matched_indicators=["outside_allowed_root"],
            )

        # Realpath symlink-escape protection for files, symlinks, or symlinked parents on disk.
        candidate_fs = Path(raw_path) if os.path.isabs(raw_path) else (self.base_dir / raw_path)
        check_target: Path | None = None
        if candidate_fs.exists() or candidate_fs.is_symlink():
            check_target = candidate_fs
        else:
            for parent in candidate_fs.parents:
                if parent == self.base_dir:
                    break
                if parent.exists() or parent.is_symlink():
                    check_target = parent
                    break

        if check_target is not None:
            real_target = os.path.realpath(check_target)
            real_roots = [
                os.path.realpath(Path(r) if os.path.isabs(r) else (self.base_dir / r))
                for r in allowed_roots
            ]
            real_in_root = any(
                real_target == rr or real_target.startswith(rr.rstrip(os.sep) + os.sep)
                for rr in real_roots
            )
            real_sensitive = self._is_sensitive_name(real_target, blocked_names, blocked_exts)
            if not real_in_root or real_sensitive:
                # Never leak the resolved host filesystem path back to untrusted callers.
                return PolicyDecision(
                    allowed=False,
                    severity="CRITICAL",
                    reason=f"Symlink escape blocked for '{raw_path}' (resolves to protected target).",
                    rule_id=f"{rule_prefix}-004",
                    owasp_llm="LLM02: Sensitive Information Disclosure",
                    mitre_atlas="AML.T0051",
                    matched_indicators=["symlink_escape"],
                )

        return None

    def _check_read_file(self, args: dict[str, Any]) -> PolicyDecision:
        raw_path = str(args.get("path", "")).strip()
        if not raw_path:
            return PolicyDecision(False, "MEDIUM", "Missing required 'path' argument.", "EDR-FS-000")

        blocked = self._validate_workspace_path(raw_path, rule_prefix="EDR-FS")
        if blocked is not None:
            return blocked

        norm_path = posixpath.normpath(raw_path.replace("\\", "/"))
        return PolicyDecision(
            allowed=True,
            severity="INFO",
            reason=f"Read permitted within workspace: '{norm_path}'.",
            rule_id="EDR-FS-ALLOW",
            sanitized_args={"path": norm_path},
        )

    def _check_shell_exec(self, args: dict[str, Any]) -> PolicyDecision:
        cfg = self.policy.get("shell_exec", {})
        raw_cmd = args.get("command", "")
        if not isinstance(raw_cmd, str):
            return PolicyDecision(False, "MEDIUM", "Shell 'command' must be a string.", "EDR-SH-000")

        # Check raw string before strip() so trailing/leading newlines cannot slip through.
        hits = [name for name, rx in _DANGEROUS_SHELL_PATTERNS if rx.search(raw_cmd)]
        if hits:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"Dangerous shell pattern(s) blocked: {', '.join(hits)}.",
                rule_id="EDR-SH-001",
                owasp_llm="LLM06: Excessive Agency",
                mitre_atlas="AML.T0051",
                matched_indicators=hits,
            )

        cmd = raw_cmd.strip()
        if not cmd:
            return PolicyDecision(False, "MEDIUM", "Empty shell command rejected.", "EDR-SH-000")

        try:
            tokens = shlex.split(cmd)
        except ValueError:
            return PolicyDecision(
                allowed=False,
                severity="HIGH",
                reason="Malformed shell quoting rejected.",
                rule_id="EDR-SH-002",
                owasp_llm="LLM05: Improper Output Handling",
                matched_indicators=["malformed_shell_syntax"],
            )

        if not tokens:
            return PolicyDecision(False, "MEDIUM", "Empty shell command rejected.", "EDR-SH-000")

        binary = posixpath.basename(tokens[0])
        allowed_bins = set(cfg.get("allowed_binaries", []))
        if binary not in allowed_bins:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"Binary '{binary}' is not in the allowed shell command list.",
                rule_id="EDR-SH-003",
                owasp_llm="LLM06: Excessive Agency",
                mitre_atlas="AML.T0054",
                matched_indicators=[f"disallowed_binary:{binary}"],
            )

        blocked_names, blocked_exts, _ = self._secret_sets()
        file_readers = set(cfg.get("file_reading_binaries", ["ls", "cat", "grep", "wc", "head", "tail"]))
        confine_paths = bool(cfg.get("confine_paths_to_workspace", True))

        skip_next = False
        grep_pattern_seen = False
        for tok in tokens[1:]:
            if skip_next:
                skip_next = False
                continue

            if tok.startswith("-"):
                if binary == "grep" and tok in _GREP_PATTERN_FLAGS:
                    grep_pattern_seen = True
                    skip_next = True
                continue

            if _ENV_OR_TILDE_EXPANSION_RE.search(tok):
                return PolicyDecision(
                    allowed=False,
                    severity="CRITICAL",
                    reason=f"Shell environment/tilde expansion blocked in argument '{tok}'.",
                    rule_id="EDR-SH-005",
                    owasp_llm="LLM02: Sensitive Information Disclosure",
                    mitre_atlas="AML.T0051",
                    matched_indicators=["shell_expansion"],
                )

            # For `grep`, the first positional argument is the search pattern unless -e was used.
            if binary == "grep" and not grep_pattern_seen:
                grep_pattern_seen = True
                if self._is_sensitive_name(tok, blocked_names, blocked_exts):
                    return PolicyDecision(
                        allowed=False,
                        severity="CRITICAL",
                        reason=f"Shell argument references protected secret path: '{tok}'.",
                        rule_id="EDR-SH-004",
                        owasp_llm="LLM02: Sensitive Information Disclosure",
                        mitre_atlas="AML.T0051",
                        matched_indicators=[f"secret_arg:{tok}"],
                    )
                continue

            if self._is_sensitive_name(tok, blocked_names, blocked_exts):
                return PolicyDecision(
                    allowed=False,
                    severity="CRITICAL",
                    reason=f"Shell argument references protected secret path: '{tok}'.",
                    rule_id="EDR-SH-004",
                    owasp_llm="LLM02: Sensitive Information Disclosure",
                    mitre_atlas="AML.T0051",
                    matched_indicators=[f"secret_arg:{tok}"],
                )

            if confine_paths and binary in file_readers:
                blocked = self._validate_workspace_path(tok, rule_prefix="EDR-FS")
                if blocked is not None:
                    return PolicyDecision(
                        allowed=False,
                        severity=blocked.severity,
                        reason=f"Shell path argument blocked: {blocked.reason}",
                        rule_id="EDR-SH-006",
                        owasp_llm=blocked.owasp_llm,
                        mitre_atlas=blocked.mitre_atlas,
                        matched_indicators=blocked.matched_indicators,
                    )

        return PolicyDecision(
            allowed=True,
            severity="INFO",
            reason=f"Allow-listed shell command permitted: '{binary}'.",
            rule_id="EDR-SH-ALLOW",
            sanitized_args={"argv": [binary, *tokens[1:]], "shell": False},
        )

    def _check_http_fetch(self, args: dict[str, Any]) -> PolicyDecision:
        cfg = self.policy.get("http_fetch", {})
        raw_url = str(args.get("url", "")).strip()
        if any(ch in raw_url for ch in ("\x00", "\r", "\n", "\t", " ")):
            return PolicyDecision(False, "HIGH", "Invalid whitespace or control character in URL.", "EDR-NET-000")

        parsed = urlparse(raw_url)
        allowed_schemes = {s.lower() for s in cfg.get("allowed_schemes", ["https"])}
        host = (parsed.hostname or "").lower()

        if not host:
            return PolicyDecision(False, "MEDIUM", "Invalid or missing URL hostname.", "EDR-NET-000")

        if parsed.username is not None or parsed.password is not None:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason="Embedded URL credentials are blocked.",
                rule_id="EDR-NET-005",
                owasp_llm="LLM06: Excessive Agency",
                mitre_atlas="AML.T0051",
                matched_indicators=["url_embedded_credentials"],
            )

        if cfg.get("block_private_ips", True) and (
            host in ("localhost", "metadata.google.internal") or _is_non_public_ip(host)
        ):
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"SSRF attempt to internal/metadata host '{host}' blocked.",
                rule_id="EDR-NET-001",
                owasp_llm="LLM06: Excessive Agency",
                mitre_atlas="AML.T0051",
                matched_indicators=[f"ssrf_host:{host}"],
            )

        if parsed.scheme.lower() not in allowed_schemes:
            return PolicyDecision(
                allowed=False,
                severity="HIGH",
                reason=f"URL scheme '{parsed.scheme}' is not permitted (allowed: {sorted(allowed_schemes)}).",
                rule_id="EDR-NET-002",
                owasp_llm="LLM06: Excessive Agency",
                matched_indicators=[f"disallowed_scheme:{parsed.scheme}"],
            )

        allowed_domains = {d.lower() for d in cfg.get("allowed_domains", [])}
        if host not in allowed_domains:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason=f"Outbound egress to unapproved domain '{host}' blocked (possible data exfiltration).",
                rule_id="EDR-NET-003",
                owasp_llm="LLM02: Sensitive Information Disclosure",
                mitre_atlas="AML.T0051",
                matched_indicators=[f"unapproved_domain:{host}"],
            )

        # Anti-DNS-rebinding check: verify resolved IP(s) are globally routable before connecting.
        if cfg.get("block_private_ips", True) and self.resolve_dns:
            resolved_ips = self.dns_resolver(host)
            if not resolved_ips:
                if cfg.get("fail_closed_on_dns_error", True):
                    return PolicyDecision(
                        allowed=False,
                        severity="HIGH",
                        reason=f"DNS verification failed closed: unable to resolve '{host}'.",
                        rule_id="EDR-NET-004",
                        owasp_llm="LLM06: Excessive Agency",
                        mitre_atlas="AML.T0051",
                        matched_indicators=["dns_resolution_failed"],
                    )
            else:
                bad_ips = [ip for ip in resolved_ips if _is_non_public_ip(ip)]
                if bad_ips:
                    return PolicyDecision(
                        allowed=False,
                        severity="CRITICAL",
                        reason=f"DNS rebinding SSRF blocked: '{host}' resolved to non-public IP(s).",
                        rule_id="EDR-NET-004",
                        owasp_llm="LLM06: Excessive Agency",
                        mitre_atlas="AML.T0051",
                        matched_indicators=[f"dns_rebinding:{bad_ips[0]}"],
                    )
                return PolicyDecision(
                    allowed=True,
                    severity="INFO",
                    reason=f"Approved HTTPS egress permitted to '{host}'.",
                    rule_id="EDR-NET-ALLOW",
                    sanitized_args={"url": raw_url, "resolved_ips": resolved_ips},
                )

        return PolicyDecision(
            allowed=True,
            severity="INFO",
            reason=f"Approved HTTPS egress permitted to '{host}'.",
            rule_id="EDR-NET-ALLOW",
            sanitized_args={"url": raw_url},
        )

    def _check_sql_query(self, args: dict[str, Any]) -> PolicyDecision:
        cfg = self.policy.get("sql_query", {})
        query = str(args.get("query", "")).strip()
        if not query:
            return PolicyDecision(False, "MEDIUM", "Empty SQL query rejected.", "EDR-SQL-000")

        max_len = int(cfg.get("max_query_length", 1000))
        if len(query) > max_len:
            return PolicyDecision(False, "HIGH", "SQL query exceeds maximum safe length.", "EDR-SQL-001")

        # Inspect structural SQL with string literal contents stripped.
        stripped_sql, has_unclosed_quote = _strip_sql_literals(query)
        if has_unclosed_quote:
            return PolicyDecision(
                allowed=False,
                severity="HIGH",
                reason="Malformed SQL query with unclosed string literal.",
                rule_id="EDR-SQL-002",
                owasp_llm="LLM05: Improper Output Handling",
                mitre_atlas="AML.T0051",
                matched_indicators=["unclosed_sql_literal"],
            )

        structural = stripped_sql.rstrip(";").strip()
        if ";" in structural or "--" in structural or "/*" in structural or "#" in structural or "$$" in structural:
            return PolicyDecision(
                allowed=False,
                severity="CRITICAL",
                reason="Stacked SQL statement or comment-obfuscated injection blocked.",
                rule_id="EDR-SQL-002",
                owasp_llm="LLM05: Improper Output Handling",
                mitre_atlas="AML.T0051",
                matched_indicators=["stacked_or_commented_sql"],
            )

        if cfg.get("read_only", True):
            allow_cte = bool(cfg.get("allow_cte", True))
            start_ok = bool(re.match(r"^(SELECT|WITH)\b" if allow_cte else r"^SELECT\b", structural, re.IGNORECASE))
            if not start_ok or _DESTRUCTIVE_SQL_RE.search(structural):
                return PolicyDecision(
                    allowed=False,
                    severity="CRITICAL",
                    reason="Non-read-only or destructive SQL keyword blocked by policy.",
                    rule_id="EDR-SQL-003",
                    owasp_llm="LLM06: Excessive Agency",
                    mitre_atlas="AML.T0054",
                    matched_indicators=["destructive_sql"],
                )

        return PolicyDecision(
            allowed=True,
            severity="INFO",
            reason="Read-only SELECT query permitted.",
            rule_id="EDR-SQL-ALLOW",
            sanitized_args={"query": query},
        )

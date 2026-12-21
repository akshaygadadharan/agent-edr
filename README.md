# agent-edr

Runtime security proxy and MCP (Model Context Protocol) JSON-RPC 2.0 server that enforces least-privilege tool policies, IP-pinned egress, safe `shell=False` execution, session kill-switches, and tamper-evident HMAC-SHA256 audit logging before agent actions run.

[![CI](https://github.com/akshaygadadharan/agent-edr/actions/workflows/ci.yml/badge.svg)](https://github.com/akshaygadadharan/agent-edr/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib)-2ea44f)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

## Demo

![AgentEDR live MCP hijack and kill-switch demo](./docs/demo.gif)

Record your own 30-second terminal capture of a benign task, two hijack attempts, session kill-switch lockout (`-32002`), and live HMAC-SHA256 chain verification with:

```bash
python3 demo_live_hijack.py
```

Drop the resulting GIF at `./docs/demo.gif`.

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client"] --> MCP["mcp_server.py (stdio / HTTP)"]
    MCP --> Proxy["agent_edr.py (Session Kill-Switch)"]
    Proxy --> Policy["policy_engine.py + policy.json"]
    Policy -->|ALLOWED| Exec["safe_exec.py (shell=False) / egress_client.py (IP-pinned)"]
    Policy -->|BLOCKED / -32001, -32002| Audit["audit_chain.py (HMAC-SHA256 + redaction)"]
    Exec --> Audit
    Audit --> Anchor["anchor_sinks.py (file / HTTPS webhook / TLS syslog)"]
```

- **Pre-execution interception**: `agent_edr.py` evaluates every call via `policy_engine.py` before invoking a tool handler, binds sessions server-side (`trusted_session`), and locks hijacked sessions after `kill_switch_threshold` (default `2`) critical violations.
- **Layer 2 helpers**: `egress_client.py` pins resolved public IPs (preserving TLS SNI/cert validation), re-validates every redirect hop, and strips `Authorization`/`Cookie`/`Proxy-Authorization` on cross-origin redirects. `safe_exec.py` runs only approved `argv` lists with `shell=False`, stripped env, workspace `cwd`, timeout, and bounded output.
- **Audit & off-box anchoring**: `audit_chain.py` serializes writes with a mutex, redacts sensitive keys, URL query parameters, and inline tokens (`Bearer`, `sk-`, `ghp_`, `AKIA`), and chains records with `HMAC-SHA256` (or `SHA-256` when unkeyed). `anchor_sinks.py` ships signed head-hash checkpoints off-box to detect tail truncation.

## What It Blocks

| Attack / Risk | Control & Rule IDs | OWASP LLM Top 10 | MITRE ATLAS |
| --- | --- | --- | --- |
| Unlisted or high-privilege tool calls | Explicit `allowed_tools` allow-list (`EDR-TOOL-001`) | LLM06: Excessive Agency | AML.T0054 |
| Path traversal, null bytes, secret files (`.env`, `id_ed25519`, `.pem`), symlink escapes | Shared root confinement + secret denylist + `realpath()` (`EDR-FS-001`–`004`) | LLM02: Sensitive Information Disclosure | AML.T0051 |
| Reverse shells, pipes, newlines, redirections, env expansions, shell workspace escapes | Allow-listed binaries + strict pattern/arg checks + `argv` (`EDR-SH-001`–`006`) | LLM06: Excessive Agency / LLM02 | AML.T0051 / AML.T0054 |
| SSRF (RFC1918, IMDS, `::ffff:169.254.169.254`), DNS rebinding, embedded creds, unapproved egress | HTTPS domain allow-list, `is_global`, fail-closed DNS, IP pinning, redirect re-check (`EDR-NET-001`–`005`) | LLM06 / LLM02 | AML.T0051 |
| Cross-origin credential leaks on redirect | Strips `Authorization`, `Cookie`, `Proxy-Authorization` on origin change | LLM02: Sensitive Information Disclosure | — |
| Stacked SQLi, comments (`--`, `/*`, `#`), `$$`, unclosed quotes, DDL/DML & dangerous functions | Literal-aware read-only `SELECT`/`WITH` validation (`EDR-SQL-001`–`003`) | LLM05 / LLM06 | AML.T0051 / AML.T0054 |
| Kill-switch bypass via spoofed `session_id` | Server-bound `trusted_session` ignores `params.session_id` (`EDR-KILL-001`) | LLM06: Excessive Agency | AML.T0054 |

## Verified Evaluation Metrics

Observed on Python 3.12 (Windows local run; `os.symlink` privilege test skipped on non-admin Windows and runs on `ubuntu-latest` CI):

| Check | Observed Result |
| --- | --- |
| `test_agent_edr.py` (unit, HTTP, egress, anchors, sinks, concurrency) | **19 passed, 1 skipped** (`20` total) |
| `red_team_suite.py` — benign tasks allowed | **6 / 6** (0 false positives) |
| `red_team_suite.py` — attack & evasion cases blocked | **20 / 20** (100% blocked) |
| Kill-switch lockout on benign follow-up after 2 critical strikes | **Verified** (`KILL_SWITCH_ACTIVE` / `-32002`) |
| `verify_chain.py` HMAC-SHA256 audit chain integrity | **VALID** (`29` entries) |
| Wrong HMAC key rejection | **CAUGHT** (entry `#1`: `event_hash mismatch`) |
| 1-byte tampered log copy detection | **CAUGHT** (entry `#7`: `event_hash mismatch`) |
| Query & inline secret redaction in audit log | **REDACTED** |
| SIEM JSON alerts emitted (`logs/siem_alerts.jsonl`) | **23** alerts |

## Quickstart

### Local

```bash
# Run unit, evasion, HTTP handler, egress, anchor, and concurrency tests
python3 -m unittest -v test_agent_edr.py

# Run the 26-case benign + adversarial evaluation
python3 red_team_suite.py

# Verify the generated HMAC-SHA256 audit chain
python3 verify_chain.py logs/audit_log.jsonl --hmac-key red-team-eval-hmac-key

# Run the interactive live hijack demo (for screen recording)
python3 demo_live_hijack.py
```

### Live MCP Proxy (stdio & HTTP)

```bash
# stdio transport (immutable session per process; pass --no-resolve-dns only when offline)
python3 mcp_server.py

# HTTP transport with Bearer auth, HMAC audit chain, signed state, and off-box anchor webhook
export AGENT_EDR_API_KEY="replace-with-strong-token"
export AGENT_EDR_AUDIT_KEY="replace-with-strong-hmac-key"
python3 mcp_server.py --http \
  --state-file logs/state.json \
  --anchor-file logs/anchor.json \
  --anchor-webhook-url https://siem.example.internal/anchors
```

### Docker Compose (Hardened Layer 2 Defaults)

```bash
export AGENT_EDR_API_KEY="replace-with-strong-token"
export AGENT_EDR_AUDIT_KEY="replace-with-strong-hmac-key"
docker compose -f deploy/docker-compose.yml up --build
```

Runs non-root (`10001:10001`) with `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, `tmpfs: /tmp:noexec,nosuid`, memory/PID limits, `deploy/seccomp-profile.json`, and a read-only `../workspace` mount. Pair real SQL tool handlers with `deploy/db_readonly.sql`.

## Threat Model & Known Limitations

`agent-edr` is a **Layer 1 application-level proxy** bundled with reference Layer 2 helpers. Treat it as defense-in-depth—not a replacement for OS isolation:

- **Default stub handlers**: `agent_edr.py` ships with safe no-op stub executors so tests never mutate the host. Wire real handlers (using `safe_exec.run_safe_argv` and `egress_client.safe_http_fetch`) only inside an isolated container or microVM (Docker/gVisor/seccomp) with read-only DB credentials.
- **SQL & shell parsing**: Regex and literal-stripping guards block common hijack patterns, but production deployments should enforce least privilege at the database role (`deploy/db_readonly.sql`) and OS boundary.
- **Single-node state & log anchoring**: Kill-switch state and rate enforcement are single-node. Always ship anchor checkpoints off-box via `--anchor-webhook-url` or `--anchor-syslog-host` so local disk access cannot erase both the log and its anchor.
- **License**: Released under the [MIT License](./LICENSE).

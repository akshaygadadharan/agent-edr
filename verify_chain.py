"""
verify_chain.py - CLI tool to verify the integrity of an AgentEDR audit log.

Usage:
  python3 verify_chain.py [path/to/audit_log.jsonl] [--hmac-key KEY] [--anchor path/to/anchor.json]
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from audit_chain import verify_audit_chain


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify AgentEDR audit log hash chain integrity")
    parser.add_argument(
        "log_path",
        nargs="?",
        default=str(Path(__file__).parent / "logs" / "audit_log.jsonl"),
        help="Path to audit_log.jsonl",
    )
    parser.add_argument(
        "--hmac-key",
        default=os.environ.get("AGENT_EDR_AUDIT_KEY"),
        help="Optional HMAC-SHA256 key (defaults to AGENT_EDR_AUDIT_KEY env var)",
    )
    parser.add_argument(
        "--anchor",
        default=None,
        help="Optional external anchor checkpoint JSON file (detects tail truncation)",
    )
    args = parser.parse_args()
    target = Path(args.log_path)
    ok, count, msg = verify_audit_chain(target, hmac_key=args.hmac_key, anchor_path=args.anchor)
    status = "VALID" if ok else "TAMPERED"
    print(f"[{status}] {msg} (checked: {count}, file: {target})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

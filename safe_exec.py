"""
safe_exec.py - Minimal safe subprocess runner consuming PolicyEngine `sanitized_args`.

Enforces shell=False, explicit workspace cwd, minimal stripped environment variables,
closed file descriptors, timeout, and bounded output capture. Pair with container/seccomp
isolation in production (see deploy/).
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from policy_engine import PolicyDecision

_MINIMAL_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LC_ALL": "C",
    "LANG": "C",
}


@dataclass
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False


def run_safe_argv(
    decision: PolicyDecision,
    workspace_dir: str | Path,
    *,
    timeout: float = 5.0,
    max_output_bytes: int = 65_536,
) -> ExecResult:
    """
    Execute an already-approved shell_exec PolicyDecision using shell=False.
    Refuses to run unless the decision is allowed and explicitly carries `argv` + `shell=False`.
    """
    if not decision.allowed:
        raise PermissionError(f"Refusing to execute blocked decision ({decision.rule_id}).")

    argv = decision.sanitized_args.get("argv")
    use_shell = decision.sanitized_args.get("shell")
    if use_shell is not False or not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        raise ValueError("Decision does not contain validated argv tokens with shell=False.")

    cwd = Path(workspace_dir).resolve()
    proc = subprocess.run(
        argv,
        shell=False,
        cwd=str(cwd),
        env=_MINIMAL_ENV,
        capture_output=True,
        timeout=timeout,
        close_fds=True,
        check=False,
    )

    out_bytes = proc.stdout[: max_output_bytes + 1]
    err_bytes = proc.stderr[: max_output_bytes + 1]
    truncated = len(out_bytes) > max_output_bytes or len(err_bytes) > max_output_bytes

    return ExecResult(
        returncode=proc.returncode,
        stdout=out_bytes[:max_output_bytes].decode("utf-8", errors="replace"),
        stderr=err_bytes[:max_output_bytes].decode("utf-8", errors="replace"),
        truncated=truncated,
    )

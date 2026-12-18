#!/usr/bin/env python3
"""Client CLI for executing host commands through a running sandgate daemon."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
import uuid
from typing import Optional, Tuple

HEARTBEAT_MAX_AGE_SECONDS = 20.0


def resolve_base_dir(cli_dir: Optional[str] = None) -> Path:
    if cli_dir:
        return Path(os.path.expanduser(cli_dir))
    env_dir = os.environ.get("SANDGATE_DIR")
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    # If invoked as <runtime_dir>/run.py, prefer that sibling runtime directory.
    script_dir = Path(__file__).resolve().parent
    if (script_dir / "queue").is_dir() or (script_dir / "heartbeat.json").is_file():
        return script_dir
    return Path.home() / "sandgate"


def check_daemon_alive(base_dir: Path, max_age: float = HEARTBEAT_MAX_AGE_SECONDS) -> Tuple[bool, str]:
    hb_file = base_dir / "heartbeat.json"
    if not hb_file.is_file():
        return False, f"heartbeat.json not found in {base_dir}"
    try:
        data = json.loads(hb_file.read_text(encoding="utf-8"))
        age = time.time() - float(data.get("ts", 0))
        if age > max_age:
            return False, f"daemon heartbeat is stale ({age:.0f}s ago)"
        return True, f"pid={data.get('pid')} version={data.get('version', 'unknown')}"
    except Exception as exc:
        return False, f"failed to read heartbeat: {exc}"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute a command on the host machine via sandgate."
    )
    parser.add_argument(
        "--dir",
        dest="sandgate_dir",
        default=None,
        help="sandgate base directory (default: $SANDGATE_DIR, sibling runtime dir, or ~/sandgate)",
    )
    parser.add_argument(
        "--cwd",
        default=None,
        help="Working directory on the host (default: daemon default_cwd / host $HOME)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Command timeout in seconds (default: 120, max: 600)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print full result JSON instead of raw stdout/stderr",
    )
    parser.add_argument(
        "--no-heartbeat-check",
        action="store_true",
        help="Skip daemon heartbeat liveness check before submitting",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute")
    args = parser.parse_args(argv)

    cmd_parts = list(args.command)
    if cmd_parts and cmd_parts[0] == "--":
        cmd_parts = cmd_parts[1:]
    command = " ".join(cmd_parts).strip()
    if not command:
        print("Error: no command provided.", file=sys.stderr)
        return 2

    base_dir = resolve_base_dir(args.sandgate_dir)
    if not args.no_heartbeat_check:
        alive, detail = check_daemon_alive(base_dir)
        if not alive:
            print(
                f"Error: sandgate daemon is not running ({detail}).\n"
                f"Run scripts/install.sh from the sandgate repository to start it.",
                file=sys.stderr,
            )
            return 125

    queue_dir = base_dir / "queue"
    results_dir = base_dir / "results"
    queue_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    req_id = f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
    payload: dict[str, object] = {
        "cmd": command,
        "timeout": args.timeout,
    }
    if args.cwd:
        payload["cwd"] = args.cwd

    tmp_path = queue_dir / f".{req_id}.json.tmp"
    final_path = queue_dir / f"{req_id}.json"
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, final_path)

    result_path = results_dir / f"{req_id}.json"
    # Allow extra 70s buffer for optional 60s confirmation dialog + I/O overhead.
    deadline = time.time() + max(1.0, args.timeout) + 70.0

    while time.time() < deadline:
        if result_path.is_file():
            try:
                result = json.loads(result_path.read_text(encoding="utf-8"))
            except Exception:
                time.sleep(0.1)
                continue

            if args.as_json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                stdout = result.get("stdout") or ""
                stderr = result.get("stderr") or ""
                if stdout:
                    sys.stdout.write(stdout)
                    sys.stdout.flush()
                if stderr:
                    sys.stderr.write(stderr)
                    if not stderr.endswith("\n"):
                        sys.stderr.write("\n")
                    sys.stderr.flush()
                elif result.get("error"):
                    sys.stderr.write(str(result["error"]) + "\n")
                    sys.stderr.flush()

            status = result.get("status")
            exit_code = result.get("exit_code")
            if isinstance(exit_code, int):
                return exit_code
            if status == "timeout":
                return 124
            if status in ("blocked", "rejected"):
                return 126
            return 0 if status == "ok" else 1
        time.sleep(0.1)

    print(f"Error: timed out waiting for sandgate result ({req_id}).", file=sys.stderr)
    return 124


if __name__ == "__main__":
    sys.exit(main())

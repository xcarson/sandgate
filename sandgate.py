#!/usr/bin/env python3
"""sandgate: File-queue-based local command execution and audit daemon.

Bridges sandboxed AI agents and the host machine through an audited,
rate-cleanable filesystem dropbox with layered safety controls.
"""

from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

__version__ = "0.2.0"


def _default_shell() -> str:
    env_shell = os.environ.get("SANDGATE_SHELL")
    if env_shell:
        return env_shell
    for candidate in ("/bin/zsh", "/bin/bash", "/bin/sh"):
        if os.path.exists(candidate):
            return candidate
    return "/bin/sh"


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        val = float(raw)
        return val if val > 0 else default
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


HOME_DIR = Path.home()
BASE_DIR = Path(os.path.expanduser(os.environ.get("SANDGATE_DIR", str(HOME_DIR / "sandgate"))))
QUEUE_DIR = BASE_DIR / "queue"
RESULTS_DIR = BASE_DIR / "results"
AUDIT_DIR = BASE_DIR / "audit"
CONFIG_PATH = Path(
    os.path.expanduser(
        os.environ.get("SANDGATE_CONFIG", str(HOME_DIR / ".config" / "sandgate" / "config.json"))
    )
)
RUN_CLIENT_SOURCE = Path(
    os.path.expanduser(
        os.environ.get("SANDGATE_RUN_CLIENT", str(HOME_DIR / ".local" / "bin" / "sandgate-run"))
    )
)
SHELL_BIN = _default_shell()

POLL_INTERVAL_SECONDS = _env_float("SANDGATE_POLL_INTERVAL", 0.2)
HEARTBEAT_INTERVAL_SECONDS = _env_float("SANDGATE_HEARTBEAT_INTERVAL", 5.0)
CLEANUP_INTERVAL_SECONDS = 600.0  # 10 minutes
DEFAULT_TIMEOUT_SECONDS = _env_float("SANDGATE_DEFAULT_TIMEOUT", 120.0)
MAX_TIMEOUT_SECONDS = _env_float("SANDGATE_MAX_TIMEOUT", 600.0)
MAX_WORKERS = _env_int("SANDGATE_MAX_WORKERS", 4)

RESULT_MAX_BYTES = _env_int("SANDGATE_RESULT_MAX_BYTES", 64 * 1024)  # 64 KB
PREVIEW_MAX_BYTES = _env_int("SANDGATE_PREVIEW_MAX_BYTES", 8 * 1024)  # 8 KB

RESULTS_RETENTION_SECONDS = _env_int("SANDGATE_RESULTS_RETENTION_HOURS", 24) * 3600
AUDIT_RETENTION_SECONDS = _env_int("SANDGATE_AUDIT_RETENTION_DAYS", 30) * 24 * 3600
AUDIT_MAX_TOTAL_BYTES = _env_int("SANDGATE_AUDIT_MAX_MB", 100) * 1024 * 1024

DEFAULT_BLOCKED_PATTERNS = [
    r"(^|[;&|\s])rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/|/\*|~/?|/Users/[^/\s]+/?)(?=\s|[;&|]|$)",
    r"(^|[;&|\s])rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(/|/\*|~/?|/Users/[^/\s]+/?)(?=\s|[;&|]|$)",
    r"(^|[;&|\s])(diskutil\s+erase|mkfs(\.\w+)?\b)",
    r"(^|[;&|\s])dd\s+if=",
    r":\(\)\s*\{\s*:\|:\s*&\s*\};:",
]

BLOCKED_PATTERNS = [re.compile(p, re.MULTILINE) for p in DEFAULT_BLOCKED_PATTERNS]

_running = True
_audit_lock = threading.Lock()
_active_lock = threading.Lock()
_active_jobs: Set[str] = set()


def _handle_signal(signum: int, _frame: Any) -> None:
    global _running
    _running = False
    _log_err(f"Received signal {signum}, shutting down gracefully.")


def _log_err(msg: str) -> None:
    ts = datetime.now().astimezone().isoformat(timespec="seconds")
    sys.stderr.write(f"[{ts}] sandgate: {msg}\n")
    sys.stderr.flush()


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def _today_audit_filename() -> str:
    return f"{datetime.now().strftime('%Y-%m-%d')}.jsonl"


def _file_sha256(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def ensure_directories() -> bool:
    """Ensure base and runtime subdirectories exist with safe ownership and 0700 perms."""
    try:
        if BASE_DIR.is_symlink():
            _log_err(f"Security error: BASE_DIR {BASE_DIR} is a symlink, refusing to use it.")
            return False
        if BASE_DIR.exists():
            st = BASE_DIR.stat()
            if st.st_uid != os.getuid():
                _log_err(f"Security error: BASE_DIR {BASE_DIR} is not owned by uid {os.getuid()}.")
                return False
        else:
            BASE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)

        # Restrict permissions when running under shared locations like /tmp.
        if str(BASE_DIR).startswith("/tmp/") or str(BASE_DIR) == "/tmp":
            os.chmod(BASE_DIR, 0o700)

        for directory in (QUEUE_DIR, RESULTS_DIR, AUDIT_DIR):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)

        # Keep a copy of the client CLI inside BASE_DIR if available.
        if RUN_CLIENT_SOURCE.is_file():
            dst_run = BASE_DIR / "run.py"
            if not dst_run.is_file() or _file_sha256(dst_run) != _file_sha256(RUN_CLIENT_SOURCE):
                tmp_run = BASE_DIR / f".run.py.{os.getpid()}.tmp"
                shutil.copy2(RUN_CLIENT_SOURCE, tmp_run)
                os.chmod(tmp_run, 0o755)
                os.replace(tmp_run, dst_run)
        return True
    except OSError as exc:
        _log_err(f"Failed preparing directories: {exc}")
        return False


def load_config() -> Dict[str, Any]:
    """Load hot-reloaded configuration merged over defaults."""
    cfg: Dict[str, Any] = {
        "default_cwd": str(HOME_DIR),
        "allowed_cwd_prefixes": [],
        "default_timeout_sec": DEFAULT_TIMEOUT_SECONDS,
        "max_timeout_sec": MAX_TIMEOUT_SECONDS,
        "max_output_bytes": RESULT_MAX_BYTES,
        "max_workers": MAX_WORKERS,
        "confirm_high_risk_via_dialog": sys.platform == "darwin",
        "blocked_patterns": list(DEFAULT_BLOCKED_PATTERNS),
        "confirm_patterns": [],
    }
    for path in (CONFIG_PATH, BASE_DIR / "config.json"):
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cfg.update(loaded)
                    break
            except Exception as exc:
                _log_err(f"Warning: failed to parse config {path}: {exc}")
    return cfg


def _match_patterns(cmd: str, patterns: List[str]) -> Optional[str]:
    for pat in patterns:
        if not isinstance(pat, str) or not pat:
            continue
        try:
            if re.search(pat, cmd, re.MULTILINE):
                return pat
        except re.error as exc:
            _log_err(f"Ignoring invalid regex pattern {pat!r}: {exc}")
    return None


def check_blocked(cmd: str, patterns: Optional[List[str]] = None) -> Optional[str]:
    if patterns is not None:
        return _match_patterns(cmd, patterns)
    for pattern in BLOCKED_PATTERNS:
        if pattern.search(cmd):
            return pattern.pattern
    return None


def check_confirm(cmd: str, patterns: List[str]) -> Optional[str]:
    return _match_patterns(cmd, patterns)


def is_cwd_allowed(cwd: str, allowed_prefixes: List[str]) -> bool:
    if not allowed_prefixes:
        return True
    try:
        real_cwd = os.path.realpath(os.path.expanduser(os.path.expandvars(cwd)))
    except OSError:
        return False
    for prefix in allowed_prefixes:
        if not isinstance(prefix, str) or not prefix.strip():
            continue
        real_prefix = os.path.realpath(os.path.expanduser(os.path.expandvars(prefix.strip())))
        if real_cwd == real_prefix or real_cwd.startswith(real_prefix + os.sep):
            return True
    return False


def ask_macos_confirmation(cmd: str, cwd: str) -> bool:
    """Prompt the host user with a native macOS Allow/Deny dialog using safe argv passing."""
    if sys.platform != "darwin":
        return False
    preview = cmd.strip()
    if len(preview) > 220:
        preview = preview[:220] + "..."
    message = (
        "sandgate wants to run a high-risk command:\n\n"
        f"Directory: {cwd}\n"
        f"Command: {preview}"
    )
    script = (
        "on run argv\n"
        "  set msg to item 1 of argv\n"
        '  display dialog msg with title "sandgate Confirmation" '
        'buttons {"Deny", "Allow"} default button "Deny" giving up after 60\n'
        "end run"
    )
    try:
        proc = subprocess.run(
            ["/usr/bin/osascript", "-e", script, "--", message],
            capture_output=True,
            text=True,
            timeout=65,
        )
        return proc.returncode == 0 and "button returned:Allow" in proc.stdout
    except Exception as exc:
        _log_err(f"Confirmation dialog error: {exc}")
        return False


def truncate_bytes(raw: bytes, max_bytes: int) -> Tuple[str, bool]:
    """Decode raw bytes, preserving head + tail if output exceeds max_bytes."""
    total = len(raw)
    if total <= max_bytes:
        return raw.decode("utf-8", errors="replace"), False

    marker = f"\n\n... [output truncated: {total} bytes > {max_bytes} bytes limit] ...\n\n"
    marker_bytes = len(marker.encode("utf-8"))
    if max_bytes <= marker_bytes + 16:
        return raw[:max_bytes].decode("utf-8", errors="replace"), True

    budget = max_bytes - marker_bytes
    head_len = budget // 2
    tail_len = budget - head_len
    head = raw[:head_len].decode("utf-8", errors="ignore")
    tail = raw[-tail_len:].decode("utf-8", errors="ignore")
    return head + marker + tail, True


def atomic_write_json(target: Path, payload: Dict[str, Any]) -> None:
    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    data = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def write_heartbeat() -> None:
    atomic_write_json(
        BASE_DIR / "heartbeat.json",
        {
            "pid": os.getpid(),
            "ts": time.time(),
            "iso": _now_iso(),
            "version": __version__,
        },
    )


def append_audit_record(record: Dict[str, Any]) -> None:
    audit_file = AUDIT_DIR / _today_audit_filename()
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with _audit_lock:
        with open(audit_file, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()


def parse_timeout(
    raw_timeout: Any,
    default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_timeout: float = MAX_TIMEOUT_SECONDS,
) -> float:
    if raw_timeout is None:
        return default_timeout
    try:
        val = float(raw_timeout)
    except (TypeError, ValueError):
        return default_timeout
    if val <= 0:
        return default_timeout
    return min(val, max_timeout)


def run_command(cmd: str, cwd: str, timeout: float) -> Tuple[str, Optional[int], bytes, bytes]:
    shell_flag = "-lc" if os.path.basename(SHELL_BIN) in ("zsh", "bash") else "-c"
    proc = subprocess.Popen(
        [SHELL_BIN, shell_flag, cmd],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out_bytes, err_bytes = proc.communicate(timeout=timeout)
        exit_code = proc.returncode
        status = "ok" if exit_code == 0 else "error"
        return status, exit_code, out_bytes or b"", err_bytes or b""
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            _log_err(f"Failed to killpg {proc.pid}: {exc}")
        try:
            out_bytes, err_bytes = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            out_bytes, err_bytes = proc.communicate()
        return "timeout", None, out_bytes or b"", err_bytes or b""


def process_request_file(queue_file: Path) -> None:
    req_id = queue_file.stem
    ts_start = _now_iso()
    t0 = time.monotonic()

    cfg = load_config()
    cmd = ""
    cwd = os.path.expanduser(str(cfg.get("default_cwd") or HOME_DIR))
    status = "error"
    exit_code: Optional[int] = None
    out_bytes = b""
    err_bytes = b""
    error_detail: Optional[str] = None

    try:
        try:
            raw_text = queue_file.read_text(encoding="utf-8")
            req = json.loads(raw_text)
        except Exception as exc:
            error_detail = f"Invalid request JSON: {exc}"
            err_bytes = error_detail.encode("utf-8")
            req = None

        if isinstance(req, dict):
            raw_cmd = req.get("cmd")
            if not isinstance(raw_cmd, str) or not raw_cmd.strip():
                error_detail = "Missing or invalid 'cmd' field"
                err_bytes = error_detail.encode("utf-8")
            else:
                cmd = raw_cmd
                raw_cwd = req.get("cwd")
                if isinstance(raw_cwd, str) and raw_cwd.strip():
                    cwd = os.path.expanduser(os.path.expandvars(raw_cwd.strip()))

                default_to = float(cfg.get("default_timeout_sec", DEFAULT_TIMEOUT_SECONDS))
                max_to = float(cfg.get("max_timeout_sec", MAX_TIMEOUT_SECONDS))
                timeout = parse_timeout(req.get("timeout"), default_to, max_to)

                blocked_patterns = cfg.get("blocked_patterns")
                if not isinstance(blocked_patterns, list):
                    blocked_patterns = list(DEFAULT_BLOCKED_PATTERNS)
                confirm_patterns = cfg.get("confirm_patterns")
                if not isinstance(confirm_patterns, list):
                    confirm_patterns = []
                allowed_prefixes = cfg.get("allowed_cwd_prefixes")
                if not isinstance(allowed_prefixes, list):
                    allowed_prefixes = []

                matched_pattern = check_blocked(cmd, blocked_patterns)
                if matched_pattern is not None:
                    status = "blocked"
                    exit_code = None
                    error_detail = f"Command blocked by high-risk rule: {matched_pattern}"
                    err_bytes = error_detail.encode("utf-8")
                elif not os.path.isdir(cwd):
                    status = "error"
                    exit_code = None
                    error_detail = f"Working directory does not exist: {cwd}"
                    err_bytes = error_detail.encode("utf-8")
                elif not is_cwd_allowed(cwd, allowed_prefixes):
                    status = "blocked"
                    exit_code = None
                    error_detail = f"Working directory not in allowed_cwd_prefixes: {cwd}"
                    err_bytes = error_detail.encode("utf-8")
                else:
                    confirm_hit = check_confirm(cmd, confirm_patterns)
                    approved = True
                    if confirm_hit is not None and cfg.get("confirm_high_risk_via_dialog", True):
                        approved = ask_macos_confirmation(cmd, cwd)
                    if not approved:
                        status = "rejected"
                        exit_code = None
                        error_detail = f"Command rejected or timed out in confirmation dialog: {confirm_hit}"
                        err_bytes = error_detail.encode("utf-8")
                    else:
                        try:
                            status, exit_code, out_bytes, err_bytes = run_command(cmd, cwd, timeout)
                            if status == "timeout":
                                error_detail = f"Command timed out after {timeout:g}s"
                        except Exception as exc:
                            status = "error"
                            exit_code = None
                            error_detail = f"Execution error: {exc}"
                            err_bytes = error_detail.encode("utf-8")
        elif req is not None:
            error_detail = "Request JSON root must be an object"
            err_bytes = error_detail.encode("utf-8")

        ts_end = _now_iso()
        duration_ms = int(round((time.monotonic() - t0) * 1000))

        stdout_bytes_len = len(out_bytes)
        stderr_bytes_len = len(err_bytes)
        stdout_sha256 = hashlib.sha256(out_bytes).hexdigest()

        max_output_bytes = int(cfg.get("max_output_bytes", RESULT_MAX_BYTES))
        if max_output_bytes <= 0:
            max_output_bytes = RESULT_MAX_BYTES

        result_stdout, stdout_truncated = truncate_bytes(out_bytes, max_output_bytes)
        result_stderr, stderr_truncated = truncate_bytes(err_bytes, max_output_bytes)
        truncated = stdout_truncated or stderr_truncated

        stdout_preview = out_bytes[:PREVIEW_MAX_BYTES].decode("utf-8", errors="replace")
        stderr_preview = err_bytes[:PREVIEW_MAX_BYTES].decode("utf-8", errors="replace")

        result_payload: Dict[str, Any] = {
            "id": req_id,
            "status": status,
            "exit_code": exit_code,
            "stdout": result_stdout,
            "stderr": result_stderr,
            "truncated": truncated,
            "stdout_bytes": stdout_bytes_len,
            "stderr_bytes": stderr_bytes_len,
            "duration_ms": duration_ms,
            "ts_start": ts_start,
            "ts_end": ts_end,
            "cwd": cwd,
            "cmd": cmd,
        }
        if error_detail is not None:
            result_payload["error"] = error_detail

        audit_record: Dict[str, Any] = {
            "id": req_id,
            "ts_start": ts_start,
            "ts_end": ts_end,
            "duration_ms": duration_ms,
            "cwd": cwd,
            "cmd": cmd,
            "status": status,
            "exit_code": exit_code,
            "stdout_bytes": stdout_bytes_len,
            "stderr_bytes": stderr_bytes_len,
            "stdout_sha256": stdout_sha256,
            "stdout_preview": stdout_preview,
            "stderr_preview": stderr_preview,
        }

        atomic_write_json(RESULTS_DIR / f"{req_id}.json", result_payload)
        append_audit_record(audit_record)
    finally:
        try:
            queue_file.unlink(missing_ok=True)
        except OSError as exc:
            _log_err(f"Failed to remove processed queue file {queue_file}: {exc}")


def _worker_wrapper(queue_file: Path) -> None:
    req_id = queue_file.stem
    try:
        if queue_file.exists():
            process_request_file(queue_file)
    except Exception as exc:
        _log_err(f"Unhandled error processing {queue_file}: {exc}")
    finally:
        with _active_lock:
            _active_jobs.discard(req_id)


def run_cleanup() -> None:
    now = time.time()
    today_name = _today_audit_filename()

    # 1. Delete files in results/ older than retention window (default 24h).
    try:
        for entry in RESULTS_DIR.iterdir():
            if not entry.is_file():
                continue
            try:
                st = entry.stat()
                if now - st.st_mtime > RESULTS_RETENTION_SECONDS:
                    entry.unlink(missing_ok=True)
            except OSError as exc:
                _log_err(f"Cleanup results error for {entry}: {exc}")
    except OSError as exc:
        _log_err(f"Failed scanning results dir: {exc}")

    # 2. Compress non-today .jsonl files in audit/ to .jsonl.gz and remove originals.
    try:
        for entry in AUDIT_DIR.iterdir():
            if not entry.is_file():
                continue
            if entry.name == today_name or not entry.name.endswith(".jsonl"):
                continue
            gz_path = entry.with_name(entry.name + ".gz")
            tmp_gz = entry.with_name(f".{entry.name}.gz.{os.getpid()}.tmp")
            try:
                st = entry.stat()
                with open(entry, "rb") as src, gzip.open(tmp_gz, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.utime(tmp_gz, (st.st_atime, st.st_mtime))
                os.replace(tmp_gz, gz_path)
                entry.unlink(missing_ok=True)
            except OSError as exc:
                _log_err(f"Failed compressing audit file {entry}: {exc}")
                try:
                    tmp_gz.unlink(missing_ok=True)
                except OSError:
                    pass
    except OSError as exc:
        _log_err(f"Failed scanning audit dir for compression: {exc}")

    # 3. Delete audit log files older than retention window (default 30 days).
    try:
        for entry in AUDIT_DIR.iterdir():
            if not entry.is_file():
                continue
            if entry.name == today_name or entry.name.endswith(".tmp"):
                continue
            try:
                st = entry.stat()
                if now - st.st_mtime > AUDIT_RETENTION_SECONDS:
                    entry.unlink(missing_ok=True)
            except OSError as exc:
                _log_err(f"Cleanup old audit file error for {entry}: {exc}")
    except OSError as exc:
        _log_err(f"Failed scanning audit dir for age cleanup: {exc}")

    # 4. Enforce total size cap on audit/ (default 100 MB), evicting oldest by mtime.
    try:
        total_size = 0
        evictable = []
        for entry in AUDIT_DIR.iterdir():
            if not entry.is_file():
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            total_size += st.st_size
            if entry.name != today_name and not entry.name.endswith(".tmp"):
                evictable.append((st.st_mtime, st.st_size, entry))

        if total_size > AUDIT_MAX_TOTAL_BYTES:
            evictable.sort(key=lambda item: item[0])
            for _mtime, size, entry in evictable:
                if total_size <= AUDIT_MAX_TOTAL_BYTES:
                    break
                try:
                    entry.unlink(missing_ok=True)
                    total_size -= size
                except OSError as exc:
                    _log_err(f"Failed evicting audit file {entry}: {exc}")
    except OSError as exc:
        _log_err(f"Failed enforcing audit dir size limit: {exc}")


def list_queue_files() -> List[Path]:
    files: List[Tuple[float, str, Path]] = []
    try:
        for entry in QUEUE_DIR.iterdir():
            name = entry.name
            if not name.endswith(".json") or name.endswith(".tmp") or name.startswith("."):
                continue
            if not entry.is_file():
                continue
            try:
                mtime = entry.stat().st_mtime
            except OSError:
                continue
            files.append((mtime, name, entry))
    except OSError as exc:
        _log_err(f"Failed scanning queue dir: {exc}")
        return []
    files.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in files]


def main(argv: Optional[List[str]] = None) -> int:
    global _running
    _running = True

    parser = argparse.ArgumentParser(description="sandgate file-queue command execution daemon")
    parser.add_argument("--version", action="version", version=f"sandgate {__version__}")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run cleanup and process currently queued requests once, then exit.",
    )
    args = parser.parse_args(argv)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    if not ensure_directories():
        return 1
    write_heartbeat()
    run_cleanup()
    last_cleanup = time.monotonic()
    last_heartbeat = time.monotonic()

    cfg = load_config()
    workers = max(1, int(cfg.get("max_workers", MAX_WORKERS)))

    with ThreadPoolExecutor(max_workers=workers) as executor:
        pending_futures: List[Future[None]] = []
        while _running:
            if not QUEUE_DIR.is_dir() or not RESULTS_DIR.is_dir():
                if not ensure_directories():
                    time.sleep(2.0)
                    continue

            now_mono = time.monotonic()
            if now_mono - last_heartbeat >= HEARTBEAT_INTERVAL_SECONDS:
                try:
                    write_heartbeat()
                    last_heartbeat = now_mono
                except OSError as exc:
                    _log_err(f"Heartbeat write failed: {exc}")

            if now_mono - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
                run_cleanup()
                last_cleanup = now_mono

            queue_files = list_queue_files()
            for qf in queue_files:
                if not _running:
                    break
                req_id = qf.stem
                with _active_lock:
                    if req_id in _active_jobs:
                        continue
                    _active_jobs.add(req_id)
                pending_futures.append(executor.submit(_worker_wrapper, qf))

            # Prune completed futures to avoid unbounded list growth.
            pending_futures = [f for f in pending_futures if not f.done()]

            if args.once:
                for fut in pending_futures:
                    fut.result()
                break

            if _running:
                time.sleep(POLL_INTERVAL_SECONDS)

    return 0


if __name__ == "__main__":
    sys.exit(main())

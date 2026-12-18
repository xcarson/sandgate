# sandgate

A lightweight, zero-dependency, file-queue-based local command execution and audit daemon for bridging sandboxed AI agents (Gemini, Claude, Codex, etc.) with your host macOS or Linux machine.

Instead of giving a sandboxed AI unrestricted shell access or approving per-command network popups, `sandgate` exposes an audited dropbox (`~/sandgate` by default, or `/tmp/sandgate` for zero-connect-folder mode): agents call `run.py` (or drop an atomic JSON request into `queue/`), and `sandgate` validates, executes concurrently in a login shell, truncates head+tail, audits, and atomically writes the result JSON into `results/`.

## Features

- **Zero dependencies**: Pure Python 3 (3.9+) standard library.
- **Bundled client CLI (`run.py` / `sandgate-run`) + heartbeat**: One-liner invocation with stdout/stderr and exit-code pass-through, `--timeout`, `--json`, and fast-fail (`exit 125`) via `heartbeat.json` when the daemon is down.
- **Concurrent execution & process-group timeout cleanup**: Bounded `ThreadPoolExecutor` (`max_workers: 4` default) runs independent requests in parallel while `start_new_session=True` + `os.killpg` cleanly kills timed-out child process trees.
- **Hot-reloaded layered safety (`~/.config/sandgate/config.json`)**:
  - `allowed_cwd_prefixes`: Canonical `realpath` working directory allowlist (blocks `..` and symlink escapes).
  - `blocked_patterns`: Hard-blocks destructive commands (`rm -rf /`, `rm -rf ~`, `rm -rf /Users/<user>`, `diskutil erase`, `mkfs`, `dd if=`, fork bombs).
  - `confirm_patterns`: Triggers a native macOS `osascript` Allow/Deny dialog (60s timeout, defaults to Deny) for gray-area commands (`sudo`, `git push --force`, reading `~/.ssh/id_*`).
  - **Private runtime dir**: Enforces `0700` permissions, UID ownership, and rejects symlinks, with automatic self-healing if `/tmp/sandgate` is cleared on reboot.
- **Head + tail output truncation & full audit trail**:
  - `stdout`/`stderr` over 64 KB (configurable) preserve both head and tail with a clear truncation notice in the middle so trailing errors/tracebacks aren't lost.
  - Daily JSONL audit log (`audit/YYYY-MM-DD.jsonl`) recording `id`, timestamps, `duration_ms`, `cwd`, `cmd`, `status`, `exit_code`, byte lengths, `stdout_sha256`, and 8 KB previews.
- **Automatic anti-bloat cleanup** (on startup & every 10 minutes):
  - Deletes `results/` files older than 24 hours.
  - Compresses non-today `audit/*.jsonl` files to `.jsonl.gz`.
  - Deletes `audit/` logs older than 30 days and caps total `audit/` size at 100 MB.
- **One-command deployment & Agent Skill**: Built-in `launchd` (macOS) and `systemd --user` (Linux) installers, end-to-end self-check, and an importable [`skills/sandgate/SKILL.md`](skills/sandgate/SKILL.md).

## Quick Install

### macOS / Linux

```bash
git clone https://github.com/xcarson/sandgate.git ~/.local/share/sandgate && ~/.local/share/sandgate/scripts/install.sh
```

For zero-connect-folder mode in Gemini Desktop (shares `/tmp` automatically):

```bash
~/.local/share/sandgate/scripts/install.sh --dir /tmp/sandgate
```

What `install.sh` does:
1. Creates `<dir>/{queue,results,audit}` (`0700`), `~/.local/bin/sandgate.py`, `~/.local/bin/sandgate-run`, and `<dir>/run.py`.
2. Creates `~/.config/sandgate/config.json` from `config.example.json` (preserving any existing config).
3. Renders and loads `~/Library/LaunchAgents/com.local.sandgate.plist` (macOS) or `~/.config/systemd/user/sandgate.service` (Linux).
4. Runs `scripts/selfcheck.sh` to verify heartbeat, `run.py`, queue execution, and audit logging.

To upgrade later:

```bash
git -C ~/.local/share/sandgate pull && ~/.local/share/sandgate/scripts/install.sh
```

## Usage

### Via client CLI (recommended)

```bash
python3 ~/sandgate/run.py --cwd /path/to/project -- "git status"
python3 ~/sandgate/run.py --timeout 300 -- "pytest"
python3 ~/sandgate/run.py --json -- "kubectl get pods"
```

### Direct file-queue protocol

1. Atomically write `<dir>/queue/<id>.json` (write `.tmp`, then rename):

```json
{
  "cmd": "echo hello && which ssh kubectl",
  "cwd": "/Users/alice",
  "timeout": 120
}
```

2. Poll `<dir>/results/<id>.json` (returns `status`: `ok` / `error` / `timeout` / `blocked` / `rejected`, `exit_code`, `stdout`, `stderr`, `truncated`, `stdout_bytes`, `stderr_bytes`, `duration_ms`).

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## Uninstall

```bash
~/.local/share/sandgate/scripts/uninstall.sh
```

## License

[MIT](LICENSE)

---
name: sandgate
description: Execute host shell commands (ssh, kubectl, git, docker, builds, tests) through the local sandgate file-queue bridge without per-command network prompts.
---
# sandgate Host Execution Bridge

Run host-level commands through `sandgate`'s client CLI (`run.py`) using the sandboxed local shell tool with network access disabled.

## When to Use

- Running networked or host-only CLI commands (`ssh`, `kubectl`, `gh`, `git`, `docker`, `curl`, builds, tests) on the host machine.

## Steps

1. Run commands via the bundled client CLI (default working dir `~/sandgate`, or `/tmp/sandgate` if installed there):

```bash
python3 ~/sandgate/run.py --cwd <project_dir> -- "<command>"
```

2. Use `--timeout <seconds>` (default `120`, max `600`) for slow commands and `--json` if you need structured metadata (`duration_ms`, `stdout_bytes`, `truncated`, `status`).

3. Report the actual exit code and output returned by `run.py`.

## Gotchas

- Exit code `125` means the `sandgate` daemon is not running or `heartbeat.json` is stale; ask the user to run `scripts/install.sh` from the `sandgate` repo.
- High-risk commands matching `confirm_patterns` (`sudo`, `git push --force`, reading `~/.ssh/id_*`) trigger a native macOS Allow/Deny dialog (60s timeout) and exit `126` if denied or blocked.
- Outputs over `max_output_bytes` (64 KB default) keep the head and tail with a truncation notice in the middle; filter or paginate large outputs.
- Safety rules and `allowed_cwd_prefixes` live in `~/.config/sandgate/config.json` and hot-reload on every job without restarting the daemon.

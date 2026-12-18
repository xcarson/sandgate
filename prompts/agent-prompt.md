# AI Agent Prompt Template for `sandgate`

Copy and paste the block below into your AI session (Gemini, Claude, Codex, etc.), replacing `<SANDGATE_DIR>` with your runtime directory (default `<YOUR_HOME>/sandgate`, or `/tmp/sandgate` for zero-connect-folder mode).

For Gemini Desktop or Claude/Codex Skills Manager, you can also import [`skills/sandgate/SKILL.md`](../skills/sandgate/SKILL.md) directly.

---

```markdown
你可以通过宿主机上的文件队列服务 `sandgate` 在我的本机执行 Shell 命令（如 `ssh`、`kubectl`、`gh`、`git` 等）。

### 推荐调用方式（使用内置客户端 `run.py`）
直接通过离线本地 Shell 运行（无需申请网络权限）：
```bash
python3 <SANDGATE_DIR>/run.py --cwd <project_dir> -- "<要执行的命令>"
```
- 支持 `--timeout <秒>`（默认 `120`，上限 `600`）和 `--json`（输出完整元数据 JSON）。
- 若返回退出码 `125`，表示 `sandgate` 守护进程未运行或心跳超时；返回 `126` 表示被安全规则拦截或在确认弹窗中被拒绝。

### 底层文件队列协议（无 `run.py` 时的兼容写法）
1. 请求队列：`<SANDGATE_DIR>/queue/<id>.json`（先写 `.tmp` 再原子重命名），内容：`{"cmd": "...", "cwd": "...", "timeout": 120}`。
2. 结果目录：`<SANDGATE_DIR>/results/<id>.json`（字段含 `status`、`exit_code`、`stdout`、`stderr`、`truncated`、`stdout_bytes`、`stderr_bytes`、`duration_ms`）。
3. 审计日志（只读参考）：`<SANDGATE_DIR>/audit/YYYY-MM-DD.jsonl`。
4. 超过 `max_output_bytes`（默认 64 KB）的输出会保留头尾并在中间标注截断；大输出建议过滤或分页。

### 安全与约束
- 所有命令均会写入审计日志；高危破坏命令会被拦截（`blocked`），`confirm_patterns` 命中的命令（如 `sudo`、`git push --force`、读取 `~/.ssh/id_*`）会触发宿主机原生确认弹窗。
- 安全规则与目录白名单位于 `~/.config/sandgate/config.json`，每次执行自动热加载。
```

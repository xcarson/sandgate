import gzip
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "sandgate.py"
RUN_SCRIPT_PATH = REPO_ROOT / "sandgate_run.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestSandgate(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.sg = load_module("sandgate", SCRIPT_PATH)
        self.sg_run = load_module("sandgate_run", RUN_SCRIPT_PATH)
        self.sg.BASE_DIR = self.base
        self.sg.QUEUE_DIR = self.base / "queue"
        self.sg.RESULTS_DIR = self.base / "results"
        self.sg.AUDIT_DIR = self.base / "audit"
        self.sg.CONFIG_PATH = self.base / "nonexistent_config.json"
        self.sg.RUN_CLIENT_SOURCE = RUN_SCRIPT_PATH
        self.assertTrue(self.sg.ensure_directories())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _enqueue(self, req_id: str, content: str) -> Path:
        qf = self.sg.QUEUE_DIR / f"{req_id}.json"
        qf.write_text(content, encoding="utf-8")
        return qf

    def test_blocklist_rules(self) -> None:
        for dangerous in (
            "rm -rf /",
            "rm -fr /",
            "rm -rf /; echo done",
            "rm -rf /*",
            "rm -rf ~",
            "rm -rf ~/",
            "rm -rf /Users/alice/",
            "rm -rf /Users/alice",
            "sudo rm -rxf /   ",
            "echo ok\nrm -rf /",
            "mkfs.ext4 /dev/sda1",
            "sudo mkfs /dev/disk2",
            "diskutil eraseDisk JHFS+ Untitled /dev/disk2",
            "dd if=/dev/zero of=/dev/disk0",
            "echo hi && dd if=/dev/urandom of=/tmp/x",
            ":(){ :|:& };:",
        ):
            self.assertIsNotNone(self.sg.check_blocked(dangerous), f"Should block: {dangerous}")

        for safe in (
            "echo hello",
            "rm -rf /tmp/foo",
            "rm -rf /Users/alice/tmp_build",
            "rm -rf ~/tmp_build",
            "ls -la /",
            "which ssh kubectl",
        ):
            self.assertIsNone(self.sg.check_blocked(safe), f"Should allow: {safe}")

    def test_cwd_allowlist_and_escape_protection(self) -> None:
        allowed_dir = self.base / "allowed"
        other_dir = self.base / "other"
        allowed_dir.mkdir()
        other_dir.mkdir()
        link_escape = allowed_dir / "escape"
        link_escape.symlink_to(other_dir)

        prefixes = [str(allowed_dir)]
        self.assertTrue(self.sg.is_cwd_allowed(str(allowed_dir), prefixes))
        self.assertFalse(self.sg.is_cwd_allowed(str(other_dir), prefixes))
        self.assertFalse(self.sg.is_cwd_allowed(str(allowed_dir / ".." / "other"), prefixes))
        self.assertFalse(self.sg.is_cwd_allowed(str(link_escape), prefixes))

        self.sg.CONFIG_PATH.write_text(
            json.dumps({"allowed_cwd_prefixes": prefixes}),
            encoding="utf-8",
        )
        qf = self._enqueue("cwd-blk", json.dumps({"cmd": "pwd", "cwd": str(other_dir)}))
        self.sg.process_request_file(qf)
        res = json.loads((self.sg.RESULTS_DIR / "cwd-blk.json").read_text(encoding="utf-8"))
        self.assertEqual(res["status"], "blocked")
        self.assertIn("allowed_cwd_prefixes", res["error"])

    def test_confirm_patterns_allow_and_reject(self) -> None:
        self.sg.CONFIG_PATH.write_text(
            json.dumps(
                {
                    "confirm_high_risk_via_dialog": True,
                    "confirm_patterns": [r"(^|[;&|\s])sudo\s+"],
                }
            ),
            encoding="utf-8",
        )

        with mock.patch.object(self.sg, "ask_macos_confirmation", return_value=False) as mocked:
            qf = self._enqueue("conf-deny", json.dumps({"cmd": "sudo echo nope"}))
            self.sg.process_request_file(qf)
            mocked.assert_called_once()
        res_deny = json.loads((self.sg.RESULTS_DIR / "conf-deny.json").read_text(encoding="utf-8"))
        self.assertEqual(res_deny["status"], "rejected")
        self.assertIsNone(res_deny["exit_code"])

        with mock.patch.object(self.sg, "ask_macos_confirmation", return_value=True) as mocked:
            qf = self._enqueue("conf-allow", json.dumps({"cmd": "echo ok; echo sudo_pattern_test"}))
            self.sg.CONFIG_PATH.write_text(
                json.dumps(
                    {
                        "confirm_high_risk_via_dialog": True,
                        "confirm_patterns": [r"sudo_pattern_test"],
                    }
                ),
                encoding="utf-8",
            )
            self.sg.process_request_file(qf)
            mocked.assert_called_once()
        res_allow = json.loads((self.sg.RESULTS_DIR / "conf-allow.json").read_text(encoding="utf-8"))
        self.assertEqual(res_allow["status"], "ok")
        self.assertIn("sudo_pattern_test", res_allow["stdout"])

    def test_timeout_parsing(self) -> None:
        self.assertEqual(self.sg.parse_timeout(None), 120.0)
        self.assertEqual(self.sg.parse_timeout(15), 15.0)
        self.assertEqual(self.sg.parse_timeout(9999), 600.0)
        self.assertEqual(self.sg.parse_timeout(-1), 120.0)
        self.assertEqual(self.sg.parse_timeout("bad"), 120.0)

    def test_ok_command_and_audit(self) -> None:
        qf = self._enqueue("ok-1", json.dumps({"cmd": "echo sandgate-test", "timeout": 10}))
        self.sg.process_request_file(qf)

        self.assertFalse(qf.exists())
        res = json.loads((self.sg.RESULTS_DIR / "ok-1.json").read_text(encoding="utf-8"))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["stdout"].strip(), "sandgate-test")
        self.assertFalse(res["truncated"])

        audit_file = self.sg.AUDIT_DIR / self.sg._today_audit_filename()
        rec = json.loads(audit_file.read_text(encoding="utf-8").strip())
        self.assertEqual(rec["id"], "ok-1")
        self.assertEqual(rec["status"], "ok")
        self.assertEqual(
            rec["stdout_sha256"],
            hashlib.sha256(res["stdout"].encode("utf-8")).hexdigest(),
        )

    def test_blocked_command(self) -> None:
        qf = self._enqueue("blk-1", json.dumps({"cmd": "rm -rf /", "timeout": 10}))
        self.sg.process_request_file(qf)

        self.assertFalse(qf.exists())
        res = json.loads((self.sg.RESULTS_DIR / "blk-1.json").read_text(encoding="utf-8"))
        self.assertEqual(res["status"], "blocked")
        self.assertIsNone(res["exit_code"])

    def test_timeout_command(self) -> None:
        qf = self._enqueue("to-1", json.dumps({"cmd": "sleep 5", "timeout": 0.4}))
        self.sg.process_request_file(qf)

        res = json.loads((self.sg.RESULTS_DIR / "to-1.json").read_text(encoding="utf-8"))
        self.assertEqual(res["status"], "timeout")
        self.assertIsNone(res["exit_code"])

    def test_head_tail_truncation_and_preview_limits(self) -> None:
        py = sys.executable
        cmd = (
            f'{py} -c \'import sys; '
            'sys.stdout.write("A"*35000 + "M"*10000 + "Z"*35000); '
            'sys.stderr.write("B"*35000 + "N"*10000 + "Y"*35000)\''
        )
        qf = self._enqueue("trunc-1", json.dumps({"cmd": cmd, "timeout": 15}))
        self.sg.process_request_file(qf)

        res = json.loads((self.sg.RESULTS_DIR / "trunc-1.json").read_text(encoding="utf-8"))
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["truncated"])
        self.assertEqual(res["stdout_bytes"], 80000)
        self.assertEqual(res["stderr_bytes"], 80000)
        self.assertLessEqual(len(res["stdout"].encode("utf-8")), 65536)
        self.assertTrue(res["stdout"].startswith("A" * 1000))
        self.assertTrue(res["stdout"].endswith("Z" * 1000))
        self.assertIn("output truncated: 80000 bytes > 65536 bytes limit", res["stdout"])
        self.assertTrue(res["stderr"].startswith("B" * 1000))
        self.assertTrue(res["stderr"].endswith("Y" * 1000))

        audit_file = self.sg.AUDIT_DIR / self.sg._today_audit_filename()
        rec = json.loads(audit_file.read_text(encoding="utf-8").strip())
        self.assertEqual(len(rec["stdout_preview"].encode("utf-8")), 8192)
        self.assertEqual(len(rec["stderr_preview"].encode("utf-8")), 8192)
        expected_hash = hashlib.sha256(b"A" * 35000 + b"M" * 10000 + b"Z" * 35000).hexdigest()
        self.assertEqual(rec["stdout_sha256"], expected_hash)

    def test_invalid_json_handled_and_removed(self) -> None:
        qf = self._enqueue("bad-json", "{not valid json")
        self.sg.process_request_file(qf)

        self.assertFalse(qf.exists())
        res = json.loads((self.sg.RESULTS_DIR / "bad-json.json").read_text(encoding="utf-8"))
        self.assertEqual(res["status"], "error")

    def test_ignore_tmp_files_in_queue(self) -> None:
        (self.sg.QUEUE_DIR / "pending.json.tmp").write_text("{}", encoding="utf-8")
        (self.sg.QUEUE_DIR / ".hidden.json").write_text("{}", encoding="utf-8")
        (self.sg.QUEUE_DIR / "real.json").write_text("{}", encoding="utf-8")
        listed = self.sg.list_queue_files()
        self.assertEqual([p.name for p in listed], ["real.json"])

    def test_concurrent_execution_via_main_once(self) -> None:
        self.sg.SHELL_BIN = "/bin/sh"
        self._enqueue("par-1", json.dumps({"cmd": "sleep 0.45 && echo one", "timeout": 10}))
        self._enqueue("par-2", json.dumps({"cmd": "sleep 0.45 && echo two", "timeout": 10}))

        t0 = time.monotonic()
        with mock.patch("signal.signal"):
            rc = self.sg.main(["--once"])
        elapsed = time.monotonic() - t0

        self.assertEqual(rc, 0)
        self.assertLess(elapsed, 0.85, f"Expected parallel execution, took {elapsed:.2f}s")
        self.assertEqual(
            json.loads((self.sg.RESULTS_DIR / "par-1.json").read_text())["stdout"].strip(),
            "one",
        )
        self.assertEqual(
            json.loads((self.sg.RESULTS_DIR / "par-2.json").read_text())["stdout"].strip(),
            "two",
        )
        self.assertTrue((self.base / "heartbeat.json").is_file())
        self.assertTrue((self.base / "run.py").is_file())

    def test_client_cli_heartbeat_and_execution(self) -> None:
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = self.sg_run.main(["--dir", str(self.base), "--", "echo hi"])
        self.assertEqual(rc, 125)
        self.assertIn("not running", err_buf.getvalue())

        self.sg.write_heartbeat()

        def pump_once() -> None:
            deadline = time.time() + 5
            while time.time() < deadline:
                files = self.sg.list_queue_files()
                if files:
                    for f in files:
                        self.sg.process_request_file(f)
                    return
                time.sleep(0.05)

        t = threading.Thread(target=pump_once, daemon=True)
        t.start()
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = self.sg_run.main(["--dir", str(self.base), "--timeout", "10", "--", "echo cli-works"])
        t.join(timeout=5)
        self.assertEqual(rc, 0)
        self.assertEqual(out_buf.getvalue().strip(), "cli-works")

    def test_cleanup_retention_compression_and_size_cap(self) -> None:
        now = time.time()

        old_res = self.sg.RESULTS_DIR / "old.json"
        old_res.write_text("{}", encoding="utf-8")
        os.utime(old_res, (now - 25 * 3600, now - 25 * 3600))

        fresh_res = self.sg.RESULTS_DIR / "fresh.json"
        fresh_res.write_text("{}", encoding="utf-8")

        today_audit = self.sg.AUDIT_DIR / self.sg._today_audit_filename()
        today_audit.write_text('{"id":"today"}\n', encoding="utf-8")

        yest_audit = self.sg.AUDIT_DIR / "2020-01-02.jsonl"
        yest_audit.write_text('{"id":"yest"}\n', encoding="utf-8")
        os.utime(yest_audit, (now - 2 * 86400, now - 2 * 86400))

        ancient_audit = self.sg.AUDIT_DIR / "2020-01-01.jsonl.gz"
        ancient_audit.write_bytes(gzip.compress(b'{"id":"old"}\n'))
        os.utime(ancient_audit, (now - 35 * 86400, now - 35 * 86400))

        self.sg.run_cleanup()

        self.assertFalse(old_res.exists())
        self.assertTrue(fresh_res.exists())
        self.assertTrue(today_audit.exists())
        self.assertFalse(yest_audit.exists())
        self.assertTrue((self.sg.AUDIT_DIR / "2020-01-02.jsonl.gz").exists())
        self.assertFalse(ancient_audit.exists())

        self.sg.AUDIT_MAX_TOTAL_BYTES = 200
        a1 = self.sg.AUDIT_DIR / "2020-01-03.jsonl.gz"
        a2 = self.sg.AUDIT_DIR / "2020-01-04.jsonl.gz"
        a1.write_bytes(b"x" * 150)
        a2.write_bytes(b"y" * 150)
        os.utime(a1, (now - 5 * 86400, now - 5 * 86400))
        os.utime(a2, (now - 1 * 86400, now - 1 * 86400))

        self.sg.run_cleanup()
        self.assertTrue(today_audit.exists())
        self.assertFalse(a1.exists())
        self.assertTrue(a2.exists())


if __name__ == "__main__":
    unittest.main()

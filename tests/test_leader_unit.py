#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor —— 队长核心模块（ebpf_tracer & healer_sandbox）无 root 跨平台自动化单元测试

设计目标：
1. 仅使用 Python 标准库 unittest + unittest.mock，无需 root、BCC、FastAPI、Rich 或外网；
2. 在 Windows / macOS / openEuler 上 1 秒内全部实跑通过，零 skipped；
3. 全面覆盖契约 A、契约 D、去重/降级还原、6 大白名单原语、安全边界拦截与事务时光机回滚。
"""
import errno
import glob
import os
import posixpath
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from edoctor import ebpf_tracer, healer_sandbox


class EbpfTracerUnitTests(unittest.TestCase):
    """ebpf_tracer 跨平台无 root 单元测试（覆盖契约 A、降级与压测口径）。"""

    def test_errno_name_formatting(self):
        self.assertEqual(ebpf_tracer.errno_name(-2), "-ENOENT (-2)")
        self.assertEqual(ebpf_tracer.errno_name(-13), "-EACCES (-13)")
        # Windows 与 Linux 的 EADDRINUSE/ECONNREFUSED 数值不同，按当前平台 errno.errorcode 断言
        self.assertEqual(
            ebpf_tracer.errno_name(-errno.EADDRINUSE),
            f"-{errno.errorcode[errno.EADDRINUSE]} (-{errno.EADDRINUSE})",
        )
        self.assertEqual(
            ebpf_tracer.errno_name(-errno.ECONNREFUSED),
            f"-{errno.errorcode[errno.ECONNREFUSED]} (-{errno.ECONNREFUSED})",
        )
        self.assertEqual(ebpf_tracer.errno_name(-9999), "-ERR_9999 (-9999)")

    def test_format_sock_target_all_families(self):
        ip_packed = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
        target_v4, extra_v4 = ebpf_tracer._format_sock_target(2, 9099, ip_packed, "", "bind")
        self.assertEqual(target_v4, "127.0.0.1:9099")
        self.assertEqual(extra_v4, {"family": "AF_INET", "ip": "127.0.0.1", "port": 9099})

        target_v6, extra_v6 = ebpf_tracer._format_sock_target(10, 6380, 0, "", "connect")
        self.assertEqual(target_v6, "[::]:6380")
        self.assertEqual(extra_v6, {"family": "AF_INET6", "port": 6380})

        target_unix, extra_unix = ebpf_tracer._format_sock_target(1, 0, 0, "/run/app.sock", "connect")
        self.assertEqual(target_unix, "/run/app.sock")
        self.assertEqual(extra_unix, {"family": "AF_UNIX", "path": "/run/app.sock"})

        target_abs, extra_abs = ebpf_tracer._format_sock_target(1, 0, 0, "", "connect")
        self.assertEqual(target_abs, "abstract_unix_socket")
        self.assertEqual(extra_abs["family"], "AF_UNIX")

        target_unk, extra_unk = ebpf_tracer._format_sock_target(99, 0, 0, "", "bind")
        self.assertEqual(target_unk, "socket_bind")
        self.assertEqual(extra_unk, {})

    def test_build_child_env_prepends_sandbox_and_extra(self):
        with mock.patch.dict(os.environ, {"LD_LIBRARY_PATH": "/opt/base/lib"}, clear=False):
            env = ebpf_tracer._build_child_env({"LD_LIBRARY_PATH": "/custom/lib", "FOO": "bar"})
        self.assertEqual(env["FOO"], "bar")
        parts = env["LD_LIBRARY_PATH"].split(":")
        self.assertEqual(parts[0], "/custom/lib")
        self.assertEqual(parts[1], ebpf_tracer.SANDBOX_LIB_DIR)
        self.assertEqual(parts[2], "/opt/base/lib")

    def test_deduplicate_events_fs_group_and_execve_filter(self):
        raw = [
            {"pid": 10, "comm": "ld", "syscall": "openat", "target": "/usr/lib64/libffi.so.7", "errno_code": -2},
            {"pid": 10, "comm": "ld", "syscall": "newfstatat", "target": "/lib64/libffi.so.7", "errno_code": -2},
            {"pid": 10, "comm": "ld", "syscall": "statx", "target": "/usr/local/lib/libffi.so.7", "errno_code": -2},
            {"pid": 10, "comm": "sh", "syscall": "execve", "target": "/usr/bin/missing", "errno_code": -2},
        ]
        dedup_non127 = ebpf_tracer._deduplicate_events(raw, "", 10, exit_code=1)
        self.assertEqual(len(dedup_non127), 1)
        self.assertEqual(dedup_non127[0]["syscall"], "openat")
        self.assertIn("extra", dedup_non127[0])

        dedup_127 = ebpf_tracer._deduplicate_events(raw, "", 10, exit_code=127)
        self.assertEqual(len(dedup_127), 2)
        self.assertEqual([ev["syscall"] for ev in dedup_127], ["openat", "execve"])

    def test_deduplicate_events_fallback_reconstruction(self):
        sig_evs = ebpf_tracer._deduplicate_events([], "", 100, exit_code=-11)
        self.assertEqual(sig_evs[0]["syscall"], "signal")
        self.assertEqual(sig_evs[0]["errno_code"], -11)
        self.assertEqual(sig_evs[0]["extra"]["signal"], "SIGSEGV")

        lib_evs = ebpf_tracer._deduplicate_events([], "ImportError: libffi.so.7: cannot open", 101, exit_code=1)
        self.assertEqual(lib_evs[0]["target"], "/lib64/libffi.so.7")
        self.assertEqual(lib_evs[0]["errno_code"], -2)

        conf_evs = ebpf_tracer._deduplicate_events([], "FileNotFoundError: '/etc/euler_app/server.conf'", 102, exit_code=1)
        self.assertEqual(conf_evs[0]["target"], "/etc/euler_app/server.conf")

        perm_evs = ebpf_tracer._deduplicate_events([], "PermissionError: [Errno 13] Permission denied", 103, exit_code=1)
        self.assertEqual(perm_evs[0]["target"], "/var/log/euler_app/run.log")
        self.assertEqual(perm_evs[0]["errno_code"], -13)

        bind_evs = ebpf_tracer._deduplicate_events([], "OSError: [Errno 98] Address already in use :9099", 104, exit_code=1)
        self.assertEqual(bind_evs[0]["syscall"], "bind")
        self.assertEqual(bind_evs[0]["extra"]["port"], 9099)

        conn_evs = ebpf_tracer._deduplicate_events([], "ConnectionRefusedError: [Errno 111] Connection refused :6380", 105, exit_code=1)
        self.assertEqual(conn_evs[0]["syscall"], "connect")
        self.assertEqual(conn_evs[0]["extra"]["port"], 6380)

    def test_run_with_ebpf_trace_empty_cmd_raises(self):
        with self.assertRaises(ValueError):
            ebpf_tracer.run_with_ebpf_trace([])

    def test_run_with_ebpf_trace_fallback_contract_a(self):
        with mock.patch.object(ebpf_tracer, "_get_bpf_instance", return_value=(None, "mock_no_bcc")):
            res = ebpf_tracer.run_with_ebpf_trace(
                [sys.executable, "-c", "import sys; sys.stderr.write('PermissionError: [Errno 13]'); sys.exit(1)"]
            )
        for key in ("cmd", "pid", "tracked_pids", "exit_code", "duration_ms", "ebpf_mode", "stdout", "stderr", "kernel_events"):
            self.assertIn(key, res)
        self.assertEqual(res["exit_code"], 1)
        self.assertTrue(res["ebpf_mode"].startswith("FALLBACK_TRACE"))
        self.assertEqual(res["kernel_events"][0]["errno_code"], -13)

    def test_run_benchmark_vs_strace_with_and_without_strace(self):
        with self.assertRaises(ValueError):
            ebpf_tracer.run_benchmark_vs_strace([])

        fake_trace = {"ebpf_mode": "FALLBACK_TRACE (mock)"}
        with mock.patch.object(ebpf_tracer, "_get_bpf_instance", return_value=(None, "mock")), \
                mock.patch.object(ebpf_tracer, "run_with_ebpf_trace", return_value=fake_trace), \
                mock.patch.object(subprocess, "run"), \
                mock.patch.object(shutil, "which", return_value=None):
            no_strace = ebpf_tracer.run_benchmark_vs_strace([sys.executable, "-c", "pass"])
        self.assertFalse(no_strace["strace_available"])
        self.assertEqual(no_strace["strace_ms"], 0.0)
        self.assertEqual(no_strace["speedup_ratio"], 0.0)
        self.assertIn("strace", no_strace["note"])

        with mock.patch.object(ebpf_tracer, "_get_bpf_instance", return_value=(None, "mock")), \
                mock.patch.object(ebpf_tracer, "run_with_ebpf_trace", return_value=fake_trace), \
                mock.patch.object(subprocess, "run"), \
                mock.patch.object(shutil, "which", return_value="/usr/bin/strace"), \
                mock.patch.object(ebpf_tracer.time, "time", side_effect=[0.0, 0.05, 1.0, 1.10, 2.0, 3.00]):
            with_strace = ebpf_tracer.run_benchmark_vs_strace([sys.executable, "-c", "pass"])
        self.assertTrue(with_strace["strace_available"])
        self.assertEqual(with_strace["native_ms"], 50.0)
        self.assertEqual(with_strace["ebpf_ms"], 100.0)
        self.assertEqual(with_strace["strace_ms"], 1000.0)
        self.assertEqual(with_strace["speedup_ratio"], 10.0)
        self.assertEqual(with_strace["ebpf_overhead_pct"], 100.0)


class HealerSandboxUnitTests(unittest.TestCase):
    """healer_sandbox 跨平台无 root 单元测试（覆盖契约 D、安全拦截与时光机回滚）。"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.sandbox_dir = os.path.join(self._tmp.name, "sandbox")
        self.sandbox_lib_dir = os.path.join(self.sandbox_dir, "lib")
        self.backup_dir = os.path.join(self.sandbox_dir, "backups")
        self.snapshot_file = os.path.join(self.sandbox_dir, "rollback_journal.json")
        self.target_dir = os.path.join(self._tmp.name, "target")
        os.makedirs(self.target_dir, exist_ok=True)

        self._patches = [
            mock.patch.object(healer_sandbox, "SANDBOX_DIR", self.sandbox_dir),
            mock.patch.object(healer_sandbox, "SANDBOX_LIB_DIR", self.sandbox_lib_dir),
            mock.patch.object(healer_sandbox, "BACKUP_DIR", self.backup_dir),
            mock.patch.object(healer_sandbox, "SNAPSHOT_FILE", self.snapshot_file),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        self._tmp.cleanup()

    def _tx_files(self):
        return glob.glob(os.path.join(self.sandbox_dir, "tx_*.json"))

    def test_empty_and_none_actions_return_skipped_without_tx(self):
        res_empty = healer_sandbox.execute_repair_actions([], tx_id="empty_tx")
        self.assertEqual(res_empty["status"], "SKIPPED")
        self.assertEqual(res_empty["tx_id"], "")
        self.assertEqual(self._tx_files(), [])

        res_none = healer_sandbox.execute_repair_actions(
            [{"action_type": "NONE", "params": {}}],
            tx_id="none_tx",
        )
        self.assertEqual(res_none["status"], "SKIPPED")
        self.assertEqual(res_none["tx_id"], "")
        self.assertEqual(self._tx_files(), [])

    def test_apply_healing_case6_and_case7_skip_and_no_snapshot(self):
        for cid in (6, 7):
            res = healer_sandbox.apply_healing(cid)
            self.assertEqual(res["status"], "SKIPPED")
            self.assertEqual(res["tx_id"], "")
        self.assertFalse(os.path.exists(self.snapshot_file))
        self.assertEqual(self._tx_files(), [])

    def test_unknown_action_returns_blocked_without_tx(self):
        for bad in ("RM_RF", "SHELL_EXEC"):
            res = healer_sandbox.execute_repair_actions([{"action_type": bad, "params": {}}], tx_id="bad_tx")
            self.assertEqual(res["status"], "BLOCKED")
            self.assertEqual(res["tx_id"], "")
            self.assertTrue(res.get("has_blocked_actions"))
        self.assertEqual(self._tx_files(), [])

    def test_symlink_lib_blocks_traversal_and_executes_rollback(self):
        bad = healer_sandbox.execute_repair_actions(
            [{"action_type": "SYMLINK_LIB", "params": {"link_name": "../evil.so", "source_lib": "/usr/lib64/libc.so.6"}}]
        )
        self.assertEqual(bad["status"], "BLOCKED")
        self.assertEqual(self._tx_files(), [])

        src_file = os.path.join(self.target_dir, "libffi.so.8")
        with open(src_file, "w", encoding="utf-8") as f:
            f.write("dummy_so")

        if os.name == "posix":
            res = healer_sandbox.execute_repair_actions(
                [{"action_type": "SYMLINK_LIB", "params": {"link_name": "libffi.so.7", "source_lib": src_file}}],
                tx_id="sym_tx",
            )
            self.assertEqual(res["status"], "HEALED")
            self.assertEqual(res["env_patch"]["LD_LIBRARY_PATH"], self.sandbox_lib_dir)
            link_path = os.path.join(self.sandbox_lib_dir, "libffi.so.7")
            self.assertTrue(os.path.islink(link_path))
            rb = healer_sandbox.rollback_transaction("sym_tx")
            self.assertEqual(rb["status"], "ROLLED_BACK")
            self.assertFalse(os.path.lexists(link_path))
        else:
            # Windows 非管理员可能禁止创建 symlink：探测后降级为 mock 验证调用参数与状态机
            link_path = os.path.join(self.sandbox_lib_dir, "libffi.so.7")
            with mock.patch.object(os, "symlink") as sym_mock, mock.patch.object(os, "remove"):
                res = healer_sandbox.execute_repair_actions(
                    [{"action_type": "SYMLINK_LIB", "params": {"link_name": "libffi.so.7", "source_lib": src_file}}],
                    tx_id="sym_tx_win",
                )
                sym_mock.assert_called_once_with(src_file, link_path)
            self.assertEqual(res["status"], "HEALED")
            rb = healer_sandbox.rollback_transaction("sym_tx_win")
            self.assertEqual(rb["status"], "ROLLED_BACK")

    def test_dnf_install_validation_and_mocked_flows(self):
        bad = healer_sandbox.execute_repair_actions(
            [{"action_type": "DNF_INSTALL", "params": {"package_name": "vim;rm -rf /"}}]
        )
        self.assertEqual(bad["status"], "BLOCKED")
        self.assertEqual(self._tx_files(), [])

        installed_proc = mock.MagicMock(returncode=0)
        with mock.patch.object(subprocess, "run", return_value=installed_proc) as run_mock:
            already = healer_sandbox.execute_repair_actions(
                [{"action_type": "DNF_INSTALL", "params": {"package_name": "libffi"}}]
            )
        run_mock.assert_called_once_with(["rpm", "-q", "libffi"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertEqual(already["status"], "HEALED")
        self.assertIn("已存在", already["actions_taken"][0])

        not_installed = mock.MagicMock(returncode=1)
        install_ok = mock.MagicMock(returncode=0)
        with mock.patch.object(subprocess, "run", side_effect=[not_installed, install_ok]) as run_mock:
            healed = healer_sandbox.execute_repair_actions(
                [{"action_type": "DNF_INSTALL", "params": {"package_name": "libffi"}}],
                tx_id="dnf_tx",
            )
        self.assertEqual(healed["status"], "HEALED")
        self.assertEqual(run_mock.call_args_list[1][0][0], ["dnf", "install", "-y", "libffi"])
        rb = healer_sandbox.rollback_transaction("dnf_tx")
        self.assertEqual(rb["status"], "ROLLED_BACK")
        self.assertIn("sudo dnf remove -y libffi", rb["reverted_actions"][0])

    def test_chmod_fix_blocks_invalid_and_protected_paths(self):
        forbidden = ["", "relative/path.log", "/", "/dev/null", "/proc/1/status", "/sys/kernel/x", "/boot/vmlinuz", "/etc/passwd"]
        with mock.patch("edoctor.healer_sandbox.os.path.abspath", side_effect=posixpath.normpath), \
                mock.patch("edoctor.healer_sandbox.os.path.isabs", side_effect=posixpath.isabs):
            for p in forbidden:
                res = healer_sandbox.execute_repair_actions(
                    [{"action_type": "CHMOD_FIX", "params": {"path": p, "mode": "0644"}}]
                )
                self.assertEqual(res["status"], "BLOCKED", f"路径应当被拦截: {p!r}")
                self.assertTrue(res.get("has_blocked_actions"))
        self.assertEqual(self._tx_files(), [])

    def test_chmod_fix_and_rollback_restores_mode(self):
        target = os.path.join(self.target_dir, "app.log")
        with open(target, "w", encoding="utf-8") as f:
            f.write("log")
        os.chmod(target, 0o600 if os.name == "posix" else 0o644)

        with mock.patch.object(os, "chmod", wraps=os.chmod) as chmod_spy:
            res = healer_sandbox.execute_repair_actions(
                [{"action_type": "CHMOD_FIX", "params": {"path": target, "mode": "0666"}}],
                tx_id="chmod_tx",
            )
            self.assertEqual(res["status"], "HEALED")
            chmod_spy.assert_called_with(os.path.abspath(target), 0o666)
            rb = healer_sandbox.rollback_transaction("chmod_tx")
            self.assertEqual(rb["status"], "ROLLED_BACK")
            self.assertGreaterEqual(chmod_spy.call_count, 2)

    def test_kill_port_pid_protections_and_mocked_kill(self):
        for bad_port in (0, -1, 22, 70000):
            res = healer_sandbox.execute_repair_actions(
                [{"action_type": "KILL_PORT_PID", "params": {"port": bad_port}}]
            )
            self.assertEqual(res["status"], "BLOCKED", f"端口应当被拦截: {bad_port}")

        for sys_pid in (0, 1, os.getpid(), os.getppid()):
            self.assertTrue(healer_sandbox._is_protected_pid(sys_pid))

        with mock.patch.object(healer_sandbox, "_find_port_pids", return_value=[999991]), \
                mock.patch.object(healer_sandbox, "_is_protected_pid", return_value=False), \
                mock.patch.object(os, "kill", side_effect=[None, ProcessLookupError()]) as kill_mock:
            res = healer_sandbox.execute_repair_actions(
                [{"action_type": "KILL_PORT_PID", "params": {"port": 19099}}],
                tx_id="kill_tx",
            )
        self.assertEqual(res["status"], "HEALED")
        self.assertTrue(kill_mock.called)
        rb = healer_sandbox.rollback_transaction("kill_tx")
        self.assertEqual(rb["status"], "ROLLED_BACK")

    def test_write_conf_guards_and_backup_rollback(self):
        bad_paths = ["", "rel.conf", "/usr/bin/bad", "/etc/passwd", "/etc/ssh/sshd_config", "/etc/ssh/custom.conf"]
        with mock.patch("edoctor.healer_sandbox.os.path.abspath", side_effect=posixpath.normpath), \
                mock.patch("edoctor.healer_sandbox.os.path.isabs", side_effect=posixpath.isabs):
            for bp in bad_paths:
                res = healer_sandbox.execute_repair_actions(
                    [{"action_type": "WRITE_CONF", "params": {"path": bp, "content": "x=1"}}]
                )
                self.assertEqual(res["status"], "BLOCKED", f"路径应当被拦截: {bp!r}")

        new_conf = os.path.join(self.target_dir, "new_app.conf")
        existing_conf = os.path.join(self.target_dir, "old_app.conf")
        with open(existing_conf, "w", encoding="utf-8") as f:
            f.write("old_content=1\n")

        with mock.patch.object(healer_sandbox, "ALLOWED_WRITE_PREFIXES", (os.path.abspath(self.target_dir),)):
            res_new = healer_sandbox.execute_repair_actions(
                [{"action_type": "WRITE_CONF", "params": {"path": new_conf, "content": "new=1\n"}}],
                tx_id="wc_new",
            )
            self.assertEqual(res_new["status"], "HEALED")
            self.assertTrue(os.path.exists(new_conf))
            healer_sandbox.rollback_transaction("wc_new")
            self.assertFalse(os.path.exists(new_conf))

            res_upd = healer_sandbox.execute_repair_actions(
                [{"action_type": "WRITE_CONF", "params": {"path": existing_conf, "content": "overwritten=2\n"}}],
                tx_id="wc_upd",
            )
            self.assertEqual(res_upd["status"], "HEALED")
            with open(existing_conf, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "overwritten=2\n")
            healer_sandbox.rollback_transaction("wc_upd")
            with open(existing_conf, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "old_content=1\n")

    def test_start_mock_service_privileged_port_guard_and_rollback(self):
        for priv in (0, 80, 443, 1023, 70000):
            res = healer_sandbox.execute_repair_actions(
                [{"action_type": "START_MOCK_SERVICE", "params": {"port": priv}}]
            )
            self.assertEqual(res["status"], "BLOCKED")

        with mock.patch.object(healer_sandbox, "_find_port_pids", return_value=[]), \
                mock.patch.object(healer_sandbox, "_spawn_mock_tcp_service", return_value=54321) as spawn_mock, \
                mock.patch.object(healer_sandbox.signal, "SIGKILL", 9, create=True), \
                mock.patch.object(os, "kill") as kill_mock:
            res = healer_sandbox.execute_repair_actions(
                [{"action_type": "START_MOCK_SERVICE", "params": {"port": 16380}}],
                tx_id="mock_svc_tx",
            )
            self.assertEqual(res["status"], "HEALED")
            spawn_mock.assert_called_once()
            rb = healer_sandbox.rollback_transaction("mock_svc_tx")
            self.assertEqual(rb["status"], "ROLLED_BACK")
            kill_mock.assert_called_once()

    def test_list_transactions_and_not_found_rollback(self):
        nf = healer_sandbox.rollback_transaction("no_such_tx")
        self.assertEqual(nf["status"], "NOT_FOUND")

        with mock.patch.object(healer_sandbox, "ALLOWED_WRITE_PREFIXES", (os.path.abspath(self.target_dir),)):
            conf = os.path.join(self.target_dir, "listed.conf")
            healer_sandbox.execute_repair_actions(
                [{"action_type": "WRITE_CONF", "params": {"path": conf, "content": "a=1"}}],
                tx_id="tx_list_1",
            )
            items = healer_sandbox.list_transactions()
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["tx_id"], "tx_list_1")
            self.assertFalse(items[0]["rolled_back"])

            healer_sandbox.rollback_transaction("tx_list_1")
            items_after = healer_sandbox.list_transactions()
            self.assertTrue(items_after[0]["rolled_back"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

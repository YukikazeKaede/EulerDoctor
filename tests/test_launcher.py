#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor —— 一键自动启动程序 (start.sh + scripts/auto_start.py) 单元测试

仅依赖 Python 标准库 unittest + unittest.mock，无需 root、BCC 或 FastAPI，
可在 Windows / macOS / openEuler 上 1 秒内完成验证。
"""
import http.server
import json
import os
import threading
import unittest
from unittest import mock

from scripts import auto_start

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class _DummyHealthHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/health":
            payload = json.dumps({"status": "ok", "modules": {}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


class _LegacyCasesHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/cases":
            payload = json.dumps({"cases": []}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


class _LegacyRootOnlyHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            payload = b"<html>EulerDoctor</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


class StartWrapperTests(unittest.TestCase):
    """校验根目录 start.sh 启动壳脚本结构与纯 LF 换行。"""

    def test_start_sh_exists_pure_lf_and_calls_auto_start(self):
        start_sh = os.path.join(PROJECT_ROOT, "start.sh")
        self.assertTrue(os.path.isfile(start_sh))
        with open(start_sh, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"\r", raw, "start.sh 必须保持纯 LF 换行")
        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertNotIn("\U0001f510", text)
        self.assertIn("scripts/auto_start.py", text)
        self.assertIn("sudo env", text)
        self.assertIn("--help", text)
        self.assertIn("--status", text)

    def test_setup_openeuler_sh_pure_lf_visible_dnf_and_fast_failover(self):
        setup_sh = os.path.join(PROJECT_ROOT, "scripts", "setup_openeuler.sh")
        self.assertTrue(os.path.isfile(setup_sh))
        with open(setup_sh, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"\r", raw, "setup_openeuler.sh 必须保持纯 LF 换行")
        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertNotIn("\U0001fa7a", text)
        self.assertNotIn("dnf makecache", text)
        self.assertIn("--setopt=timeout=", text)
        self.assertIn("--setopt=ip_resolve=4", text)
        self.assertIn("--setopt=optional_metadata_types=", text)
        self.assertIn("mirrors.aliyun.com", text)
        self.assertIn("_clear_dnf_locks", text)
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("dnf install") or "dnf install " in stripped:
                self.assertNotIn(
                    ">/dev/null",
                    stripped,
                    f"dnf install 不得静默吞掉输出导致界面看似卡死: {stripped}",
                )
            if "pip install " in stripped and "--help" not in stripped:
                self.assertNotIn(
                    ">/dev/null",
                    stripped,
                    f"pip install 不得静默吞掉输出: {stripped}",
                )


class AutoStartEngineTests(unittest.TestCase):
    """校验 scripts/auto_start.py 的核心启动、端口、健康探测、环境与 systemd 逻辑。"""

    def test_build_parser_defaults_and_flags(self):
        parser = auto_start.build_parser()
        args_default = parser.parse_args([])
        self.assertEqual(args_default.host, "0.0.0.0")
        self.assertEqual(args_default.port, 8000)
        self.assertFalse(args_default.bg)
        self.assertFalse(args_default.stop)
        self.assertFalse(args_default.status)
        self.assertFalse(args_default.reset)
        self.assertFalse(args_default.skip_setup)
        self.assertFalse(args_default.force_setup)
        self.assertFalse(args_default.no_browser)
        self.assertFalse(args_default.enable_autostart)
        self.assertFalse(args_default.disable_autostart)

        args_all = parser.parse_args(
            [
                "--host",
                "127.0.0.1",
                "--port",
                "8080",
                "--bg",
                "--reset",
                "--skip-setup",
                "--no-browser",
            ]
        )
        self.assertEqual(args_all.host, "127.0.0.1")
        self.assertEqual(args_all.port, 8080)
        self.assertTrue(args_all.bg)
        self.assertTrue(args_all.reset)
        self.assertTrue(args_all.skip_setup)
        self.assertTrue(args_all.no_browser)

        for flag, attr in (
            ("--stop", "stop"),
            ("--status", "status"),
            ("--force-setup", "force_setup"),
            ("--enable-autostart", "enable_autostart"),
            ("--disable-autostart", "disable_autostart"),
        ):
            parsed = parser.parse_args([flag])
            self.assertTrue(getattr(parsed, attr))

    def test_build_child_env_guarantees_non_empty_port_and_strips_empty_key(self):
        base = {
            "PATH": os.environ.get("PATH", ""),
            "EULER_DOCTOR_PORT": "",
            "EULER_DOCTOR_HOST": "",
            "DEEPSEEK_API_KEY": "",
            "PYTHONPATH": "/some/other/path",
        }
        env = auto_start.build_child_env("", 8012, base_env=base)
        self.assertEqual(env["EULER_DOCTOR_HOST"], "0.0.0.0")
        self.assertEqual(env["EULER_DOCTOR_PORT"], "8012")
        self.assertNotIn("DEEPSEEK_API_KEY", env)
        self.assertEqual(env["PYTHONPATH"].split(os.pathsep)[0], auto_start.PROJECT_ROOT)

    def test_resolve_listen_port_clean(self):
        with mock.patch.object(auto_start, "is_port_available", return_value=True):
            port, state = auto_start.resolve_listen_port("0.0.0.0", 8000)
        self.assertEqual((port, state), (8000, "clean"))

    def test_resolve_listen_port_restarts_stale_edoctor(self):
        avail_seq = [False, True]
        with (
            mock.patch.object(auto_start, "is_port_available", side_effect=avail_seq),
            mock.patch.object(auto_start, "find_listening_pids", return_value=[99991]),
            mock.patch.object(auto_start, "is_edoctor_web_pid", return_value=True),
            mock.patch.object(auto_start, "stop_pids", return_value=[99991]) as m_stop,
        ):
            port, state = auto_start.resolve_listen_port("0.0.0.0", 8000)
        m_stop.assert_called_once_with([99991])
        self.assertEqual((port, state), (8000, "restarted_stale"))

    def test_resolve_listen_port_switches_when_occupied_by_other_process(self):
        def _fake_avail(_host, port):
            return port == 8001

        with (
            mock.patch.object(auto_start, "is_port_available", side_effect=_fake_avail),
            mock.patch.object(auto_start, "find_listening_pids", return_value=[4242]),
            mock.patch.object(auto_start, "is_edoctor_web_pid", return_value=False),
            mock.patch.object(auto_start, "stop_pids") as m_stop,
        ):
            port, state = auto_start.resolve_listen_port("0.0.0.0", 8000)
        m_stop.assert_not_called()
        self.assertEqual((port, state), (8001, "switched_port"))

    def test_wait_for_health_success(self):
        proc = mock.MagicMock()
        proc.poll.return_value = None
        with mock.patch.object(
            auto_start, "probe_health", side_effect=[None, {"status": "ok"}]
        ):
            ok, reason, data = auto_start.wait_for_health(
                8000, proc=proc, timeout=2.0, interval=0.01
            )
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        self.assertEqual(data, {"status": "ok"})

    def test_wait_for_health_early_exit(self):
        proc = mock.MagicMock()
        proc.poll.return_value = 1
        ok, reason, data = auto_start.wait_for_health(
            8000, proc=proc, timeout=2.0, interval=0.01
        )
        self.assertFalse(ok)
        self.assertIn("exit_code=1", reason)
        self.assertIsNone(data)

    def test_wait_for_health_timeout(self):
        with mock.patch.object(auto_start, "probe_health", return_value=None):
            ok, reason, data = auto_start.wait_for_health(
                8000, proc=None, timeout=0.05, interval=0.01
            )
        self.assertFalse(ok)
        self.assertIn("未响应", reason)
        self.assertIsNone(data)

    def test_probe_health_bypasses_http_proxy(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _DummyHealthHandler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            with mock.patch.dict(
                os.environ,
                {"http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"},
            ):
                data = auto_start.probe_health(port, timeout=2.0)
            self.assertIsNotNone(data)
            self.assertEqual(data.get("status"), "ok")
        finally:
            server.shutdown()
            server.server_close()

    def test_probe_health_falls_back_on_legacy_404(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _LegacyCasesHandler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            data = auto_start.probe_health(port, timeout=2.0)
            self.assertEqual(
                data, {"status": "ok", "legacy": True, "endpoint": "/api/cases"}
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_probe_health_falls_back_to_root_when_cases_also_404(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _LegacyRootOnlyHandler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            data = auto_start.probe_health(port, timeout=2.0)
            self.assertEqual(
                data, {"status": "ok", "legacy": True, "endpoint": "/"}
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_prioritize_ips_filters_and_ranks_lan_first(self):
        ips = [
            "127.0.0.1",
            "169.254.10.2",
            "172.17.0.1",
            "192.168.122.1",
            "192.168.108.130",
            "10.0.2.15",
            "192.168.108.130",
        ]
        ranked = auto_start.prioritize_ips(ips)
        self.assertNotIn("127.0.0.1", ranked)
        self.assertNotIn("169.254.10.2", ranked)
        self.assertEqual(ranked[:2], ["192.168.108.130", "10.0.2.15"])
        self.assertEqual(set(ranked[2:]), {"172.17.0.1", "192.168.122.1"})

    def test_render_systemd_unit(self):
        unit = auto_start.render_systemd_unit(
            "/opt/euler-doctor", "/usr/bin/python3", "0.0.0.0", 8080
        )
        self.assertIn("WorkingDirectory=/opt/euler-doctor", unit)
        self.assertIn('Environment="PYTHONPATH=/opt/euler-doctor"', unit)
        self.assertIn('Environment="EULER_DOCTOR_HOST=0.0.0.0"', unit)
        self.assertIn('Environment="EULER_DOCTOR_PORT=8080"', unit)
        self.assertIn("ExecStart=/usr/bin/python3 -m edoctor.web_server", unit)
        self.assertIn("WantedBy=multi-user.target", unit)

    def test_ensure_environment_skips_when_ready(self):
        ready_status = {
            "missing_web": [],
            "has_bcc": True,
            "has_kernel_headers": True,
            "has_strace": True,
            "has_ss": True,
            "ready": True,
        }
        with (
            mock.patch.object(auto_start, "_try_heal_kernel_headers"),
            mock.patch.object(auto_start, "check_env_status", return_value=ready_status),
            mock.patch.object(auto_start.subprocess, "run") as m_run,
        ):
            res = auto_start.ensure_environment()
        m_run.assert_not_called()
        self.assertTrue(res["ready"])

    def test_ensure_environment_runs_setup_when_missing_deps(self):
        missing_status = {
            "missing_web": ["fastapi"],
            "has_bcc": False,
            "has_kernel_headers": False,
            "ready": False,
        }
        ready_status = {
            "missing_web": [],
            "has_bcc": True,
            "has_kernel_headers": True,
            "ready": True,
        }
        with (
            mock.patch.object(auto_start, "_try_heal_kernel_headers"),
            mock.patch.object(
                auto_start, "check_env_status", side_effect=[missing_status, ready_status]
            ),
            mock.patch.object(auto_start.subprocess, "run") as m_run,
        ):
            res = auto_start.ensure_environment()
        self.assertTrue(m_run.called)
        self.assertIn("setup_openeuler.sh", m_run.call_args[0][0][1])
        self.assertTrue(res["ready"])

    def test_ensure_environment_raises_when_web_deps_still_missing(self):
        still_missing = {
            "missing_web": ["fastapi", "uvicorn"],
            "has_bcc": False,
            "has_kernel_headers": False,
            "ready": False,
        }
        with (
            mock.patch.object(auto_start, "_try_heal_kernel_headers"),
            mock.patch.object(auto_start, "check_env_status", return_value=still_missing),
            mock.patch.object(auto_start.subprocess, "run"),
            mock.patch.object(auto_start, "_install_web_deps_via_pip") as m_pip,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                auto_start.ensure_environment()
        m_pip.assert_called_once()
        self.assertIn("fastapi", str(ctx.exception))

    def test_ensure_environment_warns_not_crashes_when_only_bcc_missing(self):
        missing_bcc = {
            "missing_web": [],
            "has_bcc": False,
            "has_kernel_headers": False,
            "ready": False,
        }
        with (
            mock.patch.object(auto_start, "_try_heal_kernel_headers"),
            mock.patch.object(auto_start, "check_env_status", return_value=missing_bcc),
            mock.patch.object(auto_start.subprocess, "run"),
        ):
            res = auto_start.ensure_environment()
        self.assertEqual(res["missing_web"], [])
        self.assertFalse(res["has_bcc"])

    def test_install_web_deps_prefers_tsinghua_mirror_first(self):
        called_cmds = []

        def _fake_run(cmd, **_kwargs):
            called_cmds.append(cmd)
            m = mock.MagicMock()
            m.returncode = 0
            return m

        with (
            mock.patch.object(auto_start, "_pip_supports_break_system_packages", return_value=True),
            mock.patch.object(auto_start.subprocess, "run", side_effect=_fake_run),
        ):
            auto_start._install_web_deps_via_pip()

        self.assertEqual(len(called_cmds), 1)
        self.assertIn(auto_start.TSINGHUA_PYPI, called_cmds[0])
        self.assertIn("--break-system-packages", called_cmds[0])

    def test_ensure_environment_refreshes_import_state_after_setup(self):
        missing_status = {
            "missing_web": ["fastapi"],
            "has_bcc": False,
            "has_kernel_headers": False,
            "ready": False,
        }
        ready_status = {
            "missing_web": [],
            "has_bcc": True,
            "has_kernel_headers": True,
            "ready": True,
        }
        with (
            mock.patch.object(auto_start, "_try_heal_kernel_headers"),
            mock.patch.object(auto_start, "_refresh_import_state") as m_refresh,
            mock.patch.object(
                auto_start, "check_env_status", side_effect=[missing_status, ready_status]
            ),
            mock.patch.object(auto_start.subprocess, "run"),
        ):
            res = auto_start.ensure_environment()
        m_refresh.assert_called_once()
        self.assertTrue(res["ready"])


if __name__ == "__main__":
    unittest.main()

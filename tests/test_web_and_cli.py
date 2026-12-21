#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor —— Web 大屏与 CLI 的无 root 自动化回归测试（队友 3 独占维护）

设计约束（对应阶段三规范 3.3 第 2 条）：
  1. 只用标准库 unittest + unittest.mock，不引入 pytest；
  2. 不需要 root、不需要 BCC/libbpf、不需要外网 DeepSeek Key，
     在 macOS / Windows / 任意 Linux 上 1 秒内跑完；
  3. 底层 eBPF 调用一律用 mock 桩掉，只验证"接口契约与防护逻辑"是否正确。

覆盖重点：
  · 页面可访问性与关键 DOM 锚点（7 靶场列表、压测预设、离线兜底样式）
  · /api/health、/api/cases、/api/transactions 的返回口径
  · /api/heal/{case_id} 对 action_type=NONE 的服务端拦截（阶段二加固点）
  · /api/heal_custom 对全 NONE 动作的拒绝执行（不改动系统）
  · CLI 对 NONE 的安全跳过提示、Rich 对 [TargetApp] 等方括号的转义不崩溃

运行：
    python3 -m unittest tests.test_web_and_cli -v
    python3 -m unittest discover -s tests -p "test_*.py" -v
"""
import argparse
import importlib.util
import io
import unittest
from unittest import mock

HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
HAS_RICH = importlib.util.find_spec("rich") is not None

if HAS_FASTAPI:
    from fastapi.testclient import TestClient

    from edoctor import healer_sandbox, web_server

    client = TestClient(web_server.app)


# ==========================================================================
# 共用的假数据结构：模拟队长 eBPF 追踪返回的口径（契约 A）
# ==========================================================================
def fake_trace(exit_code=-11, mode="BCC_KERNEL_EBPF"):
    return {
        "cmd": "python3 -m chaos_lab.run_chaos_case 7",
        "pid": 4321,
        "tracked_pids": [4321, 4322],
        "exit_code": exit_code,
        "duration_ms": 41.8,
        "ebpf_mode": mode,
        "stdout": "",
        "stderr": "Segmentation fault (core dumped)",
        "kernel_events": [
            {"pid": 4321, "comm": "app7", "syscall": "openat",
             "target": "/usr/lib64/libffi.so.7", "errno_str": "-ENOENT", "errno_code": -2},
        ],
    }


@unittest.skipUnless(HAS_FASTAPI, "未安装 fastapi，跳过 Web 测试")
class WebPageTests(unittest.TestCase):
    """前端单页的可访问性与关键锚点。"""

    def setUp(self):
        self.resp = client.get("/")
        self.html = self.resp.text

    def test_index_returns_200_and_html(self):
        self.assertEqual(self.resp.status_code, 200)
        self.assertIn("text/html", self.resp.headers.get("content-type", ""))
        self.assertIn("EulerDoctor", self.html)

    def test_key_dom_anchors_exist(self):
        """评审演示要点的锚点必须都在，避免改样式时误删。"""
        for anchor in (
            'id="cmd-input"',          # 任意命令诊断输入框
            'id="btn-run-custom"',     # 启动内核追踪诊断
            'id="btn-bench"',          # 实时压测
            'id="case-list"',          # 7 靶场动态列表容器
            'id="bench-chart"',        # 压测图表容器
            'id="ai-panel"',           # AI 处方
            'id="actions-panel"',      # repair_actions 卡片区
            'id="tx-list"',            # 事务时光机
            'id="key-modal"',          # DeepSeek Key 弹窗
            'id="badge-offline"',      # 离线零依赖模式徽章
        ):
            self.assertIn(anchor, self.html, f"页面缺少关键锚点 {anchor}")

    def test_benchmark_presets_present(self):
        """答辩一键压测的两个预设按钮必须在（Case 1 / 2 万次 stat）。"""
        self.assertIn("runBenchPreset('case1')", self.html)
        self.assertIn("runBenchPreset('stat20000')", self.html)
        self.assertIn("20000", self.html)

    def test_offline_fallback_css_embedded(self):
        """断网兜底是阶段三硬性要求：内联样式必须自带工具类与纯 CSS 柱状图。"""
        self.assertIn(".offline-only", self.html)
        self.assertIn(".bench-css", self.html)
        self.assertIn(".bench-fill", self.html)
        self.assertIn("@media (min-width: 1280px)", self.html)
        # 离线探测必须真的会触发，而不是只写了个徽章
        self.assertIn("ED_CDN.offline", self.html)
        self.assertIn("renderBenchFallback", self.html)

    def test_custom_diagnose_and_heal_endpoints_wired(self):
        """页面脚本必须连到自定义诊断 / 自愈 / 事务三个接口。"""
        for path in ("/api/diagnose_custom", "/api/heal_custom", "/api/transactions"):
            self.assertIn(path, self.html, f"前端未调用 {path}")


@unittest.skipUnless(HAS_FASTAPI, "未安装 fastapi，跳过 Web 测试")
class ApiContractTests(unittest.TestCase):
    """后端接口的返回口径（不触发任何真实 eBPF / 系统修改）。"""

    def test_health_ok_and_module_flags(self):
        resp = client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "ok")
        self.assertIn("modules", data)
        self.assertTrue(data["modules"]["ebpf_tracer.run_with_ebpf_trace"])
        self.assertEqual(data["cases"], [1, 2, 3, 4, 5, 6, 7])

    def test_cases_returns_seven(self):
        resp = client.get("/api/cases")
        self.assertEqual(resp.status_code, 200)
        cases = resp.json()["cases"]
        self.assertEqual(len(cases), 7, "靶场必须是 7 个（阶段二已从 5 扩到 7）")
        self.assertEqual([c["id"] for c in cases], [1, 2, 3, 4, 5, 6, 7])
        for c in cases:
            self.assertTrue(c.get("title"))
            self.assertTrue(c.get("category"))

    def test_transactions_returns_list(self):
        with mock.patch.object(
            healer_sandbox, "list_transactions",
            return_value=[{"tx_id": "tx_1", "timestamp": "2026-11-21 19:00:00",
                           "rolled_back": False, "actions_taken": ["SYMLINK_LIB"]}],
        ):
            resp = client.get("/api/transactions?limit=6")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertFalse(data["degraded"])
        self.assertEqual(len(data["transactions"]), 1)
        self.assertEqual(data["transactions"][0]["tx_id"], "tx_1")

    def test_transactions_degraded_when_not_ready(self):
        """队长尚未合入 list_transactions 时必须降级为空列表而不是 500。"""
        with mock.patch.object(healer_sandbox, "list_transactions", None):
            resp = client.get("/api/transactions")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["transactions"], [])
        self.assertTrue(data["degraded"])


@unittest.skipUnless(HAS_FASTAPI, "未安装 fastapi，跳过 Web 测试")
class NoneGuardTests(unittest.TestCase):
    """NONE 拦截：这是"AI 不许乱动系统"的最后一道防线，必须服务端兜住。"""

    def test_heal_case7_none_returns_skipped(self):
        """/api/heal/7：队长 apply_healing 对 NONE 只跳过，接口要如实回报 SKIPPED。"""
        with mock.patch.object(
            healer_sandbox, "apply_healing",
            return_value={"status": "HEALED",
                          "actions_taken": ["[跳过] action_type=NONE：代码级缺陷，需人工修复"]},
        ), mock.patch.object(web_server, "_call_trace", return_value=fake_trace(-11)):
            resp = client.post("/api/heal/7")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "SKIPPED")
        self.assertTrue(data["skipped"])
        self.assertFalse(data["success"])

    def test_heal_custom_all_none_refuses_to_touch_system(self):
        """全 NONE 动作必须直接拒绝，连 execute_repair_actions 都不许调用。"""
        with mock.patch.object(web_server, "_call_repair_actions") as repair, \
                mock.patch.object(web_server, "_call_trace") as trace:
            resp = client.post("/api/heal_custom", json={
                "cmd": "python3 -m chaos_lab.run_chaos_case 7",
                "actions": [{"action_type": "NONE", "risk_level": "HIGH", "params": {}}],
            })

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "SKIPPED")
        self.assertTrue(data["skipped"])
        self.assertFalse(data["success"])
        self.assertIsNone(data["verification_trace"])
        repair.assert_not_called()
        trace.assert_not_called()

    def test_heal_custom_rejects_empty_actions(self):
        resp = client.post("/api/heal_custom", json={"cmd": "ls /nope", "actions": []})
        self.assertEqual(resp.status_code, 400)

    def test_heal_custom_executes_and_reruns(self):
        """正常动作：执行后必须带 env_patch 重跑，并以 exit_code=0 判定 success。"""
        heal_res = {"status": "HEALED", "tx_id": "tx_abc123",
                    "log_lines": ["SYMLINK_LIB 已建立"], "env_patch": {"LD_LIBRARY_PATH": "/tmp/x"}}
        with mock.patch.object(web_server, "_call_repair_actions", return_value=heal_res), \
                mock.patch.object(web_server, "_call_trace", return_value=fake_trace(0)) as trace:
            resp = client.post("/api/heal_custom", json={
                "cmd": "python3 -m chaos_lab.run_chaos_case 1",
                "actions": [{"action_type": "SYMLINK_LIB", "risk_level": "LOW",
                             "params": {"target": "libffi.so.7", "source": "libffi.so.8"}}],
            })

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["tx_id"], "tx_abc123")
        self.assertTrue(data["success"])
        self.assertEqual(data["env_patch"]["LD_LIBRARY_PATH"], "/tmp/x")
        # 重跑必须把 env_patch 带进去，否则软链接补丁的验证是假的
        self.assertEqual(trace.call_args[0][1], {"LD_LIBRARY_PATH": "/tmp/x"})

    def test_normalize_bench_maps_native_ms(self):
        """压测口径归一：队长新版的 native_ms 要等价映射到前端读的 baseline_ms。"""
        out = web_server._normalize_bench({
            "cmd": "x", "native_ms": 64.47, "ebpf_ms": 108.75, "strace_ms": 1266.61,
            "strace_available": True,
        })
        self.assertEqual(out["baseline_ms"], 64.47)
        self.assertEqual(out["native_ms"], 64.47)
        self.assertEqual(out["speedup_ratio"], 11.65)
        self.assertFalse(out["estimated"])

    def test_normalize_bench_without_strace_is_marked_estimated(self):
        out = web_server._normalize_bench({"ebpf_ms": 100.0, "strace_ms": 0})
        self.assertTrue(out["estimated"])
        self.assertFalse(out["strace_available"])
        self.assertEqual(out["speedup_ratio"], 0.0)
        self.assertIn("strace", out["note"])


@unittest.skipUnless(HAS_RICH, "未安装 rich，跳过 CLI 测试")
class CliTests(unittest.TestCase):
    """CLI：NONE 必须安全跳过；Rich 不能因方括号标记崩溃。"""

    def setUp(self):
        from rich.console import Console

        from edoctor import cli

        self.cli = cli
        self.buf = io.StringIO()
        # 用内存 Console 接管输出，避免污染测试报告，同时保留真实渲染路径
        self._orig = cli.console
        cli.console = Console(file=self.buf, force_terminal=False, width=120,
                              no_color=True, highlight=False)

    def tearDown(self):
        self.cli.console = self._orig

    def _args(self, **kw):
        base = dict(command=["python3", "-m", "chaos_lab.run_chaos_case", "7"],
                    api_key="", tx_id="", yes=True, force=False)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_none_action_skips_healing(self):
        """action_type=NONE 时只提示、不执行，且不能产生任何事务。"""
        diag = {
            "initial_trace": fake_trace(-11),
            "openeuler_probe": {"os_pretty_name": "openEuler 24.03 LTS-SP4", "kernel_arch": "aarch64"},
            "ai_diagnosis": {
                "engine": "本地 RAG", "root_cause": "空指针解引用（程序自身缺陷）",
                "mechanism_analysis": "内核对非法地址访问投递 SIGSEGV",
                "fix_plan": "需开发者修复代码，工具不得自动修改",
                "safety_note": "NONE：拒绝自动修改系统",
                "repair_actions": [{"action_type": "NONE", "risk_level": "HIGH", "params": {}}],
            },
        }
        with mock.patch.object(self.cli, "_diagnose", return_value=diag), \
                mock.patch.object(self.cli, "_heal") as heal:
            code = self.cli.cmd_run(self._args())

        out = self.buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("NONE", out)
        self.assertIn("已主动跳过", out)
        heal.assert_not_called()

    def test_rich_escape_survives_bracket_markup(self):
        """stderr 里的 [TargetApp] 会被 Rich 当成标记语法，必须 escape 后不崩。"""
        trace = fake_trace(-11)
        trace["stderr"] = "[TargetApp] Fatal: cannot open [/usr/lib64/libffi.so.7] \\o/"
        trace["stdout"] = "[/]"
        self.cli._print_trace(trace)   # 不抛 MarkupError 即通过
        out = self.buf.getvalue()
        self.assertIn("TargetApp", out)

    def test_print_actions_escapes_params(self):
        """动作参数里带方括号也必须安全渲染。"""
        self.cli._print_actions([
            {"action_type": "SYMLINK_LIB", "risk_level": "LOW",
             "params": {"target": "[libffi.so.7]", "source": "libffi.so.8"}},
        ])
        out = self.buf.getvalue()
        self.assertIn("SYMLINK_LIB", out)
        self.assertIn("libffi.so.7", out)

    def test_rollback_degraded_reports_failure(self):
        with mock.patch.object(self.cli, "_rollback",
                               return_value={"status": "DEGRADED", "tx_id": "tx_x",
                                             "log_lines": ["接口尚未就绪"], "degraded": True}):
            code = self.cli.cmd_rollback(argparse.Namespace(tx_id="tx_x"))
        self.assertEqual(code, 1)
        self.assertIn("未产生实际变更", self.buf.getvalue())

    def test_subparser_entrypoint_exists(self):
        """pyproject.toml 声明 edoctor = edoctor.cli:main，入口必须存在且可调用。"""
        self.assertTrue(callable(self.cli.main))


@unittest.skipUnless(HAS_FASTAPI, "未安装 fastapi，跳过 Web 测试")
class AutoDoctorApiContractTests(unittest.TestCase):
    """零命令行自主急诊（c695ff5 新增）三个路由的契约与降级行为。

    底层 auto_doctor / ai_doctor 一律 mock，不依赖 root、BCC、X11 或桌面会话。
    """

    def test_auto_scan_returns_desktop_context_and_candidates(self):
        ctx = {"user": "student", "display": ":0", "home": "/home/student"}
        cands = [{"name": "ente-auth-v4.3.6-x86_64.AppImage",
                  "path": "/home/student/Downloads/ente-auth-v4.3.6-x86_64.AppImage",
                  "kind": "appimage", "reasons": ["AppImage 启动失败"]}]
        with mock.patch.object(web_server.auto_doctor, "detect_desktop_context", return_value=ctx), \
                mock.patch.object(web_server.auto_doctor, "scan_candidate_apps", return_value=cands) as scan:
            resp = client.get("/api/auto/scan")

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["desktop_context"]["user"], "student")
        self.assertEqual(data["candidates"][0]["name"], "ente-auth-v4.3.6-x86_64.AppImage")
        self.assertEqual(scan.call_args.kwargs.get("desktop_ctx"), ctx)

    def test_auto_scan_failure_degrades_to_500_with_detail(self):
        """扫描异常不能伪装成空列表，必须把 traceback 作为 detail 返回给前端显示。"""
        with mock.patch.object(web_server.auto_doctor, "detect_desktop_context",
                               side_effect=RuntimeError("no X11 display")):
            resp = client.get("/api/auto/scan")
        self.assertEqual(resp.status_code, 500)
        self.assertIn("no X11 display", resp.json()["detail"])

    def test_auto_run_clamps_rounds_and_strips_target(self):
        result = {"status": "HEALED", "summary": "已修复", "tx_id": "tx_auto_1", "rounds": []}
        with mock.patch.object(web_server.auto_doctor, "run_auto_doctor", return_value=result) as run:
            resp = client.post("/api/auto/run", json={
                "api_key": "sk-test", "target_path": "  /opt/app  ",
                "auto_heal": True, "auto_launch": False,
                "max_rounds": 99, "allow_privileged": False,
            })

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "HEALED")
        kw = run.call_args.kwargs
        self.assertEqual(kw["api_key"], "sk-test")
        self.assertEqual(kw["target_path"], "/opt/app")
        self.assertEqual(kw["max_rounds"], 6, "max_rounds 必须被夹在 1..6，防止无限修复")
        self.assertFalse(kw["auto_launch"])
        self.assertFalse(kw["allow_privileged"])

    def test_auto_run_defaults_and_error_path(self):
        with mock.patch.object(web_server.auto_doctor, "run_auto_doctor",
                               return_value={"status": "NO_CANDIDATE", "rounds": []}) as run:
            resp = client.post("/api/auto/run", json={})
        self.assertEqual(resp.status_code, 200)
        kw = run.call_args.kwargs
        self.assertEqual(kw["max_rounds"], 5)
        self.assertTrue(kw["auto_heal"])
        self.assertTrue(kw["auto_launch"])
        self.assertTrue(kw["allow_privileged"])

        with mock.patch.object(web_server.auto_doctor, "run_auto_doctor",
                               side_effect=RuntimeError("boom-auto")):
            resp = client.post("/api/auto/run", json={"target_path": "/x"})
        self.assertEqual(resp.status_code, 500)
        self.assertIn("boom-auto", resp.json()["detail"])

    def test_auto_launch_validates_empty_target_and_launcher(self):
        with mock.patch.object(web_server.auto_doctor, "launch_repaired_app") as launch:
            resp = client.post("/api/auto/launch", json={"target_path": "  ", "launcher_path": ""})
        self.assertEqual(resp.status_code, 400)
        launch.assert_not_called()

    def test_auto_launch_stops_running_copy_and_sanitizes_env(self):
        target = "/home/student/Downloads/demo.AppImage"
        ctx = {"user": "student", "display": ":0"}
        running = [{"path": target, "name": "demo.AppImage", "running_pids": [4321]}]
        with mock.patch.object(web_server.auto_doctor, "detect_desktop_context", return_value=ctx), \
                mock.patch.object(web_server.auto_doctor, "scan_candidate_apps", return_value=running), \
                mock.patch.object(web_server.auto_doctor, "stop_candidate_processes") as stop, \
                mock.patch.object(web_server.ai_doctor, "sanitize_runtime_env",
                                  return_value={"LD_LIBRARY_PATH": "/tmp/euler_doctor_sandbox/lib"}) as san, \
                mock.patch.object(web_server.auto_doctor, "launch_repaired_app",
                                  return_value={"launched": True, "pid": 9999}) as launch:
            resp = client.post("/api/auto/launch", json={
                "target_path": target,
                "env_patch": {"LD_LIBRARY_PATH": "/tmp/euler_doctor_sandbox/lib",
                              "DROP_ME": "x"},
            })

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["launched"])
        stop.assert_called_once()
        san.assert_called_once()
        kw = launch.call_args.kwargs
        self.assertEqual(kw["env_patch"], {"LD_LIBRARY_PATH": "/tmp/euler_doctor_sandbox/lib"})
        self.assertEqual(kw["launcher_path"], "")
        self.assertEqual(kw["desktop_ctx"], ctx)


@unittest.skipUnless(HAS_RICH, "未安装 rich，跳过 CLI 测试")
class CliAutoCommandTests(unittest.TestCase):
    """`edoctor auto` 子命令：参数解析、扫描列表、状态码与安全降级。"""

    def setUp(self):
        from rich.console import Console

        from edoctor import cli

        self.cli = cli
        self.buf = io.StringIO()
        self._orig = cli.console
        cli.console = Console(file=self.buf, force_terminal=False, width=140,
                              no_color=True, highlight=False)

    def tearDown(self):
        self.cli.console = self._orig

    def _auto_args(self, **kw):
        base = dict(api_key="", target="", scan_only=False, no_launch=False,
                    no_privileged=False)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_auto_subparser_parses_all_flags(self):
        captured = {}
        argv = ["edoctor", "auto", "--api-key", "sk-x", "--target", "/opt/demo.AppImage",
                "--scan-only", "--no-launch", "--no-privileged"]

        def fake_cmd(args):
            captured["args"] = args
            return 0

        with mock.patch.object(self.cli, "cmd_auto", side_effect=fake_cmd), \
                mock.patch("sys.argv", argv):
            with self.assertRaises(SystemExit) as cm:
                self.cli.main()
        self.assertEqual(cm.exception.code, 0)
        a = captured["args"]
        self.assertEqual(a.action, "auto")
        self.assertEqual(a.api_key, "sk-x")
        self.assertEqual(a.target, "/opt/demo.AppImage")
        self.assertTrue(a.scan_only)
        self.assertTrue(a.no_launch)
        self.assertTrue(a.no_privileged)

    def test_auto_scan_only_renders_candidate_table(self):
        ctx = {"user": "student", "display": ":0"}
        cands = [{"name": "demo.AppImage", "kind": "appimage",
                  "path": "/home/student/Downloads/demo.AppImage",
                  "reasons": ["近期下载", "启动退出码非 0"]}]
        with mock.patch.object(self.cli.auto_doctor, "detect_desktop_context", return_value=ctx), \
                mock.patch.object(self.cli.auto_doctor, "scan_candidate_apps", return_value=cands), \
                mock.patch.object(self.cli.auto_doctor, "run_auto_doctor") as run:
            code = self.cli.cmd_auto(self._auto_args(scan_only=True))

        self.assertEqual(code, 0)
        run.assert_not_called()
        out = self.buf.getvalue()
        self.assertIn("student", out)
        self.assertIn("demo.AppImage", out)
        self.assertIn("近期下载", out)

    def test_auto_run_passes_flags_and_prints_rollback_hint(self):
        res = {
            "status": "HEALED",
            "summary": "已自动修复 demo.AppImage 并重新拉起",
            "tx_id": "tx_auto_20261218",
            "rounds": [{"round": 1, "heal": {"actions_taken": ["SYMLINK_LIB libz.so.1"]}}],
            "visual_report": {"window_found": True, "is_blank_or_black": False,
                              "note": "窗口非纯黑"},
        }
        with mock.patch.object(self.cli.auto_doctor, "run_auto_doctor", return_value=res) as run:
            code = self.cli.cmd_auto(self._auto_args(target="/opt/demo.AppImage", api_key="sk-k"))

        self.assertEqual(code, 0)
        kw = run.call_args.kwargs
        self.assertEqual(kw["api_key"], "sk-k")
        self.assertEqual(kw["target_path"], "/opt/demo.AppImage")
        self.assertTrue(kw["auto_heal"])
        self.assertTrue(kw["auto_launch"])
        self.assertEqual(kw["max_rounds"], 5)
        self.assertTrue(kw["allow_privileged"])
        out = self.buf.getvalue()
        self.assertIn("HEALED", out)
        self.assertIn("tx_auto_20261218", out)
        self.assertIn("rollback", out)

    def test_auto_no_launch_and_no_privileged_flags_disable_heal_extras(self):
        with mock.patch.object(self.cli.auto_doctor, "run_auto_doctor",
                               return_value={"status": "NO_CANDIDATE", "rounds": []}) as run:
            code = self.cli.cmd_auto(self._auto_args(no_launch=True, no_privileged=True))
        self.assertEqual(code, 0)
        self.assertFalse(run.call_args.kwargs["auto_launch"])
        self.assertFalse(run.call_args.kwargs["allow_privileged"])
        self.assertIn("NO_CANDIDATE", self.buf.getvalue())

    def test_auto_manual_required_is_safe_zero_and_blank_window_is_reported(self):
        res = {
            "status": "MANUAL_REQUIRED",
            "summary": "需人工处理，未执行危险修复",
            "visual_report": {"window_found": True, "is_blank_or_black": True,
                              "note": "black_ratio=1.0"},
        }
        with mock.patch.object(self.cli.auto_doctor, "run_auto_doctor", return_value=res):
            code = self.cli.cmd_auto(self._auto_args())
        self.assertEqual(code, 0, "MANUAL_REQUIRED 是受控跳过，不是程序失败")
        out = self.buf.getvalue()
        self.assertIn("MANUAL_REQUIRED", out)
        self.assertIn("纯黑/空白", out)

    def test_auto_unknown_or_failed_status_returns_nonzero(self):
        with mock.patch.object(self.cli.auto_doctor, "run_auto_doctor",
                               return_value={"status": "FAILED", "summary": "重跑仍未通过"}):
            code = self.cli.cmd_auto(self._auto_args())
        self.assertEqual(code, 1)
        self.assertIn("FAILED", self.buf.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)

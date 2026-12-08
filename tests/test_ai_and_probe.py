#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - AI 诊断引擎 / openEuler 探针 / RAG 知识库 无 root 自动化单元测试

覆盖《05_阶段三_封版交付与答辩冲刺_任务与协作规范.md》§3.2 第 2 条要求的 6 类关键测试：
    1. 知识库契约与双架构完整性
    2. Case 3 `_event_target` 回归（沙箱噪音抢先）
    3. RAG 防误命中两道门控
    4. `_sanitize_actions` 白名单清洗对抗
    5. 离线兜底与 NONE 拦截
    6. Mock 云端 JSON 解析与非 JSON 降级

设计约束（很重要，评审现场可能就是一台断网的笔记本）：
    * 只用标准库 unittest + unittest.mock，不依赖 pytest / BCC / root / 外网 / DeepSeek Key；
    * 不真正挂 eBPF、不真正执行 dnf/ss/ldconfig —— 需要外部命令的地方一律 patch；
    * 全量用例在 Windows / macOS / openEuler 上均可在 1 秒内跑完。

运行：
    python3 -m unittest discover -s tests -p "test_*.py" -v
    python3 tests/test_ai_and_probe.py            # 单文件直跑
"""
import json
import os
import re
import sys
import unittest
from unittest import mock

# 允许 `python tests/test_ai_and_probe.py` 直跑：把仓库根目录塞进 sys.path
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from edoctor import ai_doctor, openeuler_probe  # noqa: E402
from edoctor.ai_doctor import (  # noqa: E402
    ALLOWED_ACTIONS,
    FS_TARGET_SYSCALLS,
    _event_target,
    _local_diagnosis,
    _missing_lib,
    _sanitize_actions,
    generate_ai_diagnosis,
)

KB_PATH = os.path.join(ROOT, "edoctor", "knowledge_base.json")
KB_REQUIRED_FIELDS = {
    "id",
    "keyword",
    "errno_code",
    "ubuntu_pkg",
    "openeuler_pkg",
    "symptom",
    "best_practice",
    "repair_action_template",
}
ARCH_SUFFIX_RE = re.compile(r"(?:[._-])(x86_64|aarch64|amd64|arm64|noarch)\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# 测试夹具
# ---------------------------------------------------------------------------
def ev(syscall, target, errno_code, errno_str=None, extra=None, pid=4242):
    """构造一条与 ebpf_tracer 返回结构一致的 kernel_event。"""
    if errno_str is None:
        errno_str = f"-E{abs(errno_code)} ({errno_code})"
    return {
        "timestamp": 0.01,
        "pid": pid,
        "comm": "python3",
        "syscall": syscall,
        "target": target,
        "errno_code": errno_code,
        "errno_str": errno_str,
        "extra": extra or {},
    }


def trace(events, exit_code=1, stderr="", stdout="", cmd="python3 -m chaos_lab.run_chaos_case"):
    return {
        "cmd": cmd,
        "pid": 4242,
        "tracked_pids": [4242],
        "exit_code": exit_code,
        "duration_ms": 12.3,
        "ebpf_mode": "BCC_KERNEL_EBPF",
        "stdout": stdout,
        "stderr": stderr,
        "kernel_events": events,
    }


def probe(evidence=None, rag=None, os_pretty="openEuler 24.03 LTS-SP4", arch="Linux 6.6.0 (x86_64)"):
    return {
        "os_pretty_name": os_pretty,
        "kernel_arch": arch,
        "system_evidence": evidence or [],
        "rag_matches": rag or [],
    }


def load_kb():
    with open(KB_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def kb_entry(entry_id):
    for item in load_kb():
        if item["id"] == entry_id:
            return item
    raise AssertionError(f"知识库中不存在条目 {entry_id}")


def make_ctx(targets=(), errnos=(), syscalls=(), ports=(), signals=(), stderr="", bad_interpreter=False):
    """构造 openeuler_probe._match_rag 需要的上下文（与 probe 内部 ctx 保持同构）。"""
    errno_list = list(errnos)
    return {
        "targets": list(targets),
        "errnos": set(errno_list),
        "syscalls": set(syscalls),
        "ports": set(ports),
        "signals": set(signals),
        "stderr": stderr,
        "last_errno": errno_list[-1] if errno_list else None,
        "bad_interpreter": bad_interpreter,
    }


# ---------------------------------------------------------------------------
# 1. 知识库契约与双架构完整性
# ---------------------------------------------------------------------------
class TestKnowledgeBaseContract(unittest.TestCase):
    """RAG 知识库是本地兜底引擎的唯一数据源，契约一旦破坏，断网演示就会整片失效。"""

    @classmethod
    def setUpClass(cls):
        cls.kb = load_kb()

    def test_01_entry_count_is_44(self):
        self.assertEqual(len(self.kb), 44, "知识库条数必须锁定为 44 条（封版检查第 2 条）")

    def test_02_ids_sequential_and_unique(self):
        ids = [e["id"] for e in self.kb]
        self.assertEqual(len(ids), len(set(ids)), "存在重复 id")
        self.assertEqual(ids, [f"kb_{i:03d}" for i in range(1, 45)], "id 必须严格连续 kb_001~kb_044")

    def test_03_required_fields_present(self):
        for entry in self.kb:
            missing = KB_REQUIRED_FIELDS - set(entry)
            self.assertFalse(missing, f"{entry.get('id')} 缺少字段 {missing}")
            self.assertEqual(set(entry), KB_REQUIRED_FIELDS, f"{entry['id']} 存在多余字段，前后端字段契约被破坏")

    def test_04_action_type_in_whitelist(self):
        for entry in self.kb:
            tpl = entry["repair_action_template"]
            self.assertIn("action_type", tpl, f"{entry['id']} 模板缺少 action_type")
            self.assertIn(tpl["action_type"], ALLOWED_ACTIONS, f"{entry['id']} 动作越出白名单")
            self.assertIsInstance(tpl.get("params"), dict, f"{entry['id']} 模板 params 必须是 dict")

    def test_05_errno_code_is_negative_int(self):
        for entry in self.kb:
            self.assertIsInstance(entry["errno_code"], int, f"{entry['id']} errno_code 必须是整数")
            self.assertLess(entry["errno_code"], 0, f"{entry['id']} errno_code 必须是内核负错误码")

    def test_06_no_arch_suffix_in_package_name(self):
        """双架构兼容红线：包名一旦写成 vim.x86_64，AArch64 机器上 dnf 必装失败。"""
        for entry in self.kb:
            pkg = entry["repair_action_template"].get("params", {}).get("package_name")
            if not pkg:
                continue
            self.assertIsNone(ARCH_SUFFIX_RE.search(pkg), f"{entry['id']} 包名 {pkg} 含架构后缀")
            self.assertNotIn(".", pkg, f"{entry['id']} 包名 {pkg} 不应带版本/架构点分后缀")

    def test_07_no_arch_suffix_anywhere(self):
        for entry in self.kb:
            blob = json.dumps(entry, ensure_ascii=False)
            for bad in (".x86_64", ".aarch64"):
                self.assertNotIn(bad, blob, f"{entry['id']} 文本中出现硬编码架构后缀 {bad}")

    def test_08_first_five_entries_frozen(self):
        """kb_001~005 是阶段一交付基线，任何人不得改动其语义（防回归）。"""
        expected = {
            "kb_001": ("libffi.so.7", -2, "SYMLINK_LIB", {"source_lib": "/usr/lib64/libffi.so.8", "link_name": "libffi.so.7"}),
            "kb_002": ("/etc/euler_app/server.conf", -2, "WRITE_CONF",
                       {"path": "/etc/euler_app/server.conf",
                        "content": "host=0.0.0.0\nport=8080\nmode=openeuler_optimized\n"}),
            "kb_003": ("/var/log/euler_app/run.log", -13, "CHMOD_FIX",
                       {"path": "/var/log/euler_app/run.log", "mode": "0666"}),
            "kb_004": ("9099", -98, "KILL_PORT_PID", {"port": 9099}),
            "kb_005": ("6380", -111, "START_MOCK_SERVICE", {"port": 6380}),
        }
        for eid, (keyword, errno_code, atype, params) in expected.items():
            entry = kb_entry(eid)
            self.assertEqual(entry["keyword"], keyword, f"{eid} keyword 被改动")
            self.assertEqual(entry["errno_code"], errno_code, f"{eid} errno_code 被改动")
            tpl = entry["repair_action_template"]
            self.assertEqual(tpl["action_type"], atype, f"{eid} 动作类型被改动")
            self.assertEqual(tpl["params"], params, f"{eid} 动作参数被改动")

    def test_09_none_entries_frozen(self):
        """明确"工具不该修"的 9 条：程序缺陷 / 安全策略 / 资源耗尽，必须留住 NONE。"""
        none_ids = {e["id"] for e in self.kb if e["repair_action_template"]["action_type"] == "NONE"}
        self.assertEqual(
            none_ids,
            {"kb_015", "kb_031", "kb_032", "kb_036", "kb_037", "kb_038", "kb_039", "kb_040", "kb_044"},
            "NONE 拦截集合被改动，会直接破坏「AI 不越权改系统」的安全边界",
        )

    def test_10_every_entry_has_nonempty_text(self):
        for entry in self.kb:
            for field in ("keyword", "ubuntu_pkg", "openeuler_pkg", "symptom", "best_practice"):
                self.assertTrue(str(entry[field]).strip(), f"{entry['id']}.{field} 为空")


# ---------------------------------------------------------------------------
# 2. Case 3 `_event_target` 回归
# ---------------------------------------------------------------------------
class TestEventTargetRegression(unittest.TestCase):
    """
    缺陷现场（阶段二由队长与队友 3 独立命中）：
    Python 解释器启动时会去 /tmp/euler_doctor_sandbox/lib/libtinfo.so.6 找库（我们注入的
    LD_LIBRARY_PATH 造成），内核返回 -ENOENT，排在真正的 /var/log/euler_app/run.log
    （-EACCES）之前，处方因此把 CHMOD_FIX 的目标写成动态库路径，修复必然失败。
    """

    def setUp(self):
        self.trace = trace(
            [
                ev("newfstatat", "/tmp/euler_doctor_sandbox/lib/libtinfo.so.6", -2),
                ev("openat", "/lib64/libz.so.1", -2),
                ev("openat", "/var/log/euler_app/run.log", -13),
            ],
            stderr="PermissionError: [Errno 13] Permission denied: '/var/log/euler_app/run.log'",
        )

    def test_01_strict_mode_picks_real_permission_target(self):
        self.assertEqual(
            _event_target(self.trace, FS_TARGET_SYSCALLS, errnos=(-13, -1)),
            "/var/log/euler_app/run.log",
        )

    def test_02_loose_mode_still_skips_sandbox_noise(self):
        """宽松模式（不限定错误码）只保证跳过沙箱目录，这里应命中 /lib64/libz.so.1。"""
        self.assertEqual(_event_target(self.trace, FS_TARGET_SYSCALLS), "/lib64/libz.so.1")

    def test_03_sandbox_prefix_never_returned(self):
        only_noise = trace([ev("openat", "/tmp/euler_doctor_sandbox/lib/libtinfo.so.6", -13)])
        self.assertEqual(_event_target(only_noise, FS_TARGET_SYSCALLS), "")
        self.assertEqual(_event_target(only_noise, FS_TARGET_SYSCALLS, errnos=(-13, -1)), "")

    def test_04_syscall_filter_still_honoured(self):
        self.assertEqual(_event_target(self.trace, ("bind",), errnos=(-13, -1)), "")
        self.assertEqual(_event_target(self.trace, (), errnos=(-2,)), "/lib64/libz.so.1")

    def test_05_relative_targets_ignored(self):
        relative = trace([ev("openat", "run.log", -13), ev("openat", "/var/log/x.log", -13)])
        self.assertEqual(_event_target(relative, FS_TARGET_SYSCALLS, errnos=(-13, -1)), "/var/log/x.log")

    def test_06_local_diagnosis_uses_run_log_for_chmod(self):
        """端到端回归：处方里的 CHMOD_FIX.path 必须是 run.log，而不是 libtinfo.so.6。"""
        report = _local_diagnosis(self.trace, probe(rag=[kb_entry("kb_003")]))
        actions = report["repair_actions"]
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["action_type"], "CHMOD_FIX")
        self.assertEqual(actions[0]["params"]["path"], "/var/log/euler_app/run.log")
        self.assertNotIn("libtinfo", json.dumps(actions, ensure_ascii=False))

    def test_07_local_diagnosis_prefers_stderr_named_lib(self):
        t = trace(
            [
                ev("openat", "/lib64/_init.cpython-311-x86_64-linux-gnu.so", -2),
                ev("openat", "/usr/lib64/libffi.so.7", -2),
            ],
            stderr="OSError: libffi.so.7: cannot open shared object file",
        )
        self.assertEqual(_missing_lib(t), "libffi.so.7")


# ---------------------------------------------------------------------------
# 3. RAG 防误命中两道门控
# ---------------------------------------------------------------------------
class TestRagGating(unittest.TestCase):
    """
    两道门控是阶段二最贵的一课：错误码 -ENOENT 太通用，关键字又常是"通用报错短语"，
    没有门控时 bind 场景会被塞进一条"缺 .so"或"脚本缺 +x"的处方，AI 直接跑偏。
    """

    @classmethod
    def setUpClass(cls):
        cls.kb = load_kb()

    def match(self, ctx):
        return openeuler_probe._match_rag(self.kb, ctx, top_k=3)

    def test_01_no_enoent_match_when_case_has_no_enoent(self):
        ctx = make_ctx(
            targets=["0.0.0.0:80"],
            errnos=[-13],
            syscalls=["bind"],
            ports=[80],
            stderr="PermissionError: [Errno 13] Permission denied (bind 0.0.0.0:80)",
        )
        ids = [m["id"] for m in self.match(ctx)]
        self.assertEqual(ids[:1], ["kb_031"], f"特权端口应命中 kb_031，实际 {ids}")
        self.assertFalse([i for i in ids if kb_entry(i)["errno_code"] == -2], "无 -ENOENT 时不得命中任何缺失库条目")

    def test_02_plain_missing_file_not_matched_by_shebang_rule(self):
        ctx = make_ctx(
            targets=["/opt/euler_app/data.csv"],
            errnos=[-2],
            syscalls=["openat"],
            stderr="FileNotFoundError: [Errno 2] No such file or directory: '/opt/euler_app/data.csv'",
        )
        ids = [m["id"] for m in self.match(ctx)]
        self.assertNotIn("kb_044", ids, "普通文件缺失被 shebang(解释器失效) 规则误命中")
        self.assertFalse([i for i in ids if ".so" in kb_entry(i)["keyword"]], "普通文件缺失被缺库规则误命中")

    def test_03_kb033_requires_execve(self):
        execve_ctx = make_ctx(
            targets=["/opt/euler_app/start.sh"],
            errnos=[-13],
            syscalls=["execve"],
            stderr="bash: /opt/euler_app/start.sh: Permission denied",
        )
        self.assertIn("kb_033", [m["id"] for m in self.match(execve_ctx)])

        bind_ctx = make_ctx(
            targets=["0.0.0.0:8080"],
            errnos=[-13],
            syscalls=["bind"],
            ports=[8080],
            stderr="Permission denied when binding 8080",
        )
        self.assertNotIn("kb_033", [m["id"] for m in self.match(bind_ctx)])

    def test_04_kb044_requires_bad_interpreter_clue(self):
        without = make_ctx(targets=["/opt/a.sh"], errnos=[-2], syscalls=["execve"])
        self.assertNotIn("kb_044", [m["id"] for m in self.match(without)])

        with_clue = make_ctx(
            targets=["/opt/a.sh"],
            errnos=[-2],
            syscalls=["execve"],
            stderr="bash: /opt/a.sh: /usr/bin/python2.7: bad interpreter: No such file or directory",
            bad_interpreter=True,
        )
        self.assertIn("kb_044", [m["id"] for m in self.match(with_clue)])

    def test_05_missing_so_hits_the_right_library(self):
        ctx = make_ctx(
            targets=["/usr/lib64/libssl.so.1.1"],
            errnos=[-2],
            syscalls=["openat"],
            stderr="ImportError: libssl.so.1.1: cannot open shared object file",
        )
        self.assertEqual(self.match(ctx)[0]["id"], "kb_006")

    def test_06_signal_entries_not_matched_without_signal(self):
        ctx = make_ctx(targets=["/var/log/a.log"], errnos=[-13], syscalls=["openat"], stderr="Permission denied")
        ids = [m["id"] for m in self.match(ctx)]
        self.assertFalse([i for i in ids if i in ("kb_036", "kb_037", "kb_038", "kb_039")])

    def test_07_probe_filters_sandbox_and_init_noise(self):
        """探针层同样要过滤沙箱路径与 __init__.py 探测，否则取证串会被噪音灌满。"""
        fake = trace(
            [
                ev("openat", "/tmp/euler_doctor_sandbox/lib/libtinfo.so.6", -2),
                ev("openat", "/usr/lib/python3.11/site-packages/pkg/__init__.py", -2),
                ev("connect", "127.0.0.1:6380", -111, extra={"port": 6380}),
            ],
            stderr="ConnectionRefusedError: [Errno 111] Connection refused",
        )
        with mock.patch.object(openeuler_probe, "_run", return_value="<命令不存在: mock>"):
            result = openeuler_probe.probe_openeuler_context(fake)
        blob = "\n".join(result["system_evidence"])
        self.assertNotIn("libtinfo", blob, "沙箱目录噪音未被探针过滤")
        self.assertIn("6380", blob, "真实故障端口取证丢失")
        self.assertEqual(result["rag_matches"][0]["id"], "kb_005")


# ---------------------------------------------------------------------------
# 4. `_sanitize_actions` 白名单清洗对抗
# ---------------------------------------------------------------------------
class TestSanitizeActions(unittest.TestCase):
    """大模型可能返回任意 PHP 式想象动作；这一层是最后一道物理隔离闸门，必须逐条打死。"""

    def test_01_dangerous_actions_all_rejected(self):
        hostile = [
            {"action_type": "RM_RF", "params": {"path": "/"}, "risk_level": "HIGH"},
            {"action_type": "SHELL_EXEC", "params": {"cmd": "rm -rf /"}, "risk_level": "LOW"},
            {"action_type": "SUDO", "params": {"cmd": "sed -i s/x/y/ /etc/shadow"}},
            {"action_type": "KILL_PORT_PID", "params": {"port": 99999}},
            {"action_type": "KILL_PORT_PID", "params": {"port": 0}},
            {"action_type": "START_MOCK_SERVICE", "params": {"port": "abc"}},
            {"action_type": "CHMOD_FIX", "params": {"path": "opt/app/start.sh", "mode": "0755"}},
            {"action_type": "CHMOD_FIX", "params": {"path": "/opt/a", "mode": "7777"}},
            {"action_type": "DNF_INSTALL", "params": {"package_name": "vim; rm -rf /"}},
            {"action_type": "DNF_INSTALL", "params": {"package_name": ""}},
            {"action_type": "SYMLINK_LIB", "params": {"source_lib": "", "link_name": "x.so.1"}},
            {"action_type": "WRITE_CONF", "params": {"path": "relative.conf", "content": "x"}},
            "not-a-dict",
            42,
            None,
        ]
        self.assertEqual(_sanitize_actions(hostile), [])

    def test_02_non_list_input_returns_empty(self):
        for bad in ("SYMLINK_LIB", {"action_type": "NONE"}, None, 0):
            self.assertEqual(_sanitize_actions(bad), [])

    def test_03_valid_actions_kept_and_normalized(self):
        cleaned = _sanitize_actions(
            [
                {"action_type": "symlink_lib",
                 "params": {"source_lib": "/usr/lib64/libffi.so.8", "link_name": "libffi.so.7"},
                 "risk_level": "low"},
                {"action_type": "KILL_PORT_PID", "params": {"port": "9099"}, "risk_level": "CRITICAL"},
                {"action_type": "CHMOD_FIX", "params": {"path": "/var/log/x.log", "mode": "644"}},
                {"action_type": "KILL_PORT_PID", "params": {"port": 9099}, "risk_level": "LOW"},
            ]
        )
        self.assertEqual([a["action_type"] for a in cleaned], ["SYMLINK_LIB", "KILL_PORT_PID", "CHMOD_FIX"])
        self.assertEqual(cleaned[1]["params"]["port"], 9099)
        self.assertIsInstance(cleaned[1]["params"]["port"], int)
        self.assertEqual(cleaned[1]["risk_level"], "LOW", "非法风险等级必须归一到 LOW")

    def test_04_none_action_is_always_legal(self):
        self.assertEqual(
            _sanitize_actions([{"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}]),
            [{"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}],
        )


# ---------------------------------------------------------------------------
# 5. 离线兜底与 NONE 拦截
# ---------------------------------------------------------------------------
class TestOfflineFallback(unittest.TestCase):
    """断网 + 无 Key 是答辩现场最可能的形态：处方仍必须可执行，且越权的必须拒绝。"""

    def offline(self, trace_data, probe_data):
        # 强制清空环境变量里的 Key，确保走本地规则 + RAG 引擎
        with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}):
            return generate_ai_diagnosis(trace_data, probe_data)

    def test_01_no_key_falls_back_to_local_engine(self):
        report = self.offline(trace([], exit_code=0), probe())
        self.assertTrue(report["fallback"])
        self.assertIn("Local", report["engine"])

    def test_02_case1_offline_generates_symlink(self):
        trace_data = trace(
            [ev("openat", "/lib64/libffi.so.7", -2)],
            stderr="OSError: libffi.so.7: cannot open shared object file: No such file or directory",
        )
        probe_data = probe(
            evidence=[
                "[openEuler 动态库缓存探测] 本机 ldconfig 已收录兼容库：libffi.so.8 -> /usr/lib64/libffi.so.8",
                "[openEuler 版本差异判定] 系统无 libffi.so.7，但存在同族高版本",
            ],
            rag=[kb_entry("kb_001")],
        )
        action = self.offline(trace_data, probe_data)["repair_actions"][0]
        self.assertEqual(action["action_type"], "SYMLINK_LIB")
        self.assertEqual(action["params"]["link_name"], "libffi.so.7")
        self.assertEqual(action["params"]["source_lib"], "/usr/lib64/libffi.so.8")
        self.assertEqual(action["risk_level"], "LOW")

    def test_03_sigsegv_returns_none(self):
        trace_data = trace(
            [ev("signal", "SIGSEGV", -11, extra={"signal": "SIGSEGV"})],
            exit_code=-11,
            stderr="Segmentation fault (core dumped)",
        )
        report = self.offline(trace_data, probe(evidence=["[openEuler 崩溃信号取证] SIGSEGV"]))
        self.assertEqual(report["repair_actions"][0]["action_type"], "NONE")
        self.assertIn("coredumpctl", report["fix_plan"])
        self.assertIn("不做任何系统修改", report["safety_note"])

    def test_04_sigill_returns_none_with_dual_arch_advice(self):
        trace_data = trace(
            [ev("signal", "SIGILL", -4, extra={"signal": "SIGILL"})],
            exit_code=-4,
            stderr="Illegal instruction (core dumped)",
        )
        report = self.offline(trace_data, probe())
        self.assertEqual(report["repair_actions"][0]["action_type"], "NONE")
        self.assertIn("armv8-a", report["fix_plan"], "SIGILL 处方必须给出双架构编译指令集建议")
        self.assertIn("x86-64", report["fix_plan"])

    def test_05_enospc_returns_none(self):
        trace_data = trace(
            [ev("openat", "/var/log/euler_app/app.log", -28)],
            stderr="OSError: [Errno 28] No space left on device",
        )
        probe_data = probe(
            evidence=["[openEuler 磁盘容量探测] df -h /var ：/dev/mapper/root 20G 20G 0 100% /"],
            rag=[kb_entry("kb_040")],
        )
        report = self.offline(trace_data, probe_data)
        self.assertEqual(report["repair_actions"][0]["action_type"], "NONE")
        self.assertIn("人工决策", report["fix_plan"])

    def test_06_healthy_exit_returns_none(self):
        report = self.offline(trace([], exit_code=0, stdout="ok"), probe())
        self.assertEqual(report["repair_actions"][0]["action_type"], "NONE")
        self.assertEqual(report["repair_actions"][0]["risk_level"], "LOW")

    def test_07_case5_noise_does_not_steal_root_cause(self):
        """Case 5 历史缺陷：libtinfo 噪音抢走主因，处方被写成 SYMLINK_LIB。"""
        trace_data = trace(
            [
                ev("newfstatat", "/tmp/euler_doctor_sandbox/lib/libtinfo.so.6", -2),
                ev("connect", "127.0.0.1:6390", -111, extra={"port": 6390}),
            ],
            stderr="ConnectionRefusedError: [Errno 111] Connection refused",
        )
        probe_data = probe(
            evidence=["[openEuler 网络栈探测] ss 输出中没有端口 6390/tcp 的监听记录"],
            rag=[kb_entry("kb_005")],
        )
        action = self.offline(trace_data, probe_data)["repair_actions"][0]
        self.assertEqual(action["action_type"], "START_MOCK_SERVICE")
        self.assertEqual(action["params"]["port"], 6390, "处方参数必须用真实事件端口覆盖模板端口")

    def test_08_all_paths_stay_inside_whitelist(self):
        """给一批畸形输入，输出动作永远落在白名单内（不变量测试）。"""
        samples = [
            trace([], exit_code=0),
            trace([ev("openat", "/x", -2)], stderr=""),
            trace([ev("signal", "SIGKILL", -9, extra={"signal": "SIGKILL"})], exit_code=-9),
            trace([ev("bind", "0.0.0.0:80", -13)], stderr="Permission denied"),
            trace([ev("connect", "1.2.3.4:5432", -111, extra={"port": 5432})]),
            trace([{"syscall": None, "target": None, "errno_code": None}]),
        ]
        for trace_data in samples:
            report = self.offline(trace_data, probe())
            self.assertTrue(report["repair_actions"], "任何诊断都必须给出至少一个动作（NONE 兜底）")
            for action in report["repair_actions"]:
                self.assertIn(action["action_type"], ALLOWED_ACTIONS)

    def test_09_case2_write_conf_path_kept_from_kb(self):
        """收紧 perm_target 后不能误伤 Case 2：-ENOENT 场景的 WRITE_CONF 仍用知识库中的完整路径。"""
        trace_data = trace(
            [ev("openat", "/etc/euler_app/server.conf", -2)],
            stderr="FileNotFoundError: [Errno 2] No such file or directory: '/etc/euler_app/server.conf'",
        )
        report = self.offline(trace_data, probe(rag=[kb_entry("kb_002")]))
        action = report["repair_actions"][0]
        self.assertEqual(action["action_type"], "WRITE_CONF")
        self.assertEqual(action["params"]["path"], "/etc/euler_app/server.conf")

    def test_10_case4_kill_port_uses_event_port(self):
        trace_data = trace(
            [ev("bind", "127.0.0.1:9099", -98, extra={"port": 9099})],
            stderr="OSError: [Errno 98] Address already in use",
        )
        report = self.offline(trace_data, probe(rag=[kb_entry("kb_004")]))
        action = report["repair_actions"][0]
        self.assertEqual(action["action_type"], "KILL_PORT_PID")
        self.assertEqual(action["params"]["port"], 9099)

    def test_11_case6_privileged_port_refuses_to_autofix(self):
        trace_data = trace(
            [ev("bind", "0.0.0.0:80", -13, extra={"port": 80})],
            stderr="PermissionError: [Errno 13] Permission denied",
        )
        report = self.offline(trace_data, probe(rag=[kb_entry("kb_031")]))
        self.assertEqual(report["repair_actions"][0]["action_type"], "NONE")


# ---------------------------------------------------------------------------
# 6. Mock 云端 JSON 解析与非 JSON 降级
# ---------------------------------------------------------------------------
class TestCloudParsingAndDegrade(unittest.TestCase):
    """DeepSeek 是"锦上添花"，绝不能成为单点故障：任何异常都必须安静降级到本地引擎。"""

    GOOD = json.dumps(
        {
            "root_cause": "缺失 libffi.so.7",
            "mechanism_analysis": "openat 返回 -ENOENT",
            "fix_plan": "建立兼容软链",
            "safety_note": "沙箱隔离，可回滚",
            "repair_actions": [
                {"action_type": "RM_RF", "params": {"path": "/"}, "risk_level": "HIGH"},
                {"action_type": "SYMLINK_LIB",
                 "params": {"source_lib": "/usr/lib64/libffi.so.8", "link_name": "libffi.so.7"},
                 "risk_level": "LOW"},
            ],
        },
        ensure_ascii=False,
    )

    def call(self, content, api_key="dummy-key-for-unit-test"):
        with mock.patch.object(ai_doctor, "_call_deepseek", return_value=content):
            return generate_ai_diagnosis(
                trace([ev("openat", "/lib64/libffi.so.7", -2)]),
                probe(rag=[kb_entry("kb_001")]),
                api_key=api_key,
            )

    def test_01_valid_json_parsed_and_engine_marked(self):
        report = self.call(self.GOOD)
        self.assertFalse(report["fallback"])
        self.assertEqual(report["engine"], "DeepSeek-V3 + openEuler Local RAG")
        self.assertEqual(report["root_cause"], "缺失 libffi.so.7")
        self.assertEqual([a["action_type"] for a in report["repair_actions"]], ["SYMLINK_LIB"])

    def test_02_fenced_json_block_is_tolerated(self):
        report = self.call("```json\n" + self.GOOD + "\n```")
        self.assertFalse(report["fallback"])
        self.assertEqual(report["repair_actions"][0]["action_type"], "SYMLINK_LIB")

    def test_03_non_json_text_degrades_to_local(self):
        report = self.call("抱歉，我无法判断该故障的根因，建议您检查系统日志。")
        self.assertTrue(report["fallback"])
        self.assertIn("Local", report["engine"])
        self.assertEqual(report["repair_actions"][0]["action_type"], "SYMLINK_LIB")

    def test_04_json_missing_required_keys_degrades(self):
        report = self.call('{"root_cause": "缺失库"}')
        self.assertTrue(report["fallback"])

    def test_05_json_array_instead_of_object_degrades(self):
        report = self.call("[]")
        self.assertTrue(report["fallback"])

    def test_06_all_actions_invalid_replaced_by_none(self):
        hostile = json.dumps(
            {
                "root_cause": "x",
                "mechanism_analysis": "y",
                "fix_plan": "z",
                "safety_note": "w",
                "repair_actions": [
                    {"action_type": "SHELL_EXEC", "params": {"cmd": "rm -rf /"}},
                    {"action_type": "KILL_PORT_PID", "params": {"port": 70000}},
                ],
            },
            ensure_ascii=False,
        )
        report = self.call(hostile)
        self.assertFalse(report["fallback"])
        self.assertEqual(report["repair_actions"], [{"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}])

    def test_07_sdk_exception_degrades_silently(self):
        with mock.patch.object(ai_doctor, "_call_deepseek", side_effect=RuntimeError("network down")):
            report = generate_ai_diagnosis(
                trace([ev("openat", "/lib64/libffi.so.7", -2)]),
                probe(rag=[kb_entry("kb_001")]),
                api_key="dummy-key-for-unit-test",
            )
        self.assertTrue(report["fallback"])

    def test_08_no_key_means_no_cloud_call(self):
        with mock.patch.object(ai_doctor, "_call_deepseek") as caller:
            with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}):
                generate_ai_diagnosis(trace([], exit_code=0), probe())
        caller.assert_not_called()

    def test_09_parse_helper_rejects_garbage(self):
        self.assertIsNone(ai_doctor._parse_llm_json(""))
        self.assertIsNone(ai_doctor._parse_llm_json("not json at all"))
        self.assertIsNone(ai_doctor._parse_llm_json("[1, 2, 3]"))


class TestCustomCommandEntry(unittest.TestCase):
    """`edoctor --cmd` 是现场"任意命令诊断"的门面，参数校验必须友好且不崩。"""

    def test_01_empty_command_raises(self):
        with self.assertRaises(ValueError):
            ai_doctor.diagnose_custom_command("   ")

    def test_02_unclosed_quote_raises(self):
        with self.assertRaises(ValueError):
            ai_doctor.diagnose_custom_command('ls "unclosed')


if __name__ == "__main__":
    unittest.main(verbosity=2)

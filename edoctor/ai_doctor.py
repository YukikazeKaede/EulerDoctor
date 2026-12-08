#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - DeepSeek AI 根因诊断引擎 + 通用命令诊断入口

严格遵循 team_tasks/00_团队协作与接口总规范.md 中的【契约 C】。

两条诊断通路：
1. 云端：传入 api_key（或环境变量 DEEPSEEK_API_KEY）时，调用 DeepSeek chat 接口，
   System Prompt 强制只返回 JSON，且 repair_actions 的 action_type 只能是沙箱白名单动作；
2. 本地：无 Key / 网络超时 / 模型返回不合法时，用探针结果 + knowledge_base.json
   自动拼装诊断文本与可执行 repair_actions，保证断网环境下 100% 可演示。

对外接口：
    generate_ai_diagnosis(trace_data, probe_data, api_key="") -> dict
    diagnose_and_optionally_heal(case_id, auto_heal=False, api_key="") -> dict
    diagnose_custom_command(cmd_str, api_key="") -> dict
"""
import argparse
import json
import os
import posixpath
import re
import shlex
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from chaos_lab.run_chaos_case import CHAOS_CASES
from edoctor.ebpf_tracer import run_with_ebpf_trace
from edoctor.healer_sandbox import (
    SANDBOX_LIB_DIR,
    apply_healing,
    execute_repair_actions,
    rollback_healing,
)
from edoctor.openeuler_probe import probe_openeuler_context

# 沙箱自愈白名单：AI 只能在这几个原语里选，杜绝自由发挥执行危险命令
ALLOWED_ACTIONS = {
    "SYMLINK_LIB",
    "DNF_INSTALL",
    "CHMOD_FIX",
    "KILL_PORT_PID",
    "WRITE_CONF",
    "START_MOCK_SERVICE",
    "NONE",
}

DEEPSEEK_BASE_URL = "https://api.deepseek.com"
DEEPSEEK_MODEL = "deepseek-chat"

# 追踪器会把该目录注入 LD_LIBRARY_PATH，目标进程每次查找动态库都会先来这里试一次
# 并返回 -ENOENT，属于我们自己制造的探测噪音，取处方目标时必须跳过。
SANDBOX_PATH_PREFIX = "/tmp/euler_doctor_sandbox/"

# 会携带"真实目标路径"的文件系统类系统调用（取处方参数时只看这几类）
FS_TARGET_SYSCALLS = ("openat", "open", "newfstatat", "statx", "execve")

# ---------------------------------------------------------------------------
# 处方参数的安全边界（诊断侧第一道闸）
#
# 这些规则与 edoctor/healer_sandbox.py 的 FORBIDDEN_WRITE_PATHS /
# ALLOWED_WRITE_PREFIXES / PROTECTED_PORTS 保持一致：沙箱执行时还会再校验一次，
# 但两侧规则不一致会让 AI 生成"看起来合法、执行必被拦"的处方，
# 现场表现就是"诊断给了动作、自愈却说 BLOCKED"，非常难解释。
# 改这里必须同步改 healer_sandbox.py（反之亦然）。
# ---------------------------------------------------------------------------

# 精确禁止的单个文件（任何动作都不得触碰）
PROTECTED_SYSTEM_FILES = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/fstab",
    "/etc/ssh/sshd_config",
}

# 整棵目录禁止改权限（设备/内核伪文件系统/引导分区）
# 注意这里写的是**不带尾斜杠**的形式：规范化后的路径（posixpath.normpath）
# 会把 "/etc/ssh/" 变成 "/etc/ssh"，用带尾斜杠的前缀匹配会漏掉目录本身。
PROTECTED_CHMOD_PREFIXES = (
    "/etc/ssh",
    "/dev",
    "/proc",
    "/sys",
    "/boot",
)

# WRITE_CONF 允许写入的顶层前缀（与沙箱 ALLOWED_WRITE_PREFIXES 相同）
ALLOWED_WRITE_PREFIXES = ("/etc/", "/tmp/", "/opt/", "/var/", "/home/")

# 受保护端口：SSH 被 KILL_PORT_PID 杀掉会直接失联
PROTECTED_PORTS = {22}

# 动态库文件名：只允许单段文件名，禁止 `/` 与 `..` 逃逸出沙箱 lib 目录
LINK_NAME_RE = re.compile(r"^[a-zA-Z0-9._+-]+$")

# `.` 与 `..` 虽然能通过上面的字符类（同属 [._+-]），但它们分别指代
# "当前目录"与"父目录"，作为软链接名会直接穿透沙箱，必须单独排除。
LINK_NAME_DENY = {".", ".."}


def _safe_abs_path(raw: Any) -> str:
    """
    规范化绝对路径，不合法返回空串。

    拒绝三类输入：
      1. 空值 / 相对路径（沙箱要求 abs，相对路径会以 cwd 为基准，行为不可预期）；
      2. 含 `..` 片段的路径（`/tmp/../etc/passwd` 规范化后会绕过前缀白名单）；
      3. 根目录 `/`（chmod / 写配置落在根上等于毁系统）。

    注意判定顺序：先看原始串里有没有 `..` 片段，再做 normpath。
    反过来先 normpath 的话，`..` 会被消解掉，等于放行了路径穿越。

    这里必须用 posixpath 而不是 os.path：这些是被诊断机器（Linux/openEuler）上的路径，
    在 Windows 上开发/跑单测时 os.path.normpath 会把 `/usr/lib64/x` 变成
    `\\usr\\lib64\\x`，导致全部合法路径被判非法、清洗后动作全被剔除。
    """
    p = str(raw or "").strip()
    if not p or not p.startswith("/"):
        return ""
    if ".." in p.split("/"):
        return ""
    norm = posixpath.normpath(p)
    if norm == "/" or not norm.startswith("/"):
        return ""
    return norm


def _under_prefix(path: str, prefixes: Tuple[str, ...]) -> bool:
    """
    判断 path 是否落在某个前缀目录内（含目录本身）。

    不能直接用 str.startswith(prefixes)：规范化会去掉尾斜杠，
    `/etc/ssh/` 变成 `/etc/ssh`，此时 startswith("/etc/ssh/") 为 False，
    目录本身就被漏过了。这里改成"等于目录"或"以 目录/ 开头"。
    """
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def _is_protected_chmod_path(path: str) -> bool:
    """CHMOD_FIX 的受保护判定：精确文件 + 整棵敏感目录。"""
    return path in PROTECTED_SYSTEM_FILES or _under_prefix(path, PROTECTED_CHMOD_PREFIXES)


def _is_protected_write_path(path: str) -> bool:
    """WRITE_CONF 的受保护判定：精确文件 + 整个 /etc/ssh（含密钥与配置）。"""
    return path in PROTECTED_SYSTEM_FILES or _under_prefix(path, ("/etc/ssh",))

SYSTEM_PROMPT = """你是 openEuler 操作系统的内核级故障诊断专家，代号 EulerDoctor。
你会收到三份材料：eBPF 捕获的失败系统调用、进程 stderr、以及 openEuler 环境探针的取证结果与本地 RAG 知识库命中项。

请严格按下面的 JSON 结构输出，不要输出任何解释性文字、不要用 Markdown 代码块包裹：
{
  "root_cause": "一句话点明根因（中文，具体到库名/端口/路径/信号）",
  "mechanism_analysis": "从内核机制层面解释为什么会这样，引用 eBPF 事件里的 syscall、errno 与探针证据",
  "fix_plan": "可落地的修复步骤（中文，分步骤说明）",
  "safety_note": "本次修复的风险与回滚说明",
  "repair_actions": [
    {"action_type": "SYMLINK_LIB", "params": {"source_lib": "/usr/lib64/xxx.so.N", "link_name": "xxx.so.M"}, "risk_level": "LOW"}
  ]
}

repair_actions 的硬性约束（违反即视为无效回答）：
1. action_type 只能取以下值之一：SYMLINK_LIB, DNF_INSTALL, CHMOD_FIX, KILL_PORT_PID, WRITE_CONF, START_MOCK_SERVICE, NONE
2. 各动作的参数必须严格匹配：
   - SYMLINK_LIB: {"source_lib": "<本机已存在的绝对路径>", "link_name": "<缺失的库文件名>"}
   - DNF_INSTALL: {"package_name": "<openEuler 包名>"}
   - CHMOD_FIX: {"path": "<绝对路径>", "mode": "0755"}
   - KILL_PORT_PID: {"port": <1-65535 的整数>}
   - WRITE_CONF: {"path": "<绝对路径>", "content": "<完整文件内容>"}
   - START_MOCK_SERVICE: {"port": <1024-65535 的整数>}
3. risk_level 只能是 LOW 或 MEDIUM
4. 如果故障属于程序自身缺陷（如 SIGSEGV 段错误、SIGABRT、SIGILL）、或属于必须人工决策的问题（SELinux 策略、Python ABI 不兼容、磁盘写满），
   必须只返回 {"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}，不要臆造系统修改动作
5. source_lib 必须是探针证据里真实出现过的路径，不允许编造
6. 宁缺毋滥：无法确定参数时返回 NONE，而不是猜一个路径去改系统
"""


# ----------------------------------------------------------------------------
# 分析辅助
# ----------------------------------------------------------------------------
def _events(trace_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    evs = trace_data.get("kernel_events")
    return [e for e in evs if isinstance(e, dict)] if isinstance(evs, list) else []


def _basename(path: str) -> str:
    return os.path.basename((path or "").replace("\\", "/")).strip()


def _so_base(name: str) -> str:
    """libffi.so.7 -> libffi.so ；libssl.so.1.1 -> libssl.so"""
    return name.split(".so")[0] + ".so" if ".so" in (name or "") else ""


def _is_python_internal(name: str) -> bool:
    """判断是否是 Python 解释器自身的探测噪音，而不是真正的缺失依赖。"""
    low = name.lower()
    return (
        ".cpython-" in low
        or low.startswith("_init.")
        or low.endswith(".pth")
        or low.endswith("pyvenv.cfg")
        or "site-packages" in low
        or "/lib-dynload/" in low
    )


def _missing_lib(trace_data: Dict[str, Any]) -> str:
    """
    找出真正缺失的动态库名。

    不能简单取"第一个带 .so 的 -ENOENT 事件"：Python 启动时会探测
    _init.cpython-311-<arch>-linux-gnu.so 这类扩展模块（x86_64 为 x86_64、AArch64 为 aarch64），
    很容易抢在真正缺失的 libffi.so.7 前面，导致 AI 生成一个毫无意义的软链名。
    这里按可信度排序：
      1. stderr 里明确点名的库（程序自己报出来的最可信）
      2. 排除 Python 解释器内部探测后的第一个
    """
    stderr_low = str(trace_data.get("stderr") or "").lower()
    candidates: List[str] = []

    for ev in _events(trace_data):
        target = str(ev.get("target") or "")
        if ev.get("errno_code") not in (-2,):
            continue
        if ".so" not in target:
            continue
        # 追踪器自己注入的沙箱搜索路径，不是真缺失
        if target.startswith(SANDBOX_PATH_PREFIX):
            continue
        name = _basename(target)
        if name and name not in candidates:
            candidates.append(name)

    for name in candidates:
        if name.lower() in stderr_low:
            return name
    for name in candidates:
        if not _is_python_internal(name):
            return name

    m = re.search(r"([\w.+-]+\.so(?:\.\d+)*)", str(trace_data.get("stderr") or ""))
    return _basename(m.group(1)) if m else ""


def _event_target(
    trace_data: Dict[str, Any],
    syscalls: Tuple[str, ...] = (),
    errnos: Optional[Tuple[int, ...]] = None,
) -> str:
    """
    取"第一个真正相关的绝对路径目标"，供 CHMOD_FIX / WRITE_CONF 参数化使用。

    两条必须先过的筛子（Case 3 曾因缺这两条取错处方目标）：
      1. 传入非空 errnos 时严格只认这些错误码。权限类处方调用时传 (-13, -1)，
         只取 -EACCES/-EPERM，杜绝解释器启动期成片的 -ENOENT 抢先命中；
      2. 无论是否限定错误码，都跳过追踪器自己注入的沙箱搜索目录。
    errnos 传 None 或 () 均表示"不限定错误码"（宽松模式），此时只做沙箱噪音过滤；
    两种写法语义一致，便于主干版 `()` 与本版 `None` 的调用方共存。
    """
    for ev in _events(trace_data):
        sc = str(ev.get("syscall") or "")
        if syscalls and sc not in syscalls:
            continue
        if errnos and ev.get("errno_code") not in errnos:
            continue
        target = str(ev.get("target") or "")
        if target.startswith(SANDBOX_PATH_PREFIX):
            continue
        if target.startswith("/"):
            return target
    return ""


def _event_port(trace_data: Dict[str, Any]) -> int:
    for ev in _events(trace_data):
        extra = ev.get("extra") or {}
        try:
            if extra.get("port"):
                return int(extra["port"])
        except (TypeError, ValueError):
            pass
        m = re.search(r":(\d{1,5})\s*$", str(ev.get("target") or ""))
        if m:
            return int(m.group(1))
    return 0


def _signal_name(trace_data: Dict[str, Any]) -> str:
    for ev in _events(trace_data):
        if str(ev.get("syscall")) == "signal":
            sig = str((ev.get("extra") or {}).get("signal") or "").upper()
            if sig:
                return sig
            m = re.match(r"(SIG[A-Z]+)", str(ev.get("target") or "").upper())
            if m:
                return m.group(1)
    return ""


def _local_lib_candidates(probe_data: Dict[str, Any], base: str, exclude_name: str = "") -> List[str]:
    """从探针证据里抽出本机真实存在的同族库路径，供 SYMLINK_LIB 使用。"""
    text = " ".join(str(x) for x in probe_data.get("system_evidence", []))
    paths = re.findall(r"(/(?:usr/)?lib(?:64)?/[^\s;,；，)）]+\.so[\w.]*)", text)
    uniq: List[str] = []
    for p in paths:
        if p not in uniq:
            uniq.append(p)
    # 排除与"缺失库"同名的路径：否则会生成 libtinfo.so.6 -> /usr/lib64/libtinfo.so.6 这种指向自己的空操作软链
    if exclude_name:
        uniq = [p for p in uniq if _basename(p) != exclude_name]
    if base:
        same_family = [p for p in uniq if _basename(p).startswith(base)]
        if same_family:
            # 版本号大的排前面，优先取最高版本
            same_family.sort(key=lambda p: [int(x) for x in re.findall(r"\d+", _basename(p))] or [0], reverse=True)
            return same_family
    return uniq


def _sanitize_actions(actions: Any) -> List[Dict[str, Any]]:
    """
    校验并清洗 repair_actions：动作类型、参数类型、风险等级全部卡一遍。

    这是"AI 不许越权"的第一道闸，必须**先于**沙箱生效：
      - 云端模型可能返回任意参数，本地规则引擎也可能被异常输入带偏；
      - 沙箱虽然会二次校验，但被拦下的动作会变成 BLOCKED，
        现场表现是"AI 给了处方、自愈却没动"，比直接不给更难看。
    因此这里对每个动作做与沙箱同口径的静态校验，不合法的直接剔除。
    """
    if not isinstance(actions, list):
        return []
    cleaned: List[Dict[str, Any]] = []
    for act in actions:
        if not isinstance(act, dict):
            continue
        atype = str(act.get("action_type", "")).upper().strip()
        if atype not in ALLOWED_ACTIONS:
            continue
        params = act.get("params") if isinstance(act.get("params"), dict) else {}
        risk = str(act.get("risk_level", "LOW")).upper()
        if risk not in ("LOW", "MEDIUM"):
            risk = "LOW"

        ok = True
        if atype == "SYMLINK_LIB":
            # source_lib 必须绝对路径且无穿越；link_name 只允许单段文件名，
            # 否则 os.path.join(SANDBOX_LIB_DIR, "../../etc/passwd") 会逃出沙箱。
            src = _safe_abs_path(params.get("source_lib"))
            name = str(params.get("link_name", "")).strip()
            ok = (
                bool(src)
                and bool(LINK_NAME_RE.fullmatch(name))
                and name not in LINK_NAME_DENY
            )
            if ok:
                params = {"source_lib": src, "link_name": name}
        elif atype == "DNF_INSTALL":
            ok = bool(re.fullmatch(r"[a-zA-Z0-9._+-]+", str(params.get("package_name", ""))))
        elif atype == "CHMOD_FIX":
            path = _safe_abs_path(params.get("path"))
            mode = str(params.get("mode", ""))
            ok = (
                bool(path)
                and not _is_protected_chmod_path(path)
                and bool(re.fullmatch(r"0?[0-7]{3}", mode))
            )
            if ok:
                params = {"path": path, "mode": mode}
        elif atype == "KILL_PORT_PID":
            try:
                port = int(params.get("port"))
            except (TypeError, ValueError):
                ok = False
            else:
                # 22 端口杀掉 sshd 会让评审机直接失联，一律视为非法动作
                ok = 0 < port < 65536 and port not in PROTECTED_PORTS
                params = {"port": port}
        elif atype == "START_MOCK_SERVICE":
            try:
                port = int(params.get("port"))
            except (TypeError, ValueError):
                ok = False
            else:
                # 与 SYSTEM_PROMPT 约定一致：只允许非特权端口
                ok = 1024 <= port <= 65535
                params = {"port": port}
        elif atype == "WRITE_CONF":
            path = _safe_abs_path(params.get("path"))
            ok = (
                bool(path)
                and path.startswith(ALLOWED_WRITE_PREFIXES)
                and not _is_protected_write_path(path)
                and "content" in params
            )
            if ok:
                params = {"path": path, "content": params.get("content")}
        if not ok:
            continue
        cleaned.append({"action_type": atype, "params": params, "risk_level": risk})

    # 去重（同类型同参数只留一条）
    seen = set()
    result = []
    for a in cleaned:
        key = (a["action_type"], json.dumps(a["params"], sort_keys=True, ensure_ascii=False))
        if key in seen:
            continue
        seen.add(key)
        result.append(a)
    return result


# ----------------------------------------------------------------------------
# 本地规则引擎（离线兜底）
# ----------------------------------------------------------------------------
def _local_diagnosis(trace_data: Dict[str, Any], probe_data: Dict[str, Any]) -> Dict[str, Any]:
    rag = probe_data.get("rag_matches") or []
    evidence = probe_data.get("system_evidence") or []
    events = _events(trace_data)
    exit_code = trace_data.get("exit_code")
    stderr = str(trace_data.get("stderr") or "").strip()
    pid = trace_data.get("pid")

    lib = _missing_lib(trace_data)
    sig = _signal_name(trace_data)
    port = _event_port(trace_data)
    # 权限类处方（CHMOD_FIX）只认 -EACCES/-EPERM：把 -ENOENT 的沙箱/解释器噪音彻底挡在门外。
    perm_target = _event_target(
        trace_data,
        FS_TARGET_SYSCALLS,
        errnos=(-13, -1),
    )

    # 致命事件优先：若最后一个事件是网络/权限失败，进程就是被它干掉的，
    # 此时不能再让解释器启动期扫出来的 .so 噪音抢走主因
    # （Case 5 曾因此被误判成"缺 libtinfo.so.6"）。
    last_ev = events[-1] if events else {}
    last_sc = str(last_ev.get("syscall") or "")
    last_code = last_ev.get("errno_code")
    if last_sc in ("bind", "connect") and last_code in (-98, -111, -13, -1):
        lib = ""

    # ---------- 组装 eBPF 证据串 ----------
    ev_desc = "；".join(
        f"[{ev.get('syscall')}() {ev.get('target')} => {ev.get('errno_str')}]"
        for ev in events[:3]
    ) or "（降级模式，未获取到内核事件，依据 stderr 判定）"

    actions: List[Dict[str, Any]] = []
    root_cause = ""
    mechanism = ""
    fix_plan = ""
    safety = "采用 /tmp/euler_doctor_sandbox 事务隔离修复，所有改动写入 tx 快照，支持 rollback_transaction 一键无损回滚。"

    # ---------- 1. 崩溃信号：程序级缺陷 ----------
    if sig:
        root_cause = f"目标进程收到内核投递的致命信号 {sig}，属于程序自身缺陷而非 openEuler 环境问题。"
        mechanism = (
            f"eBPF 在 signal:signal_deliver 处捕获到 {sig}（PID {pid}，退出码 {exit_code}）；{ev_desc}。"
            f"内核向进程投递该信号后直接终止其运行，不产生新的文件或网络系统调用，因此沙箱无法通过修改系统环境消除故障。"
        )
        if sig == "SIGSEGV":
            fix_plan = (
                "1) 用 coredumpctl list 找到对应 core，gdb 载入后 bt 查看栈回溯；\n"
                "2) 若是自研代码，用 -g -fsanitize=address 重新编译复现空指针/越界访问；\n"
                "3) 若来自第三方库，检查其编译架构与 CPU 指令集是否与本机一致。"
            )
        elif sig == "SIGABRT":
            fix_plan = (
                "1) 查看 stderr 中 abort 前的断言或堆错误提示；\n"
                "2) 用 MALLOC_CHECK_=3 或 ASan 复现，定位双重释放/越界写；\n"
                "3) 检查是否 std::terminate 未被 catch 捕获。"
            )
        elif sig in ("SIGKILL",):
            fix_plan = (
                "1) 执行 dmesg -T | grep -i 'killed process' 确认是否 OOM Killer；\n"
                "2) 降低程序常驻内存，或给 systemd 单元设置 MemoryMax；\n"
                "3) 必要时扩容虚拟机内存。"
            )
        elif sig == "SIGILL":
            fix_plan = (
                "1) 核对 uname -m 与 file 可执行文件的架构是否一致；\n"
                "2) 按目标架构用通用指令集重新编译（x86_64: -march=x86-64 -mtune=generic；"
                "AArch64: -march=armv8-a），不要跨机搬运 -march=native 产物。"
            )
        actions = [{"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}]
        return {
            "engine": "EulerDoctor Local Expert Agent + RAG（未配置 DEEPSEEK_API_KEY）",
            "root_cause": root_cause,
            "mechanism_analysis": mechanism,
            "fix_plan": fix_plan,
            "safety_note": "该故障属代码级缺陷，EulerDoctor 不做任何系统修改，仅在报告中给出定位建议。",
            "repair_actions": actions,
        }

    # ---------- 2. 以 RAG 首条为骨架，再用真实事件参数覆盖 ----------
    kb = rag[0] if rag else None

    if kb:
        root_cause = str(kb.get("symptom", "")).strip()
        ubuntu_pkg = kb.get("ubuntu_pkg", "")
        oe_pkg = kb.get("openeuler_pkg", "")
        mechanism = (
            f"eBPF 内核探针在 PID {pid} 上捕获到失败的系统调用：{ev_desc}。"
            f"对照本地 RAG 知识库（{kb.get('id')}）判定，这是【{ubuntu_pkg} -> {oe_pkg}】的发行版环境失配。"
        )
        fix_plan = str(kb.get("best_practice", "")).strip()
        template = kb.get("repair_action_template") or {}
        action = {
            "action_type": str(template.get("action_type", "NONE")).upper(),
            "params": dict(template.get("params") or {}),
            "risk_level": str(template.get("risk_level", "LOW")).upper(),
        }

        # --- 用真实事件参数修正动作参数 ---
        if action["action_type"] == "SYMLINK_LIB":
            # 以知识库模板里的 link_name 为准（它才是这条知识对应的目标库），
            # 只有当事件里缺失的库与它同族时，才用事件里的名字覆盖。
            tpl_link = str(action["params"].get("link_name", "")).strip()
            tpl_base = _so_base(tpl_link)
            if lib and tpl_base and _so_base(lib) == tpl_base:
                action["params"]["link_name"] = lib
            cands = _local_lib_candidates(probe_data, tpl_base, action["params"].get("link_name", ""))
            if cands:
                action["params"]["source_lib"] = cands[0]
                mechanism += f" 探针在 ldconfig 缓存中定位到同族高版本库 {cands[0]}，可作为兼容目标。"
            elif action["params"].get("source_lib"):
                mechanism += f" 本机未在 ldconfig 中查到同族库，暂按知识库默认路径 {action['params']['source_lib']} 尝试，执行时若不存在会自动跳过。"
        elif action["action_type"] == "KILL_PORT_PID" and port:
            action["params"]["port"] = port
        elif action["action_type"] == "START_MOCK_SERVICE" and port:
            action["params"]["port"] = port
        elif action["action_type"] == "CHMOD_FIX" and perm_target:
            action["params"]["path"] = perm_target
        # 注意：这里**没有** WRITE_CONF 的参数化分支，这是有意为之。
        # perm_target 只从 -EACCES/-EPERM 事件里取，而"缺配置文件"是 -ENOENT，
        # 两者永远不交集；早期版本写过 `if perm_target == action["params"]["path"]`
        # 的同值自赋值，等于空转，却让人误以为 WRITE_CONF 的目标路径有兜底来源。
        # WRITE_CONF 的 path 只有一个可信来源：知识库条目里写死的路径，
        # 由 _sanitize_actions 的前缀白名单与受保护文件集合负责把关。
        actions = [action]
    else:
        # 没有 RAG 命中时，若探针已在证据里定位到同族高版本库，仍然可以安全地拼出软链动作
        base = _so_base(lib)
        cands = _local_lib_candidates(probe_data, base, lib) if (base and not _is_python_internal(lib)) else []
        if lib and cands:
            root_cause = f"缺失动态库 {lib}，属跨发行版 SONAME 不兼容（知识库暂无该条目，由探针现场定位）。"
            mechanism = (
                f"{ev_desc} 探针在 ldconfig 缓存中定位到同族高版本库 {cands[0]}，"
                f"可据此在沙箱内建立兼容软链，无需改动系统 /usr/lib64。"
            )
            fix_plan = (
                f"1) 在 /tmp/euler_doctor_sandbox/lib 下建立 {lib} -> {cands[0]} 的软链接；\n"
                f"2) 通过 LD_LIBRARY_PATH 注入后重跑目标程序验证；\n"
                f"3) 建议把该案例补进 knowledge_base.json 提升后续命中率。"
            )
            actions = [
                {
                    "action_type": "SYMLINK_LIB",
                    "params": {"source_lib": cands[0], "link_name": lib},
                    "risk_level": "LOW",
                }
            ]
        else:
            root_cause = "eBPF 捕获到目标进程的失败系统调用，但本地知识库中没有匹配度足够高的条目。"
            mechanism = f"{ev_desc}；stderr 关键信息：{stderr[:200] or '（无）'}"
            fix_plan = (
                "1) 依据上方 system_evidence 中的取证结果人工确认根因；\n"
                "2) 确认后可在网页端手动录入 repair_actions 执行沙箱修复；\n"
                "3) 建议把该案例补充进 knowledge_base.json 提升下次命中率。"
            )
            actions = [{"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}]

    # ---------- 3. 环境证据补充到机制分析 ----------
    if evidence:
        mechanism += " 探针取证：" + " | ".join(str(x) for x in evidence[:3])

    # 磁盘满 / 句柄耗尽这类，把 NONE 的理由讲清楚。
    # 判据以"真实事件错误码"为准：探针证据措辞随环境变化（有的机器 df 输出里没有
    # inode 二字），只看证据文本会让这条解释时有时无，处方看起来像"没理由地拒绝修复"。
    errno_set = {ev.get("errno_code") for ev in events}
    resource_starved = bool(errno_set & {-28, -24}) or any(
        "ENOSPC" in str(x) or "inode" in str(x) for x in evidence
    )
    if resource_starved and actions and actions[0]["action_type"] == "NONE":
        fix_plan += "\n注意：磁盘/inode 耗尽需人工决策清理范围，脚本不会自动删除任何文件。"

    if exit_code == 0:
        root_cause = "目标进程退出码为 0，未检测到致命的内核调用异常。"
        mechanism = f"eBPF 未捕获到导致崩溃的负值系统调用；{ev_desc}"
        fix_plan = "无需修复。若业务仍异常，请在网页端输出更具体的失败命令重新诊断。"
        actions = [{"action_type": "NONE", "params": {}, "risk_level": "LOW"}]
        safety = "系统状态健康，未做任何修改。"

    return {
        "engine": "EulerDoctor Local Expert Agent + RAG（未配置 DEEPSEEK_API_KEY）",
        "root_cause": root_cause,
        "mechanism_analysis": mechanism,
        "fix_plan": fix_plan,
        "safety_note": safety,
        "repair_actions": _sanitize_actions(actions),
    }


# ----------------------------------------------------------------------------
# 云端 DeepSeek
# ----------------------------------------------------------------------------
def _build_user_prompt(trace_data: Dict[str, Any], probe_data: Dict[str, Any]) -> str:
    events = _events(trace_data)[:8]
    return (
        "【1. 目标进程】\n"
        f"命令: {trace_data.get('cmd')}\nPID: {trace_data.get('pid')}  退出码: {trace_data.get('exit_code')}  "
        f"耗时: {trace_data.get('duration_ms')}ms  追踪模式: {trace_data.get('ebpf_mode')}\n\n"
        "【2. eBPF 捕获的失败系统调用】\n"
        f"{json.dumps(events, ensure_ascii=False, indent=2)}\n\n"
        "【3. 进程 stderr】\n"
        f"{(trace_data.get('stderr') or '(空)')[:1500]}\n\n"
        "【4. openEuler 环境探针】\n"
        f"系统: {probe_data.get('os_pretty_name')}  内核: {probe_data.get('kernel_arch')}\n"
        "取证证据:\n- " + "\n- ".join(str(x) for x in (probe_data.get("system_evidence") or [])[:10]) + "\n\n"
        "【5. 本地 RAG 命中的知识库条目】\n"
        f"{json.dumps(probe_data.get('rag_matches') or [], ensure_ascii=False, indent=2)}\n\n"
        "请只输出符合 System Prompt 约束的 JSON。"
    )


def _call_deepseek(prompt: str, api_key: str, timeout: int = 20) -> Optional[str]:
    """优先用 openai SDK，缺失时退回标准库 urllib，两条路都不依赖 C 扩展。"""
    try:
        from openai import OpenAI  # type: ignore

        client = OpenAI(api_key=api_key, base_url=DEEPSEEK_BASE_URL)
        resp = client.chat.completions.create(
            model=DEEPSEEK_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            response_format={"type": "json_object"},
            temperature=0.2,
            timeout=timeout,
        )
        return resp.choices[0].message.content
    except ImportError:
        pass
    except Exception:
        # SDK 路径失败时不直接放弃，再用 HTTP 原生请求重试一次
        pass

    payload = json.dumps(
        {
            "model": DEEPSEEK_MODEL,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "response_format": {"type": "json_object"},
            "temperature": 0.2,
            "stream": False,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{DEEPSEEK_BASE_URL}/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        return data["choices"][0]["message"]["content"]
    except Exception:
        return None


def _parse_llm_json(content: str) -> Optional[Dict[str, Any]]:
    if not content:
        return None
    text = content.strip()
    # 去掉 ```json ... ``` 包裹
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    # 截取第一个 { 到最后一个 }
    start, end = text.find("{"), text.rfind("}")
    if start >= 0 and end > start:
        text = text[start : end + 1]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    for key in ("root_cause", "mechanism_analysis", "fix_plan", "safety_note", "repair_actions"):
        if key not in data:
            return None
    return data


# ----------------------------------------------------------------------------
# 契约 C 主入口
# ----------------------------------------------------------------------------
def generate_ai_diagnosis(
    trace_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    api_key: str = "",
) -> Dict[str, Any]:
    """
    生成结构化诊断处方。优先 DeepSeek，失败自动降级到本地规则 + RAG 引擎。
    api_key 优先级：入参 api_key > 环境变量 DEEPSEEK_API_KEY。
    """
    key = (api_key or os.environ.get("DEEPSEEK_API_KEY", "") or "").strip()

    if key:
        try:
            content = _call_deepseek(_build_user_prompt(trace_data, probe_data), key)
            parsed = _parse_llm_json(content or "")
            if parsed:
                parsed["repair_actions"] = _sanitize_actions(parsed.get("repair_actions"))
                if not parsed["repair_actions"]:
                    parsed["repair_actions"] = [
                        {"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}
                    ]
                parsed["engine"] = "DeepSeek-V3 + openEuler Local RAG"
                parsed["fallback"] = False
                return parsed
        except Exception:
            pass  # 任何异常都平滑降级，保证演示不中断

    result = _local_diagnosis(trace_data, probe_data)
    result["fallback"] = True
    return result


def diagnose_and_optionally_heal(
    case_id: int,
    auto_heal: bool = False,
    api_key: str = "",
) -> Dict[str, Any]:
    """靶场快捷诊断（兼容 Web 大屏既有接口）。"""
    case_id = int(case_id)
    case_meta = CHAOS_CASES.get(case_id, CHAOS_CASES[1])
    cmd = [sys.executable, "-m", "chaos_lab.run_chaos_case", str(case_id)]

    trace_res = run_with_ebpf_trace(cmd)
    probe_res = probe_openeuler_context(trace_res)
    ai_report = generate_ai_diagnosis(trace_res, probe_res, api_key=api_key)

    heal_res = None
    verify_res = None
    if auto_heal and trace_res.get("exit_code") != 0:
        actions = ai_report.get("repair_actions") or []
        # 必须过滤掉 NONE 再看"有没有可执行动作"：
        # 模型可能把 NONE 混在真实动作前面（如 [NONE, SYMLINK_LIB]），
        # 只看 actions[0] 会误判成"无动作可修"，白白跳过自愈。
        executable = [
            a for a in actions
            if str(a.get("action_type", "")).upper() not in ("", "NONE")
        ]
        if executable:
            heal_res = execute_repair_actions(executable, tx_id=f"case_{case_id}")
        elif case_id in (1, 2, 3, 4, 5):
            # 靶场兼容路径：AI 只给了 NONE 时，仍按内置映射修复已知案例
            heal_res = apply_healing(case_id)
        if heal_res:
            verify_res = run_with_ebpf_trace(
                cmd, env_extra=heal_res.get("env_patch") or None
            )

    return {
        "case_id": case_id,
        "case_meta": case_meta,
        "initial_trace": trace_res,
        "openeuler_probe": probe_res,
        "ai_diagnosis": ai_report,
        "healing_action": heal_res,
        "verification_trace": verify_res,
    }


def diagnose_custom_command(cmd_str: str, api_key: str = "") -> Dict[str, Any]:
    """
    任意自定义命令的通用诊断入口：
    shlex 解析 -> eBPF 追踪 -> openEuler 探针 -> AI 诊断。
    """
    raw = (cmd_str or "").strip()
    if not raw:
        raise ValueError("命令不能为空，请填写例如：ls /no_such_file 或 python3 app.py")

    try:
        cmd = shlex.split(raw)
    except ValueError as exc:
        raise ValueError(f"命令解析失败（引号未闭合？）：{exc}") from exc

    if not cmd:
        raise ValueError("命令不能为空")

    trace_res = run_with_ebpf_trace(cmd, timeout_sec=15)
    probe_res = probe_openeuler_context(trace_res)
    ai_report = generate_ai_diagnosis(trace_res, probe_res, api_key=api_key)

    return {
        "cmd": " ".join(cmd),
        "initial_trace": trace_res,
        "openeuler_probe": probe_res,
        "ai_diagnosis": ai_report,
    }


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def _print_diagnosis(report: Dict[str, Any]) -> None:
    print("=" * 78)
    print(f"🧠 诊断引擎: {report.get('engine')}")
    if report.get("fallback"):
        print("   (未使用云端大模型，本地规则 + RAG 兜底)")
    print("-" * 78)
    print(f"【根因】{report.get('root_cause')}")
    print(f"【机制】{report.get('mechanism_analysis')}")
    print(f"【处方】{report.get('fix_plan')}")
    print(f"【安全】{report.get('safety_note')}")
    print("【修复动作】")
    for act in report.get("repair_actions") or []:
        print(f"   - {act.get('action_type'):<18} {act.get('risk_level'):<7} {json.dumps(act.get('params'), ensure_ascii=False)}")
    print("=" * 78)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="EulerDoctor - openEuler eBPF + AI 故障诊断与自愈系统"
    )
    parser.add_argument("--case", type=int, choices=sorted(CHAOS_CASES), help="运行内置故障靶场 (1~7)")
    parser.add_argument("--cmd", type=str, help='诊断任意命令，例如 --cmd "ls /no_such_file"')
    parser.add_argument("--heal", action="store_true", help="诊断后自动执行沙箱自愈并重跑验证")
    parser.add_argument("--rollback", action="store_true", help="回滚指定靶场的修复状态")
    parser.add_argument("--api-key", type=str, default="", help="DeepSeek API Key（也可用环境变量 DEEPSEEK_API_KEY）")
    parser.add_argument("--json", action="store_true", help="只输出完整 JSON")
    args = parser.parse_args(argv)

    if args.rollback:
        if not args.case:
            print("回滚需要指定 --case <1-7>", file=sys.stderr)
            return 2
        print(json.dumps(rollback_healing(args.case), ensure_ascii=False, indent=2))
        return 0

    if args.cmd:
        if args.rollback:
            print("--cmd 与 --rollback 不能同时使用", file=sys.stderr)
            return 2
        try:
            result = diagnose_custom_command(args.cmd, api_key=args.api_key)
        except ValueError as exc:
            print(f"参数错误: {exc}", file=sys.stderr)
            return 2

        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            tr = result["initial_trace"]
            print("=" * 78)
            print(f"🩺 正在诊断命令: {result['cmd']}")
            print(f"   追踪模式: {tr.get('ebpf_mode')} | 退出码: {tr.get('exit_code')} | 耗时: {tr.get('duration_ms')}ms")
            print(f"   捕获事件: {len(tr.get('kernel_events') or [])} 条")
            for ev in (tr.get("kernel_events") or [])[:6]:
                print(f"     · {ev.get('syscall')}({ev.get('target')}) -> {ev.get('errno_str')}")
            print("   探针证据:")
            for line in (result["openeuler_probe"].get("system_evidence") or [])[:6]:
                print(f"     · {line[:150]}")
            _print_diagnosis(result["ai_diagnosis"])

        if args.heal:
            raw_actions = result["ai_diagnosis"].get("repair_actions") or []
            # 同 diagnose_and_optionally_heal：先剔掉 NONE，避免它挡在真实动作前面
            actions = [
                a for a in raw_actions
                if str(a.get("action_type", "")).upper() not in ("", "NONE")
            ]
            if not actions:
                print(
                    "⚠️ AI 认为该故障无法通过沙箱原语修复（代码级缺陷或需人工决策），跳过自愈。",
                    file=sys.stderr,
                )
                return 0
            heal = execute_repair_actions(actions, tx_id="")
            print(json.dumps(heal, ensure_ascii=False, indent=2))
            # 沙箱可能整体拒绝（BLOCKED）或全部跳过（SKIPPED）：
            # 这两种情况没有事务快照、复跑也毫无意义，更不能打印空 tx_id 的回滚命令
            # ——否则用户照着敲只会得到"事务不存在"，比不给提示更误导。
            status = str(heal.get("status") or "")
            if status in ("SKIPPED", "BLOCKED"):
                print(
                    f"⚠️ 沙箱未执行任何修复动作（status={status}），已跳过复跑验证。原因：",
                    file=sys.stderr,
                )
                for line in (heal.get("actions_taken") or [])[:8]:
                    print(f"   · {line}", file=sys.stderr)
                return 0
            re_trace = run_with_ebpf_trace(
                shlex.split(args.cmd), env_extra=heal.get("env_patch") or None
            )
            print("=" * 78)
            print(f"🔁 修复后重跑退出码: {re_trace.get('exit_code')}")
            tx_id = heal.get("tx_id")
            if tx_id:
                print(f"   回滚命令: sudo edoctor rollback {tx_id}")
            else:
                print("   本次修复未生成事务号（动作可能全部被跳过），无需回滚。")
        return 0

    # 默认走靶场
    case_id = args.case or 1
    if not args.json:
        print("=" * 78)
        print(f"🩺 EulerDoctor 正在挂载 eBPF 探针并托管运行故障靶场 Case #{case_id} ...")
        print("=" * 78)
    result = diagnose_and_optionally_heal(case_id, auto_heal=args.heal, api_key=args.api_key)

    if args.json:
        # --json 时 stdout 必须是纯 JSON，方便脚本/前端直接解析
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        tr = result["initial_trace"]
        print(f"追踪模式: {tr.get('ebpf_mode')} | 退出码: {tr.get('exit_code')} | 耗时: {tr.get('duration_ms')}ms")
        print(f"标准错误: {(tr.get('stderr') or '(无)').splitlines()[-1] if tr.get('stderr') else '(无)'}")
        for ev in (tr.get("kernel_events") or [])[:6]:
            print(f"   · {ev.get('syscall')}({ev.get('target')}) -> {ev.get('errno_str')}")
        _print_diagnosis(result["ai_diagnosis"])
        if args.heal:
            if result.get("verification_trace"):
                print(f"✅ 自愈后重跑退出码: {result['verification_trace'].get('exit_code')}")
                tx_id = (result.get("healing_action") or {}).get("tx_id")
                if tx_id:
                    print(f"   回滚命令: sudo python3 -m edoctor.ai_doctor --case {case_id} --rollback")
            elif not result.get("healing_action"):
                acts = result["ai_diagnosis"].get("repair_actions") or []
                first = acts[0].get("action_type") if acts else "NONE"
                if first == "NONE":
                    print("⚠️ AI 判定该故障属于代码级缺陷或需人工决策，已跳过自愈（返回 NONE 是预期行为）。")
                else:
                    print("⚠️ 未产生可执行的修复动作，已跳过自愈。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

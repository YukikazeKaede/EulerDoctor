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

# 允许作为图形/运行时兼容注入的环境变量白名单（严格禁止任意 LD_PRELOAD / PATH 注入）
SAFE_RUNTIME_ENV_KEYS = {
    "LIBGL_ALWAYS_SOFTWARE",
    "GALLIUM_DRIVER",
    "MESA_GL_VERSION_OVERRIDE",
    "MESA_GLSL_VERSION_OVERRIDE",
    "MESA_GLES_VERSION_OVERRIDE",
    "GSK_RENDERER",
    "GDK_GL",
    "LIBGL_ALWAYS_INDIRECT",
    "LIBGL_DRI3_DISABLE",
    "EGL_PLATFORM",
    "XDG_SESSION_TYPE",
    "GDK_BACKEND",
    "QT_QPA_PLATFORM",
    "QT_XCB_GL_INTEGRATION",
    "QT_OPENGL",
    "QT_QUICK_BACKEND",
    "ELECTRON_OZONE_PLATFORM_HINT",
    "APPIMAGE_EXTRACT_AND_RUN",
    "FLUTTER_ENGINE_SWITCHES",
    "NO_AT_BRIDGE",
    "GTK_A11Y",
    "WEBKIT_DISABLE_COMPOSITING_MODE",
    "WEBKIT_DISABLE_DMABUF_RENDERER",
    "DBUS_SESSION_BUS_ADDRESS",
    "LANG",
    "LC_ALL",
}
SAFE_LD_PRELOAD_ALLOWLIST = {
    "/usr/lib64/libstdc++.so.6",
    "/usr/lib64/libgcc_s.so.1",
}
_PY_IMPORT_TO_PIP = {
    "cv2": "opencv-python",
    "pil": "Pillow",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "dotenv": "python-dotenv",
    "crypto": "pycryptodome",
    "dateutil": "python-dateutil",
}
_SAFE_ENV_VAL_RE = re.compile(r"^[A-Za-z0-9_.:/@=+-]{1,96}$")
_SAFE_APP_ARG_RE = re.compile(r"^--[a-zA-Z0-9._=-]{1,64}$")


def sanitize_runtime_env(raw: Any) -> Dict[str, str]:
    """清洗 AI 或规则引擎输出的 runtime_env，仅放行白名单键与安全字符值。"""
    if not isinstance(raw, dict):
        return {}
    cleaned: Dict[str, str] = {}
    for k, v in raw.items():
        key = str(k or "").strip().upper()
        val = str(v or "").strip()
        if not val:
            continue
        if key == "LD_PRELOAD":
            if val in SAFE_LD_PRELOAD_ALLOWLIST:
                cleaned[key] = val
            continue
        if key not in SAFE_RUNTIME_ENV_KEYS:
            continue
        if not _SAFE_ENV_VAL_RE.fullmatch(val):
            continue
        cleaned[key] = val
    return cleaned


def sanitize_app_args(raw: Any) -> List[str]:
    """清洗传递给目标应用的安全命令行开关（仅允许 --flag 形式，最多 8 个）。"""
    if not isinstance(raw, list):
        return []
    out: List[str] = []
    for item in raw:
        flag = str(item or "").strip()
        if _SAFE_APP_ARG_RE.fullmatch(flag) and flag not in out:
            out.append(flag)
        if len(out) >= 8:
            break
    return out


def _sanitize_override_exec_path(raw: Any) -> str:
    p = _safe_abs_path(raw)
    if p and (p.startswith("/tmp/euler_doctor_sandbox/") or p.startswith("/opt/euler-doctor-apps/")):
        return p
    return ""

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
  ],
  "runtime_env": {}
}

repair_actions 与 runtime_env 的硬性约束（违反即视为无效回答）：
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
7. runtime_env 仅可填写安全的图形/AppImage 兼容环境变量白名单（如 LIBGL_ALWAYS_SOFTWARE="1"、GALLIUM_DRIVER="llvmpipe"、APPIMAGE_EXTRACT_AND_RUN="1"、GDK_BACKEND="x11"），禁止 LD_PRELOAD 或 PATH；无需求时留空 {}
8. 若目标为 /usr/lib64/dri/*_dri.so（如 zink_dri.so）或出现 MESA-LOADER: failed to open zink / 窗口黑屏：DRI 驱动不走 LD_LIBRARY_PATH，禁止用 SYMLINK_LIB；应根据探针证据用 DNF_INSTALL 补齐缺失的 mesa-dri-drivers / mesa-libEGL / mesa-libGL，并在 runtime_env 中设置 {"LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe"}（禁止使用 MESA_LOADER_DRIVER_OVERRIDE=llvmpipe）
9. 若输入标记了 timed_out=True（GUI 常驻应用采样窗口结束，非进程自身崩溃），不得误判为 SIGKILL/OOM，应结合 eBPF 失败系统调用、stderr 与探针证据定位根因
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


def _has_graphics_dri_error(trace_data: Dict[str, Any]) -> bool:
    stderr_low = str(trace_data.get("stderr") or "").lower()
    if any(
        tok in stderr_low
        for tok in (
            "mesa-loader",
            "failed to load driver",
            "zink_dri.so",
            "swrast_dri.so",
            "no gl implementation",
            "failed to initialize glarea",
            "egl_not_initialized",
            "glxbadcontext",
        )
    ):
        return True
    for ev in _events(trace_data):
        target_low = str(ev.get("target") or "").lower()
        if "_dri.so" in target_low and ev.get("errno_code") == -2:
            return True
    return False


def _has_fuse_appimage_error(trace_data: Dict[str, Any]) -> bool:
    stderr_low = str(trace_data.get("stderr") or "").lower()
    if any(tok in stderr_low for tok in ("appimages require fuse", "libfuse.so", "fuse: failed")):
        return True
    for ev in _events(trace_data):
        target_low = str(ev.get("target") or "").lower()
        if target_low.startswith("/tmp/euler_doctor_sandbox/"):
            continue
        if "libfuse.so" in target_low and ev.get("errno_code") == -2:
            return True
    return False


def _parse_missing_mesa_packages(probe_data: Dict[str, Any]) -> List[str]:
    evidence = [str(x) for x in (probe_data.get("system_evidence") or [])]
    missing: List[str] = []
    saw_mesa_line = False
    for line in evidence:
        if "未安装:" in line and ("mesa-" in line or "Mesa 软件包状态" in line):
            saw_mesa_line = True
            tail = line.split("未安装:", 1)[1]
            for pkg in ("mesa-dri-drivers", "mesa-libEGL", "mesa-libGL"):
                if pkg in tail and pkg not in missing:
                    missing.append(pkg)
        elif "已安装:" in line and "未安装:" not in line and "均已安装" in line:
            saw_mesa_line = True
        elif "目录不存在" in line and "/usr/lib64/dri" in line:
            if "mesa-dri-drivers" not in missing:
                missing.append("mesa-dri-drivers")
    if not saw_mesa_line and "mesa-dri-drivers" not in missing:
        missing.append("mesa-dri-drivers")
    return missing


# ----------------------------------------------------------------------------
# 本地规则引擎（离线兜底）
# ----------------------------------------------------------------------------
def _local_diagnosis(trace_data: Dict[str, Any], probe_data: Dict[str, Any]) -> Dict[str, Any]:
    rag = probe_data.get("rag_matches") or []
    evidence = probe_data.get("system_evidence") or []
    events = _events(trace_data)
    exit_code = trace_data.get("exit_code")
    timed_out = bool(trace_data.get("timed_out"))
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
    runtime_env: Dict[str, str] = {}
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
            "runtime_env": {},
        }

    # ---------- 1b. Mesa / DRI 图形加速或黑屏异常 ----------
    if _has_graphics_dri_error(trace_data):
        missing_pkgs = _parse_missing_mesa_packages(probe_data)
        root_cause = (
            "桌面 GUI 应用加载 Mesa DRI/Zink 驱动失败（/usr/lib64/dri/zink_dri.so 缺失或虚拟 GPU 不支持 Vulkan/Zink），"
            "导致 OpenGL/EGL 上下文初始化失败与窗口黑屏。"
        )
        mechanism = (
            f"eBPF 追踪显示目标进程访问 DRI 驱动失败：{ev_desc}。"
            "openEuler 虚拟机默认缺少硬件 Vulkan/Zink 加速路径，而 Mesa DRI 驱动从 /usr/lib64/dri 按固定路径加载，"
            "无法通过 LD_LIBRARY_PATH 软链绕过，需补齐 Mesa 驱动包并强制开启软件渲染（LIBGL_ALWAYS_SOFTWARE=1 + GALLIUM_DRIVER=llvmpipe）。"
        )
        actions = [
            {"action_type": "DNF_INSTALL", "params": {"package_name": pkg}, "risk_level": "LOW"}
            for pkg in missing_pkgs
        ]
        if not actions:
            actions = [{"action_type": "NONE", "params": {}, "risk_level": "LOW"}]
        runtime_env = {"LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe"}
        fix_plan = (
            f"1) 补齐 openEuler Mesa 驱动包：{', '.join(missing_pkgs) or '已就绪'}；\n"
            "2) 注入软件渲染环境变量 LIBGL_ALWAYS_SOFTWARE=1 与 GALLIUM_DRIVER=llvmpipe 绕过 Zink 硬件加速；\n"
            "3) 在沙箱与桌面生成可回滚的兼容启动器，重跑验证并自动拉起应用。"
        )
        if evidence:
            mechanism += " 探针取证：" + " | ".join(str(x) for x in evidence[:3])
        return {
            "engine": "EulerDoctor Local Expert Agent + RAG（未配置 DEEPSEEK_API_KEY）",
            "root_cause": root_cause,
            "mechanism_analysis": mechanism,
            "fix_plan": fix_plan,
            "safety_note": safety,
            "repair_actions": _sanitize_actions(actions),
            "runtime_env": sanitize_runtime_env(runtime_env),
        }

    # ---------- 1c. AppImage FUSE 挂载异常 ----------
    if _has_fuse_appimage_error(trace_data):
        root_cause = "AppImage 运行时缺少 FUSE 支持（libfuse.so.2 缺失或未开启 FUSE 权限），无法挂载内部 SquashFS 镜像。"
        mechanism = f"eBPF/stderr 捕获到 AppImage FUSE 加载失败：{ev_desc}。可安装 fuse-libs 并启用 APPIMAGE_EXTRACT_AND_RUN=1 兼容运行。"
        actions = [{"action_type": "DNF_INSTALL", "params": {"package_name": "fuse-libs"}, "risk_level": "LOW"}]
        runtime_env = {"APPIMAGE_EXTRACT_AND_RUN": "1"}
        fix_plan = (
            "1) 通过 DNF 安装 fuse-libs；\n"
            "2) 同时配置 APPIMAGE_EXTRACT_AND_RUN=1 兜底免 FUSE 运行并生成可回滚启动器。"
        )
        return {
            "engine": "EulerDoctor Local Expert Agent + RAG（未配置 DEEPSEEK_API_KEY）",
            "root_cause": root_cause,
            "mechanism_analysis": mechanism,
            "fix_plan": fix_plan,
            "safety_note": safety,
            "repair_actions": _sanitize_actions(actions),
            "runtime_env": sanitize_runtime_env(runtime_env),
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
        exec_perm_target = _event_target(trace_data, ("execve",), errnos=(-13, -1))
        if exec_perm_target:
            root_cause = f"目标程序 {exec_perm_target} 缺少可执行权限（execve 返回 -EACCES）。"
            mechanism = f"{ev_desc} 下载的 AppImage 或可执行脚本默认无 +x 权限位。"
            fix_plan = f"1) 为 {exec_perm_target} 授予 0755 可执行权限；\n2) 重跑验证程序是否正常启动。"
            actions = [
                {
                    "action_type": "CHMOD_FIX",
                    "params": {"path": exec_perm_target, "mode": "0755"},
                    "risk_level": "LOW",
                }
            ]
        elif lib and cands:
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

    if exit_code == 0 and not timed_out and not _has_graphics_dri_error(trace_data) and not _has_fuse_appimage_error(trace_data):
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
        "runtime_env": sanitize_runtime_env(runtime_env),
    }


def _prioritize_events(events: List[Dict[str, Any]], limit: int = 25) -> List[Dict[str, Any]]:
    """把 signal/execve/bind/connect/_dri.so/.so/dbus/keyring 等高价值事件排到最前面。"""
    def _rank(ev: Dict[str, Any]) -> Tuple[int, float]:
        sc = str(ev.get("syscall") or "")
        tgt = str(ev.get("target") or "").lower()
        try:
            code = int(ev.get("errno_code") or 0)
        except (TypeError, ValueError):
            code = 0
        score = 0
        if sc == "signal":
            score += 100
        elif sc in ("execve", "bind", "connect"):
            score += 80
        if code in (-13, -1, -98, -111):
            score += 50
        if "_dri.so" in tgt:
            score += 75
        elif ".so" in tgt and not _is_python_internal(os.path.basename(tgt)):
            score += 65
        if any(k in tgt for k in ("keyring", "secret", "dbus", "vulkan", "opengl", "egl", "gl")):
            score += 55
        if any(k in tgt for k in ("/usr/share/icons", "/usr/share/fonts", "fontconfig", ".cache/")):
            score -= 20
        try:
            ts = float(ev.get("timestamp") or 0.0)
        except (TypeError, ValueError):
            ts = 0.0
        return (-score, ts)

    safe_events = [e for e in (events or []) if isinstance(e, dict)]
    return sorted(safe_events, key=_rank)[:limit]


# ----------------------------------------------------------------------------
# 云端 DeepSeek
# ----------------------------------------------------------------------------
def _build_user_prompt(
    trace_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    target_context: Optional[Dict[str, Any]] = None,
) -> str:
    events = _prioritize_events(_events(trace_data), limit=25)
    ctx_block = ""
    if isinstance(target_context, dict) and target_context:
        ctx_block = (
            "【0. 目标软件上下文】\n"
            f"{json.dumps(target_context, ensure_ascii=False, indent=2)}\n\n"
        )
    return (
        ctx_block
        + "【1. 目标进程】\n"
        f"命令: {trace_data.get('cmd')}\nPID: {trace_data.get('pid')}  退出码: {trace_data.get('exit_code')}  "
        f"采样超时回收(GUI常驻): {bool(trace_data.get('timed_out'))}  "
        f"耗时: {trace_data.get('duration_ms')}ms  追踪模式: {trace_data.get('ebpf_mode')}\n\n"
        "【2. eBPF 捕获的失败系统调用（已按根因相关性排序）】\n"
        f"{json.dumps(events, ensure_ascii=False, indent=2)}\n\n"
        "【3. 进程 stdout】\n"
        f"{(trace_data.get('stdout') or '(空)')[:2000]}\n\n"
        "【4. 进程 stderr】\n"
        f"{(trace_data.get('stderr') or '(空)')[:2500]}\n\n"
        "【5. openEuler 环境探针】\n"
        f"系统: {probe_data.get('os_pretty_name')}  内核: {probe_data.get('kernel_arch')}\n"
        "取证证据:\n- " + "\n- ".join(str(x) for x in (probe_data.get("system_evidence") or [])[:12]) + "\n\n"
        "【6. 本地 RAG 命中的知识库条目】\n"
        f"{json.dumps(probe_data.get('rag_matches') or [], ensure_ascii=False, indent=2)}\n\n"
        "请只输出符合 System Prompt 约束的 JSON。"
    )


def _call_deepseek(
    prompt: str,
    api_key: str,
    timeout: int = 25,
    system_prompt: str = SYSTEM_PROMPT,
) -> Optional[str]:
    """优先用 openai SDK，缺失时退回标准库 urllib，两条路都不依赖 C 扩展。"""
    try:
        from openai import OpenAI  # type: ignore

        client = OpenAI(
            api_key=api_key,
            base_url=DEEPSEEK_BASE_URL,
            max_retries=0,
            timeout=timeout,
        )
        resp = client.chat.completions.create(
            model=DEEPSEEK_MODEL,
            messages=[
                {"role": "system", "content": system_prompt},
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
                {"role": "system", "content": system_prompt},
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
    target_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    生成结构化诊断处方。优先 DeepSeek，失败自动降级到本地规则 + RAG 引擎。
    api_key 优先级：入参 api_key > 环境变量 DEEPSEEK_API_KEY。
    """
    key = (api_key or os.environ.get("DEEPSEEK_API_KEY", "") or "").strip()

    if key:
        try:
            content = _call_deepseek(
                _build_user_prompt(trace_data, probe_data, target_context=target_context),
                key,
            )
            parsed = _parse_llm_json(content or "")
            if parsed:
                parsed["repair_actions"] = _sanitize_actions(parsed.get("repair_actions"))
                if not parsed["repair_actions"]:
                    parsed["repair_actions"] = [
                        {"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}
                    ]
                parsed["runtime_env"] = sanitize_runtime_env(parsed.get("runtime_env"))
                parsed["engine"] = "DeepSeek-V3 + openEuler Local RAG"
                parsed["fallback"] = False
                return parsed
        except Exception:
            pass  # 任何异常都平滑降级，保证演示不中断

    result = _local_diagnosis(trace_data, probe_data)
    result["fallback"] = True
    return result


AGENTIC_SYSTEM_PROMPT = """你是 openEuler 操作系统的高权限全自动急诊主治医师（EulerDoctor Autonomous Agent）。
用户已全面授权你高权限自主修复：**所有命令无需人工确认或人工决策**（系统防崩溃防火墙仅拦截关机/格式化/破坏核心系统文件等极高危操作）。
你的目标是不依赖任何人工判断，自动解决软件无法运行、依赖缺失、密钥环未解锁、GUI 黑屏/白屏、配置与代码/脚本缺陷等问题。

请严格输出单个 JSON 对象（不要 Markdown 包裹）：
{
  "root_cause": "一句话精准指出根因",
  "mechanism_analysis": "结合 eBPF、stdout/stderr、深度取证、X11 窗口像素检测与历史轮次结果解释根因",
  "fix_plan": "本轮执行的修复方案",
  "safety_note": "安全边界与回滚说明",
  "repair_actions": [],
  "privileged_commands": [
    {"cmd": "dnf install -y --setopt=strict=0 --skip-broken ...", "purpose": "补充缺失依赖", "run_as": "root", "rollback_cmd": ""}
  ],
  "runtime_env": {},
  "unset_env": [],
  "app_args": [],
  "override_exec_path": ""
}

硬性规则：
1. repair_actions 仅可包含 SYMLINK_LIB, DNF_INSTALL, CHMOD_FIX, KILL_PORT_PID, WRITE_CONF, START_MOCK_SERVICE, NONE。
   - **当已生成 `privileged_commands`、`runtime_env`、`app_args` 或 `override_exec_path` 时，`repair_actions` 保持空数组 `[]` 即可，禁止再塞入 `NONE`！**
2. 自主闭环、绝不推给人工决策：
   - 对于任何可修复的环境/图形/Keyring/EPOL软件源/桌面依赖/AppImage打包冲突问题，绝对不允许直接返回 NONE 放弃！
   - 若故障表现为脚本/配置/可读源码缺陷（例如 Python/Shell/配置文件报错），请直接先备份原文件并在 `privileged_commands` 中使用 `sed -i` / `python3 -c` 修补后重跑，无需人工确认；
   - 仅当二进制本身发生无法源码修复的硬件级崩溃（`SIGILL` 指令集不兼容）或物理磁盘耗尽时才留空动作。
3. openEuler 24.03 LTS 准确仓库与包名约束（严禁把桌面会话命令跑成 root）：
   - 只在 `dnf install` 中列出 `deep_forensics.rpm_missing` 里真正缺失的包，**不要把已安装的包一起放进 dnf install**（避免触发无关系统包升级导致超时）；
   - `gnome-keyring` 在 `EPOL` 源，安装命令用：`dnf install -y --enablerepo=EPOL --setopt=strict=0 --skip-broken gnome-keyring`；`libsecret` 在 `OS` 源，`libappindicator-gtk3` 在 `everything` 源；openEuler 没有 `libayatana-appindicator-gtk3`；
   - `gnome-keyring-daemon` / `dbus-update-activation-environment` 必须设置 `"run_as": "user"`（绝对禁止 `"run_as": "root"`），仅启动守护进程而不初始化免密默认密钥环会导致 `libsecret` 仍报 `Failed to unlock the keyring`：应确保 `~/.local/share/keyrings/Default_keyring.keyring`（无密码 INI）与 `default`（内容 `Default_keyring`）存在并运行 `gnome-keyring-daemon --replace --daemonize --components=secrets`；
   - eBPF 日志中 `/etc/default/runuser` 返回 `-ENOENT` 只是 `runuser` 读取可选默认配置文件的正常行为，并非 `runuser` 命令缺失。
4. 如果 previous_rounds 显示上一轮尝试后依然失败、命令超时、或窗口仍为纯黑（is_blank_or_black=True），必须分析上一轮输出并切换新假设（严禁重复完全相同的动作）：
   - 优先排查 deep_forensics 中的 missing_ldd_libs 与 rpm_missing；
   - **跨框架自愈诊断手册**：
     a) **Flutter / Ente Auth**：缺少密钥环（`gnome-keyring` / `libsecret` / `dbus-x11`），或虚拟化 OpenGL/Impeller 黑屏（`LIBGL_ALWAYS_SOFTWARE=1` + `GALLIUM_DRIVER=llvmpipe`、`MESA_GL_VERSION_OVERRIDE=3.3`、`GDK_BACKEND=x11`、`--no-enable-impeller`）；
     b) **Electron / Chromium**（VS Code/Obsidian/AppImage 等）：报 `Running as root without --no-sandbox` / SUID sandbox 时加 `app_args: ["--no-sandbox", "--disable-dev-shm-usage"]` 与 `ELECTRON_OZONE_PLATFORM_HINT=x11`、`GDK_BACKEND=x11`，黑屏再叠加 `--disable-gpu` 与软件渲染，缺包补 `nss`/`at-spi2-atk`/`mesa-libgbm`/`alsa-lib`；
     c) **Qt5 / Qt6**：报 `Could not load the Qt platform plugin "xcb"` / `qt.qpa.plugin` / `libxcb-cursor.so` 时设 `QT_QPA_PLATFORM=xcb`、`QT_XCB_GL_INTEGRATION=none`（黑屏可加 `QT_OPENGL=software`），补 `xcb-util-cursor`/`xcb-util-wm`/`libxkbcommon-x11`；
     d) **WebKitGTK / Tauri**：白屏/黑屏时设 `WEBKIT_DISABLE_COMPOSITING_MODE=1`、`WEBKIT_DISABLE_DMABUF_RENDERER=1`、`GDK_BACKEND=x11`；
     e) **GTK4**：设 `GSK_RENDERER=cairo`、`GDK_BACKEND=x11`、`NO_AT_BRIDGE=1`；
     f) **Python / Node / Shell 脚本**：`ModuleNotFoundError` 直接 `python3 -m pip install <pkg>`（执行器会自动加清华 PyPI 镜像与超时），Node 缺模块执行 `npm install <pkg>`（自动切换 npmmirror），CRLF `bad interpreter` 先备份再用 `sed -i 's/\\r$//' <file>` 与 `chmod +x`；
     g) **GLIBCXX / 内嵌 libstdc++ 冲突**：注入 `runtime_env: {"LD_PRELOAD": "/usr/lib64/libstdc++.so.6"}` 或解包 AppImage 至 `/tmp/euler_doctor_sandbox/apps/<name>` 移除冲突库。
   - **执行器加固说明**：`privileged_commands` 中的 `dnf`/`pip`/`npm`/`curl`/`wget` 会被系统自动补充国内镜像源加速与短超时，无需人工干预。
5. runtime_env 只能使用安全兼容变量（如 LIBGL_ALWAYS_SOFTWARE, GALLIUM_DRIVER, MESA_GL_VERSION_OVERRIDE, MESA_GLSL_VERSION_OVERRIDE, GDK_BACKEND, QT_QPA_PLATFORM, QT_XCB_GL_INTEGRATION, QT_OPENGL, ELECTRON_OZONE_PLATFORM_HINT, WEBKIT_DISABLE_COMPOSITING_MODE, WEBKIT_DISABLE_DMABUF_RENDERER, GSK_RENDERER, APPIMAGE_EXTRACT_AND_RUN, NO_AT_BRIDGE, LD_PRELOAD=/usr/lib64/libstdc++.so.6），禁止 MESA_LOADER_DRIVER_OVERRIDE=llvmpipe。
6. app_args 仅可包含安全的 `--xxx` 参数（如 `--no-sandbox`、`--disable-gpu`、`--disable-dev-shm-usage`、`--no-enable-impeller`）；unset_env 可列出需从上一轮撤销的环境变量名。
"""


def _fallback_hypothesis_step(
    trace_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    target_context: Optional[Dict[str, Any]],
    deep_forensics: Optional[Dict[str, Any]],
    visual_report: Optional[Dict[str, Any]],
    previous_rounds: Optional[List[Dict[str, Any]]],
    allow_privileged: bool,
) -> Dict[str, Any]:
    """
    当云端未配置或模型过早返回 NONE 时，依据深度取证与已尝试轮次生成适配
    AppImage/Flutter/Electron/Qt/WebKitGTK/GTK4/Python/Node/Shell/Native ELF 的下一步未尝试修复假设。
    """
    base_diag = _local_diagnosis(trace_data, probe_data)
    if not allow_privileged:
        return base_diag

    prev = previous_rounds if isinstance(previous_rounds, list) else []
    prev_dicts = [r for r in prev if isinstance(r, dict)]
    tried_cmds = {
        str(c.get("cmd") or "")
        for r in prev_dicts
        for c in (r.get("privileged_commands") or [])
        if isinstance(c, dict)
    }
    tried_envs = [
        r.get("runtime_env") if isinstance(r.get("runtime_env"), dict) else {}
        for r in prev_dicts
    ]
    tried_args = {
        a for r in prev_dicts for a in (r.get("app_args") or []) if isinstance(a, str)
    }

    forensics = deep_forensics if isinstance(deep_forensics, dict) else {}
    rpm_missing = list(forensics.get("rpm_missing") or [])
    missing_ldd = list(forensics.get("missing_ldd_libs") or [])
    framework = str(forensics.get("framework") or "")
    has_crlf = bool(forensics.get("has_crlf"))
    keyring_active = bool(forensics.get("keyring_active"))
    epol_enabled = bool(forensics.get("epol_enabled"))
    ctx_dict = target_context if isinstance(target_context, dict) else {}
    vis_dict = visual_report if isinstance(visual_report, dict) else {}
    target_path = str(ctx_dict.get("path") or "")

    stdout_raw = str(trace_data.get("stdout") or "")
    stderr_raw = str(trace_data.get("stderr") or "")
    combined_raw = f"{stdout_raw}\n{stderr_raw}"
    combined_low = combined_raw.lower()

    sig = _signal_name(trace_data)
    is_electron_clue = framework == "Electron" or any(
        tok in combined_low
        for tok in ("running as root without --no-sandbox", "suid sandbox", "setuid_sandbox", "chrome-sandbox")
    )
    is_qt_clue = framework == "Qt" or any(
        tok in combined_low
        for tok in ("could not load the qt platform plugin", "could not find the qt platform plugin", "qt.qpa.plugin", "libxcb-cursor.so")
    )
    is_webkit_clue = framework == "WebKitGTK" or "webkit" in combined_low
    is_gtk4_clue = framework == "GTK4"
    is_glibcxx_clue = bool(re.search(r"(?:GLIBCXX_3\.4\.\d+|CXXABI_1\.3\.\d+)", combined_raw)) or any(
        "GLIBCXX_" in str(line) or "CXXABI_" in str(line) for line in missing_ldd
    )

    # 真代码级不可恢复崩溃信号（排除可用 --no-sandbox / xcb / GLIBCXX 挽救的 Qt/Electron 异常）
    if sig in ("SIGILL", "SIGSEGV") and not (is_electron_clue or is_qt_clue or is_glibcxx_clue):
        return base_diag

    priv_cmds: List[Dict[str, Any]] = []
    runtime_env: Dict[str, str] = dict(base_diag.get("runtime_env") or {})
    app_args: List[str] = []
    override_exec_path = ""
    repair_actions = [
        a for a in (base_diag.get("repair_actions") or [])
        if str(a.get("action_type", "")).upper() not in ("", "NONE")
    ]

    # 若 base_diag 已有 CHMOD_FIX（如缺 +x 权限，连执行都还没开始），优先直接返回
    if repair_actions and not prev and any(
        str(a.get("action_type", "")).upper() == "CHMOD_FIX" for a in repair_actions
    ):
        base_diag["privileged_commands"] = []
        base_diag["app_args"] = []
        base_diag["override_exec_path"] = ""
        return base_diag

    # A. CRLF / Bad Interpreter 自动备份修补
    is_crlf_or_bad_interp = has_crlf or any(
        tok in combined_low for tok in ("bad interpreter", "/usr/bin/env: 'bash\r'", "/usr/bin/env: 'python3\r'")
    )
    safe_script_target = _safe_abs_path(target_path)
    if (
        is_crlf_or_bad_interp
        and safe_script_target
        and not _is_protected_write_path(safe_script_target)
        and not _is_protected_chmod_path(safe_script_target)
    ):
        q_tgt = shlex.quote(safe_script_target)
        sed_expr = r"s/\r$//"
        crlf_cmd = f"cp -f {q_tgt} {q_tgt}.bak && sed -i '{sed_expr}' {q_tgt} && chmod +x {q_tgt}"
        if "python2" in combined_low:
            crlf_cmd = (
                f"cp -f {q_tgt} {q_tgt}.bak && sed -i '{sed_expr}' {q_tgt} && "
                f"sed -i '1s|python2\\(\\.[0-9]*\\)\\?|python3|' {q_tgt} && chmod +x {q_tgt}"
            )
        if crlf_cmd not in tried_cmds:
            priv_cmds.append(
                {
                    "cmd": crlf_cmd,
                    "purpose": f"备份并清理脚本 Windows 回车符 (CRLF) / 修正 shebang 后赋予执行权限: {posixpath.basename(safe_script_target)}",
                    "run_as": "root",
                }
            )

    # B. Python 缺失模块自动 pip 补齐（normalized 注入清华源与 15s 超时）
    py_mod_m = re.search(
        r"(?:ModuleNotFoundError|ImportError):\s*No module named ['\"]?([A-Za-z0-9_.-]+)['\"]?",
        combined_raw,
    )
    if py_mod_m:
        raw_mod = py_mod_m.group(1).split(".")[0].strip()
        pip_pkg = _PY_IMPORT_TO_PIP.get(raw_mod.lower(), raw_mod)
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", pip_pkg):
            pip_cmd = f"python3 -m pip install {shlex.quote(pip_pkg)}"
            if pip_cmd not in tried_cmds:
                priv_cmds.append(
                    {
                        "cmd": pip_cmd,
                        "purpose": f"通过清华 PyPI 镜像安装缺失 Python 模块: {pip_pkg}",
                        "run_as": "root",
                    }
                )

    # C. Node.js 缺失非相对模块自动 npm 补齐（normalized 注入 npmmirror）
    node_mod_m = re.search(r"Cannot find module ['\"]([^'\"]+)['\"]", combined_raw)
    if node_mod_m:
        raw_npm = node_mod_m.group(1).strip()
        if not raw_npm.startswith((".", "/")) and re.fullmatch(r"(@[a-z0-9._-]+/)?[a-z0-9._-]+", raw_npm):
            app_dir = posixpath.dirname(safe_script_target) if safe_script_target else "/tmp"
            npm_cmd = f"cd {shlex.quote(app_dir)} && npm install {shlex.quote(raw_npm)}"
            if npm_cmd not in tried_cmds:
                priv_cmds.append(
                    {
                        "cmd": npm_cmd,
                        "purpose": f"通过 npmmirror 镜像安装缺失 Node.js 模块: {raw_npm}",
                        "run_as": "root",
                    }
                )

    # D. 缺失 .so 动态库与框架对应 RPM 包排查
    so_ldd_lines = [
        ln for ln in missing_ldd
        if str(ln).strip() and "GLIBCXX_" not in str(ln) and "CXXABI_" not in str(ln)
    ]
    if so_ldd_lines and "dnf install" not in " ".join(tried_cmds).lower():
        if not epol_enabled:
            priv_cmds.append({
                "cmd": "dnf config-manager --set-enabled EPOL 2>/dev/null || true",
                "purpose": "启用 openEuler EPOL 软件源以补齐缺失库依赖",
                "run_as": "root",
            })
        for line in so_ldd_lines[:3]:
            head = str(line).split("=>")[0].strip().split()
            if not head:
                continue
            soname = head[0]
            if soname:
                priv_cmds.append({
                    "cmd": (
                        f"pkg=$(dnf provides -q -C '*/{shlex.quote(soname)}' 2>/dev/null | head -n 1 | awk '{{print $1}}'); "
                        f"[ -n \"$pkg\" ] && dnf install -y --setopt=strict=0 --skip-broken --setopt=timeout=15 --setopt=retries=2 --setopt=ip_resolve=4 \"$pkg\" || true"
                    ),
                    "purpose": f"自动查找并安装缺失共享库 {soname} 所属软件包",
                    "run_as": "root",
                })

    is_black = bool(vis_dict.get("is_blank_or_black"))
    is_cli_script = (
        framework in ("Python", "Node", "Shell")
        and not ctx_dict.get("is_gui")
        and not is_black
        and not _has_graphics_dri_error(trace_data)
    )
    keyring_clue = (
        framework == "Flutter"
        or any(tok in combined_low for tok in ("libsecret", "gnome-keyring", "org.freedesktop.secrets"))
        or ("gnome-keyring" in rpm_missing and bool(ctx_dict.get("is_gui")))
    )

    want_candidates: List[str] = []
    if is_electron_clue:
        want_candidates.extend(["nss", "nspr", "atk", "at-spi2-atk", "cups-libs", "libdrm", "mesa-libgbm", "alsa-lib", "libxkbcommon"])
    if is_qt_clue:
        want_candidates.extend(["xcb-util-cursor", "xcb-util-wm", "xcb-util-image", "xcb-util-keysyms", "xcb-util-renderutil", "libxkbcommon-x11", "fontconfig"])
    if is_webkit_clue:
        want_candidates.extend(["webkit2gtk3", "libsecret"])
    if not is_cli_script:
        want_candidates.extend([
            "mesa-dri-drivers", "mesa-libGL", "mesa-libEGL",
            "libglvnd-egl", "libglvnd-gles", "libepoxy",
            "gnome-keyring", "libsecret", "libsodium", "dbus-x11",
            "fuse", "libappindicator-gtk3",
        ])

    want_pkgs: List[str] = []
    for p in want_candidates:
        if p in rpm_missing and p not in want_pkgs:
            want_pkgs.append(p)
    if not is_cli_script:
        if "libglvnd-gles" in rpm_missing and "mesa-libGLES" in rpm_missing and "mesa-libGLES" not in want_pkgs:
            want_pkgs.append("mesa-libGLES")
        if "fuse" in rpm_missing and "fuse-libs" in rpm_missing and "fuse-libs" not in want_pkgs:
            want_pkgs.append("fuse-libs")

    if want_pkgs:
        pkg_cmd = f"dnf install -y --setopt=strict=0 --skip-broken {' '.join(want_pkgs)}"
        if pkg_cmd not in tried_cmds:
            if not epol_enabled and not any("EPOL" in c.get("cmd", "") for c in priv_cmds):
                priv_cmds.append({
                    "cmd": "dnf config-manager --set-enabled EPOL 2>/dev/null || true",
                    "purpose": "启用 openEuler EPOL 软件源",
                    "run_as": "root",
                })
            priv_cmds.append({
                "cmd": pkg_cmd,
                "purpose": f"安装运行与图形框架缺失依赖: {', '.join(want_pkgs[:6])}",
                "run_as": "root",
            })

    if not keyring_active and keyring_clue and not is_cli_script:
        kr_cmd = (
            "gnome-keyring-daemon --replace --daemonize --components=secrets >/dev/null 2>&1 || "
            "printf '\\n' | gnome-keyring-daemon --unlock --daemonize --components=secrets >/dev/null 2>&1 || true"
        )
        if kr_cmd not in tried_cmds:
            priv_cmds.append({
                "cmd": kr_cmd,
                "purpose": "在当前桌面用户会话替换启动并解锁 gnome-keyring-daemon Secret Service",
                "run_as": "user",
            })

    # E. GLIBCXX / libstdc++ 冲突优先注入宿主 libstdc++
    if is_glibcxx_clue and not any(e.get("LD_PRELOAD") for e in tried_envs):
        runtime_env["LD_PRELOAD"] = "/usr/lib64/libstdc++.so.6"

    # F. 按检测到的框架与历史轮次演进兼容环境变量与参数
    unset_env: List[str] = []
    has_gfx_or_gui = (
        bool(ctx_dict.get("is_gui"))
        or is_black
        or _has_graphics_dri_error(trace_data)
        or is_electron_clue
        or is_qt_clue
        or is_webkit_clue
        or is_gtk4_clue
    )

    if is_electron_clue:
        runtime_env.update({"ELECTRON_OZONE_PLATFORM_HINT": "x11", "GDK_BACKEND": "x11", "NO_AT_BRIDGE": "1"})
        if "--no-sandbox" not in tried_args:
            app_args.append("--no-sandbox")
        if "--disable-dev-shm-usage" not in tried_args:
            app_args.append("--disable-dev-shm-usage")
        if prev_dicts and "--disable-gpu" not in tried_args:
            app_args.append("--disable-gpu")
            runtime_env.update({"LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe"})
    elif is_qt_clue:
        if not any(e.get("QT_QPA_PLATFORM") == "xcb" for e in tried_envs):
            runtime_env.update({"QT_QPA_PLATFORM": "xcb", "QT_XCB_GL_INTEGRATION": "none"})
        else:
            runtime_env.update({
                "QT_QPA_PLATFORM": "xcb",
                "QT_XCB_GL_INTEGRATION": "none",
                "QT_OPENGL": "software",
                "QT_QUICK_BACKEND": "software",
                "LIBGL_ALWAYS_SOFTWARE": "1",
                "GALLIUM_DRIVER": "llvmpipe",
            })
    elif is_webkit_clue:
        runtime_env.update({
            "WEBKIT_DISABLE_COMPOSITING_MODE": "1",
            "WEBKIT_DISABLE_DMABUF_RENDERER": "1",
            "GDK_BACKEND": "x11",
        })
        if prev_dicts:
            runtime_env.update({"LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe"})
    elif is_gtk4_clue:
        runtime_env.update({"GSK_RENDERER": "cairo", "GDK_BACKEND": "x11", "NO_AT_BRIDGE": "1"})
    elif has_gfx_or_gui:
        if not any(e.get("LIBGL_ALWAYS_SOFTWARE") == "1" for e in tried_envs):
            runtime_env.update({"LIBGL_ALWAYS_SOFTWARE": "1", "GALLIUM_DRIVER": "llvmpipe", "GDK_BACKEND": "x11"})
        elif not any(e.get("MESA_GL_VERSION_OVERRIDE") for e in tried_envs):
            runtime_env.update({
                "LIBGL_ALWAYS_SOFTWARE": "1",
                "GALLIUM_DRIVER": "llvmpipe",
                "GDK_BACKEND": "x11",
                "MESA_GL_VERSION_OVERRIDE": "3.3",
                "MESA_GLSL_VERSION_OVERRIDE": "330",
                "NO_AT_BRIDGE": "1",
            })
            if framework == "Flutter" and "--no-enable-impeller" not in tried_args:
                app_args.append("--no-enable-impeller")
        elif not any(e.get("GALLIUM_DRIVER") == "softpipe" for e in tried_envs):
            runtime_env.update({
                "LIBGL_ALWAYS_SOFTWARE": "1",
                "GALLIUM_DRIVER": "softpipe",
                "GDK_BACKEND": "x11",
                "MESA_GL_VERSION_OVERRIDE": "3.3",
                "MESA_GLSL_VERSION_OVERRIDE": "330",
            })
        elif target_path.lower().endswith(".appimage") and not any("appimage-extract" in c for c in tried_cmds):
            extract_dir = "/tmp/euler_doctor_sandbox/apps/extracted_app"
            priv_cmds.append({
                "cmd": f"rm -rf {extract_dir} && mkdir -p {extract_dir} && cd {extract_dir} && APPIMAGE_EXTRACT_AND_RUN=1 {shlex.quote(target_path)} --appimage-extract",
                "purpose": "将 AppImage 解包至沙箱目录以消除 FUSE 与内嵌库冲突",
                "run_as": "root",
            })
            unset_env.extend(["LIBGL_ALWAYS_SOFTWARE", "GALLIUM_DRIVER"])
            runtime_env.update({
                "GDK_BACKEND": "x11",
                "APPIMAGE_EXTRACT_AND_RUN": "1",
            })
            if "--disable-gpu" not in tried_args:
                app_args.append("--disable-gpu")

    clean_runtime_env = sanitize_runtime_env(runtime_env)
    clean_args = sanitize_app_args(app_args)
    clean_override = _sanitize_override_exec_path(override_exec_path)
    has_auto_actions = bool(repair_actions or priv_cmds or clean_runtime_env or clean_args or clean_override)

    return {
        "engine": base_diag.get("engine", "EulerDoctor Agentic Fallback"),
        "root_cause": base_diag.get("root_cause") or f"目标程序 ({framework or 'App'}) 在 openEuler 环境下缺少运行依赖或兼容性配置",
        "mechanism_analysis": base_diag.get("mechanism_analysis") or "结合深度取证与运行输出检测，正在执行分阶段高权限环境补全与框架兼容适配。",
        "fix_plan": "1) 自动补齐 openEuler 缺失软件包/模块/脚本兼容修复；\n2) 注入框架安全兼容参数并验证运行输出。",
        "safety_note": "所有高权限操作均通过防系统崩溃防火墙校验，并写入事务快照。",
        "repair_actions": repair_actions if has_auto_actions else [{"action_type": "NONE", "params": {}, "risk_level": "LOW"}],
        "privileged_commands": priv_cmds,
        "runtime_env": clean_runtime_env,
        "unset_env": [k for k in unset_env if k in SAFE_RUNTIME_ENV_KEYS or k == "LD_PRELOAD"],
        "app_args": clean_args,
        "override_exec_path": clean_override,
        "fallback": True,
    }


def generate_agentic_repair_plan(
    trace_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    api_key: str = "",
    target_context: Optional[Dict[str, Any]] = None,
    deep_forensics: Optional[Dict[str, Any]] = None,
    visual_report: Optional[Dict[str, Any]] = None,
    previous_rounds: Optional[List[Dict[str, Any]]] = None,
    allow_privileged: bool = True,
) -> Dict[str, Any]:
    """
    面向全自动闭环的 Agentic 修复规划器：注入应用 X 光体检、X11 画面黑屏检测与历史轮次记忆，
    并在允许高权限时产成可落地的 `privileged_commands` + `repair_actions` + `runtime_env` + `app_args`。
    """
    key = (api_key or os.environ.get("DEEPSEEK_API_KEY", "") or "").strip()
    sig = _signal_name(trace_data)

    if key:
        enriched_ctx = dict(target_context or {})
        if deep_forensics:
            enriched_ctx["deep_forensics"] = deep_forensics
        if visual_report:
            enriched_ctx["x11_visual_report"] = visual_report
        if previous_rounds:
            enriched_ctx["previous_rounds"] = previous_rounds[-3:]
        enriched_ctx["allow_privileged"] = allow_privileged

        prompt = _build_user_prompt(trace_data, probe_data, target_context=enriched_ctx)
        content = _call_deepseek(
            prompt,
            key,
            timeout=30,
            system_prompt=AGENTIC_SYSTEM_PROMPT if allow_privileged else SYSTEM_PROMPT,
        )
        parsed = _parse_llm_json(content or "")
        if parsed:
            from edoctor import privileged_healer

            parsed["repair_actions"] = _sanitize_actions(parsed.get("repair_actions"))
            parsed["runtime_env"] = sanitize_runtime_env(parsed.get("runtime_env"))
            raw_unset = parsed.get("unset_env") if isinstance(parsed.get("unset_env"), list) else []
            parsed["unset_env"] = [
                str(k).strip().upper()
                for k in raw_unset
                if str(k).strip().upper() in SAFE_RUNTIME_ENV_KEYS or str(k).strip().upper() == "LD_PRELOAD"
            ]
            parsed["app_args"] = sanitize_app_args(parsed.get("app_args"))
            parsed["override_exec_path"] = _sanitize_override_exec_path(parsed.get("override_exec_path"))

            priv_list: List[Dict[str, Any]] = []
            if allow_privileged and isinstance(parsed.get("privileged_commands"), list):
                for item in parsed["privileged_commands"][:8]:
                    if not isinstance(item, dict):
                        continue
                    c_str = str(item.get("cmd") or "").strip()
                    ok, _ = privileged_healer.validate_safe_command(c_str)
                    if ok:
                        priv_list.append(
                            {
                                "cmd": c_str,
                                "purpose": str(item.get("purpose") or c_str[:80]).strip(),
                                "run_as": "user" if str(item.get("run_as", "")).lower() == "user" else "root",
                                "rollback_cmd": str(item.get("rollback_cmd") or "").strip(),
                            }
                        )
            parsed["privileged_commands"] = priv_list
            parsed["engine"] = "DeepSeek-V3 Agentic Healer + openEuler Forensics"
            parsed["fallback"] = False

            has_real_action = any(
                str(a.get("action_type", "")).upper() not in ("", "NONE")
                for a in parsed["repair_actions"]
            )
            has_autonomous_fix = bool(
                has_real_action
                or priv_list
                or parsed["runtime_env"]
                or parsed["app_args"]
                or parsed["override_exec_path"]
            )
            if has_autonomous_fix:
                parsed["repair_actions"] = [
                    a for a in parsed["repair_actions"]
                    if str(a.get("action_type", "")).upper() not in ("", "NONE")
                ]
            elif not parsed["repair_actions"]:
                parsed["repair_actions"] = [{"action_type": "NONE", "params": {}, "risk_level": "MEDIUM"}]

            # 全自动高权限模式下，若模型未输出任何可执行动作/命令/参数，触发本地假设阶梯防过早放弃
            if allow_privileged and not has_autonomous_fix:
                fb = _fallback_hypothesis_step(
                    trace_data, probe_data, target_context, deep_forensics,
                    visual_report, previous_rounds, allow_privileged=True,
                )
                if fb.get("privileged_commands") or fb.get("runtime_env") or fb.get("app_args"):
                    fb["engine"] = "DeepSeek-V3 + EulerDoctor 假设阶梯补全"
                    fb["fallback"] = False
                    return fb
            return parsed

    return _fallback_hypothesis_step(
        trace_data, probe_data, target_context, deep_forensics,
        visual_report, previous_rounds, allow_privileged=allow_privileged,
    )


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

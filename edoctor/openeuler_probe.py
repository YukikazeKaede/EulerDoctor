#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - openEuler 动态环境探针 + 本地 RAG 检索器

严格遵循 team_tasks/00_团队协作与接口总规范.md 中的【契约 B】：
    probe_openeuler_context(trace_result) -> {
        "os_pretty_name": str,
        "kernel_arch": str,
        "system_evidence": List[str],
        "rag_matches": List[dict],
    }

设计要点（全部是"见招拆招"，没有任何写死的 if "libffi.so.7" 判断）：
1. 遍历 trace_result["kernel_events"]，按 (syscall, errno_code, target) 分类处理：
   * 缺失 .so      -> ldconfig -p 找本机高版本；找不到再 dnf provides "*/<lib>" 查 RPM 归属
   * 端口被占用    -> ss -tulnp 抓真实占用 PID 与进程名
   * 权限被拒绝    -> ls -ld + id + getenforce 三件套取证
   * 特权端口      -> 识别 bind + (EACCES/EPERM) + port<1024，直接给出能力授权建议
   * 崩溃信号      -> 识别 SIGSEGV/SIGABRT/SIGKILL 等，判定为程序级缺陷
   * 资源耗尽      -> ENOSPC 查 df，EMFILE 查 ulimit
2. 所有外部命令都带超时（普通 3s，dnf 8s），超时/不存在都不会阻塞主流程。
3. RAG 检索用「关键字命中 + errno 匹配 + 规则加权」打分，取 top3，避免 -ENOENT 这种通用错误码误命中。
"""
import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
from typing import Any, Dict, List, Optional, Tuple

KB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge_base.json")

TIMEOUT_FAST = 3.0     # ldconfig / ss / ls 这类本地命令
TIMEOUT_DNF = 8.0      # dnf provides 可能走网络，给足超时但必须可中断
MAX_DNF_PROVIDES_PER_PROBE = 3
MAX_MISSING_FILES_PER_PROBE = 6
MAX_EVIDENCE = 14
MAX_FIELD_LEN = 600    # 单条证据最长字符数，防止把整段 ls 输出塞进前端

# 端口 -> 常见服务名，仅用于证据可读性，不影响判定逻辑
WELL_KNOWN_PORTS = {
    80: "HTTP", 443: "HTTPS", 3306: "MySQL/MariaDB", 5432: "PostgreSQL",
    6379: "Redis", 6380: "Redis(备用)", 8080: "HTTP-Alt/Tomcat",
    9099: "自定义业务端口", 27017: "MongoDB", 11211: "Memcached",
}

SIGNAL_NAMES = {
    -4: "SIGILL", -6: "SIGABRT", -7: "SIGBUS",
    -8: "SIGFPE", -9: "SIGKILL", -11: "SIGSEGV",
}

# 沙箱自身的动态库注入目录：追踪器会把该目录塞进 LD_LIBRARY_PATH，
# 于是目标进程每次查找动态库都会先来这里试一次并返回 -ENOENT，
# 这属于我们注入的搜索路径探测，不是真正的"缺失库"，必须过滤掉。
SANDBOX_LIB_PREFIX = "/tmp/euler_doctor_sandbox/"

# Python 包导入时对 __init__.py 的探测失败属正常流程（命名空间包/单文件模块）
IGNORED_SUFFIXES = ("__init__.py",)

FS_SYSCALLS = ("openat", "open", "newfstatat", "statx", "faccessat", "access")

_CMD_CACHE: Dict[str, str] = {}


# ----------------------------------------------------------------------------
# 基础工具
# ----------------------------------------------------------------------------
def _run(cmd: List[str], timeout: float = TIMEOUT_FAST) -> str:
    """执行外部命令，永不抛异常；同一次探测内相同命令只跑一次，超时整组强杀防遗留锁。"""
    key = " ".join(cmd)
    if key in _CMD_CACHE:
        return _CMD_CACHE[key]
    if not shutil.which(cmd[0]):
        out = f"<命令不存在: {cmd[0]}>"
        _CMD_CACHE[key] = out
        return out
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "errors": "replace",
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    proc: Optional[subprocess.Popen] = None
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        stdout_str, _ = proc.communicate(timeout=timeout)
        out = (stdout_str or "").strip()
        _CMD_CACHE[key] = out
        return out
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                if os.name == "posix" and hasattr(os, "killpg"):
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        out = f"<探测超时: {' '.join(cmd)} 超过 {timeout}s>"
        _CMD_CACHE[key] = out
        return out
    except Exception as exc:  # 权限不足 / 内核不支持 等
        out = f"<探测失败: {type(exc).__name__}: {exc}>"
        _CMD_CACHE[key] = out
        return out


def _clip(text: str, limit: int = MAX_FIELD_LEN) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit] + f" ...(共 {len(text)} 字符，已截断)"


def _read_os_release() -> str:
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            continue
    return ""


def _load_kb() -> List[Dict[str, Any]]:
    """从同目录 knowledge_base.json 读取本地 RAG 知识库。"""
    try:
        with open(KB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict) and x.get("keyword")]
    except Exception:
        pass
    return []


def _basename(path: str) -> str:
    return os.path.basename((path or "").replace("\\", "/")).strip()


def _so_base(name: str) -> str:
    """libffi.so.7 -> libffi.so ； libssl.so.1.1 -> libssl.so"""
    if ".so" in name:
        return name.split(".so")[0] + ".so"
    return name


# ----------------------------------------------------------------------------
# 事件解析
# ----------------------------------------------------------------------------
def _iter_events(trace_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    events = trace_result.get("kernel_events")
    if isinstance(events, list):
        return [e for e in events if isinstance(e, dict)]
    return []


def _event_port(ev: Dict[str, Any]) -> int:
    extra = ev.get("extra") or {}
    try:
        if extra.get("port"):
            return int(extra["port"])
    except (TypeError, ValueError):
        pass
    target = str(ev.get("target") or "")
    m = re.search(r":(\d{1,5})\s*$", target)
    if m:
        return int(m.group(1))
    return 0


def _stderr_port(stderr: str) -> int:
    patterns = (
        r"port\s*[:=]?\s*(\d{2,5})",
        r"\(['\"]0\.0\.0\.0['\"],\s*(\d{2,5})\)",
        r"\(['\"]127\.0\.0\.1['\"],\s*(\d{2,5})\)",
        r":(\d{2,5})",
    )
    for pat in patterns:
        m = re.search(pat, stderr, re.IGNORECASE)
        if m:
            return int(m.group(1))
    return 0


# ----------------------------------------------------------------------------
# 各类故障的动态取证
# ----------------------------------------------------------------------------
def _probe_missing_lib(
    lib_name: str,
    evidence: List[str],
    dnf_budget: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """缺失动态库：先查本机 ldconfig 缓存，再按预算查 dnf 软件源。"""
    base = _so_base(lib_name)
    info: Dict[str, Any] = {"lib": lib_name, "base": base, "local": [], "rpm": ""}

    ld_out = _run(["ldconfig", "-p"])
    candidates = []
    if ld_out and not ld_out.startswith("<"):
        for line in ld_out.splitlines():
            if base in line and "=>" in line:
                parts = line.split()
                soname = parts[0] if parts else ""
                path = line.split("=>")[-1].strip()
                if path:
                    candidates.append((soname, path))

    if candidates:
        info["local"] = candidates
        pretty = "；".join(f"{soname} -> {path}" for soname, path in candidates[:4])
        evidence.append(f"[openEuler 库族归属] {lib_name} 的基名为 {base}，本机共发现 {len(candidates)} 个同族库")
        evidence.append(
            f"[openEuler 动态库缓存探测] 本机 ldconfig 已收录兼容库：{pretty}"
        )
        exact = [p for s, p in candidates if s == lib_name]
        if exact:
            evidence.append(f"[openEuler 动态库定位] 系统中已存在同名库：{exact[0]}（可直接注入 LD_LIBRARY_PATH）")
        else:
            evidence.append(
                f"[openEuler 版本差异判定] 系统无 {lib_name}，但存在同族高版本，属 SONAME 升级导致的跨发行版不兼容"
            )
    else:
        evidence.append(
            f"[openEuler 动态库缓存探测] ldconfig 缓存中未收录任何 {base}* 条目，本机可能确实未安装该库族"
        )
        if lib_name.endswith("_dri.so"):
            dri_dir = "/usr/lib64/dri"
            if os.path.isdir(dri_dir):
                try:
                    dri_files = sorted(f for f in os.listdir(dri_dir) if f.endswith("_dri.so"))
                except OSError:
                    dri_files = []
                sw_ok = "swrast_dri.so" in dri_files
                evidence.append(
                    f"[openEuler Mesa DRI 驱动目录] {dri_dir} 中缺少 {lib_name}；"
                    f"现有驱动={', '.join(dri_files[:8]) or '空'}（软件渲染 swrast_dri.so {'存在' if sw_ok else '缺失'}）"
                )
            else:
                evidence.append(f"[openEuler Mesa DRI 驱动目录] {dri_dir} 不存在，系统可能未安装 mesa-dri-drivers")

        if dnf_budget is not None:
            if dnf_budget[0] <= 0:
                return info
            dnf_budget[0] -= 1

        dnf_out = _run(
            [
                "dnf",
                "provides",
                "-C",
                "--setopt=timeout=5",
                "--setopt=retries=1",
                "--setopt=ip_resolve=4",
                f"*/{lib_name}",
            ],
            timeout=min(TIMEOUT_DNF, 6.0),
        )
        rpm_lines = [
            ln.strip() for ln in (dnf_out or "").splitlines()
            if " : " in ln and not ln.lower().startswith(("上次", "last", "错误", "error"))
        ]
        if rpm_lines:
            info["rpm"] = rpm_lines[0]
            evidence.append(f"[DNF 软件源查询] dnf provides */{lib_name} => {_clip(rpm_lines[0], 200)}")
        elif dnf_out.startswith("<"):
            evidence.append(f"[DNF 软件源查询] 查询未能完成：{_clip(dnf_out, 160)}（离线或超时，已安全兜底）")
        else:
            evidence.append(
                f"[DNF 软件源查询] openEuler 官方源中没有任何 RPM 提供 {lib_name}，属被上游淘汰的旧 SONAME"
            )
    return info


_GRAPHICS_TRIGGER_TOKENS = (
    "mesa-loader",
    "failed to load driver",
    "_dri.so",
    "no gl implementation",
    "failed to initialize glarea",
    "egl_not_initialized",
    "glxbadcontext",
)

_FUSE_TRIGGER_TOKENS = (
    "appimages require fuse",
    "libfuse.so",
    "fuse: failed",
)


def _probe_graphics_context(
    events: List[Dict[str, Any]],
    stderr: str,
    evidence: List[str],
) -> None:
    """仅当检测到 Mesa/DRI/GL/FUSE/AppImage 图形或挂载异常时，补充驱动与包状态取证。"""
    low_stderr = (stderr or "").lower()
    targets_low = " ".join(str(ev.get("target") or "").lower() for ev in events)
    blob = f"{low_stderr}\n{targets_low}"

    has_gfx = any(tok in blob for tok in _GRAPHICS_TRIGGER_TOKENS)
    has_fuse = any(tok in blob for tok in _FUSE_TRIGGER_TOKENS)
    if not has_gfx and not has_fuse:
        return

    if has_gfx:
        dri_dir = "/usr/lib64/dri"
        if os.path.isdir(dri_dir):
            try:
                dri_files = sorted(f for f in os.listdir(dri_dir) if f.endswith("_dri.so"))
            except OSError:
                dri_files = []
            zink_ok = "zink_dri.so" in dri_files
            sw_ok = "swrast_dri.so" in dri_files
            evidence.append(
                f"[openEuler DRI 驱动核验] {dri_dir}: zink_dri.so={'存在' if zink_ok else '缺失'}, "
                f"swrast_dri.so={'存在' if sw_ok else '缺失'}"
            )
        else:
            evidence.append(f"[openEuler DRI 驱动核验] {dri_dir} 目录不存在（mesa-dri-drivers 未安装）")

        mesa_pkgs = ["mesa-dri-drivers", "mesa-libGL", "mesa-libEGL", "mesa-vulkan-drivers"]
        installed, missing = [], []
        for pkg in mesa_pkgs:
            res = _run(["rpm", "-q", pkg])
            if res.startswith("<") or "not installed" in res.lower() or "未安装" in res:
                missing.append(pkg)
            else:
                installed.append(pkg)
        if missing:
            evidence.append(
                f"[openEuler Mesa 软件包状态] 已安装: {', '.join(installed) or '无'}；"
                f"未安装: {', '.join(missing)}"
            )
        else:
            evidence.append(f"[openEuler Mesa 软件包状态] 核心包均已安装: {', '.join(installed)}")

        virt = _run(["systemd-detect-virt"])
        if virt and not virt.startswith("<") and virt.strip() not in ("", "none"):
            evidence.append(
                f"[openEuler 虚拟化图形环境] 检测到虚拟机环境 ({virt.strip()})，无硬件 Vulkan/Zink 时"
                "建议安装 mesa-dri-drivers 并启用软件渲染环境变量 LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe"
            )

    if has_fuse:
        fuse_pkgs = ["fuse", "fuse-libs", "fuse3-libs"]
        installed_f, missing_f = [], []
        for pkg in fuse_pkgs:
            res = _run(["rpm", "-q", pkg])
            if res.startswith("<") or "not installed" in res.lower() or "未安装" in res:
                missing_f.append(pkg)
            else:
                installed_f.append(pkg)
        evidence.append(
            f"[openEuler AppImage FUSE 探测] 已安装: {', '.join(installed_f) or '无'}；"
            f"未安装: {', '.join(missing_f) or '无'}（也可注入 APPIMAGE_EXTRACT_AND_RUN=1 免 FUSE 启动）"
        )


def _probe_port(port: int, evidence: List[str]) -> Dict[str, Any]:
    """端口占用 / 连接拒绝：抓真实监听进程。"""
    svc = WELL_KNOWN_PORTS.get(port, "未知服务")
    info: Dict[str, Any] = {"port": port, "pids": [], "raw": ""}

    ss_out = _run(["ss", "-tulnp"])
    if ss_out.startswith("<"):
        info["raw"] = ss_out
        evidence.append(f"[openEuler 网络栈探测] ss 不可用：{_clip(ss_out, 120)}，无法定位端口 {port} 占用者")
        return info

    hit_lines = [ln for ln in ss_out.splitlines() if re.search(rf":{port}\b", ln)]
    info["raw"] = "\n".join(hit_lines)
    pids = sorted({int(p) for p in re.findall(r"pid=(\d+)", "\n".join(hit_lines))})
    info["pids"] = pids

    if hit_lines:
        evidence.append(
            f"[openEuler 网络栈探测] 端口 {port}/tcp（{svc}）当前被占用：{_clip(hit_lines[0], 220)}"
        )
        if pids:
            detail = []
            for pid in pids[:3]:
                try:
                    with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
                        comm = f.read().strip()
                except OSError:
                    comm = "?"
                detail.append(f"PID {pid}({comm})")
            evidence.append(f"[openEuler 进程归属判定] 占用者：{'、'.join(detail)}")
    else:
        evidence.append(
            f"[openEuler 网络栈探测] ss 输出中没有端口 {port}/tcp 的监听记录，说明当前无人占用（应为对端服务未启动或已退出）"
        )
    return info


def _probe_permission(target: str, evidence: List[str]) -> Dict[str, Any]:
    """权限拒绝：ls -ld + id + SELinux 状态。"""
    info: Dict[str, Any] = {"target": target, "mode": "", "selinux": ""}

    if target and target.startswith("/"):
        parent = os.path.dirname(target) or "/"
        ls_target = _run(["ls", "-ld", target])
        if ls_target.startswith("<"):
            ls_target = ""
        ls_parent = _run(["ls", "-ld", parent])
        if ls_parent.startswith("<"):
            ls_parent = ""
        if ls_target:
            info["mode"] = ls_target
            evidence.append(f"[openEuler 文件权限取证] {_clip(ls_target, 200)}")
        if ls_parent:
            evidence.append(f"[openEuler 父目录权限取证] {_clip(ls_parent, 200)}")
        if not ls_target:
            evidence.append(f"[openEuler 文件权限取证] 目标 {target} 当前不存在（可能已被清理或尚未创建）")

    who = _run(["id"])
    if who and not who.startswith("<"):
        evidence.append(f"[openEuler 运行身份取证] 当前进程身份：{_clip(who, 160)}")

    selinux = _run(["getenforce"])
    if selinux and not selinux.startswith("<"):
        info["selinux"] = selinux
        evidence.append(f"[openEuler SELinux 状态] getenforce => {selinux}")
        if selinux.strip().lower() == "enforcing":
            evidence.append(
                "[openEuler 安全策略提示] SELinux 处于 enforcing，若权限位正常仍被拒，需检查 audit.log 中的 avc denied 记录"
            )
    else:
        evidence.append("[openEuler SELinux 状态] 本机未启用 SELinux（getenforce 不可用或被禁用）")
    return info


def _probe_privileged_port(port: int, evidence: List[str]) -> Dict[str, Any]:
    who = _run(["id"])
    caps = _run(["getpcaps", str(os.getpid())]) if shutil.which("getpcaps") else ""
    evidence.append(
        f"[openEuler 特权端口判定] 端口 {port} < 1024，属内核特权端口，绑定需 root 或 CAP_NET_BIND_SERVICE 能力"
    )
    if who and not who.startswith("<"):
        evidence.append(f"[openEuler 绑定时身份] {_clip(who, 160)}")
    if caps and not caps.startswith("<"):
        evidence.append(f"[openEuler 进程能力集] {_clip(caps, 200)}")
    evidence.append(
        "[openEuler 兼容建议] Ubuntu 上常用 authbind/setcap 绕过，openEuler 推荐 nginx 反代或 systemd AmbientCapabilities，"
        "不要给整个 python3 解释器 setcap"
    )
    return {"port": port, "privileged": True}


def _probe_signal(sig_name: str, evidence: List[str]) -> None:
    arch = platform.machine()
    evidence.append(
        f"[openEuler 崩溃信号取证] 内核通过 signal_deliver 投递 {sig_name}，进程被信号终止（shell 退出码 128+信号值）"
    )
    if sig_name == "SIGSEGV":
        evidence.append(
            f"[openEuler 段错误定位建议] 架构 {arch}：用 coredumpctl list 找到 core，再 gdb 取 bt 定位越界访问行"
        )
    elif sig_name == "SIGKILL":
        dmesg = _run(["dmesg", "-T"])
        oom = [ln for ln in (dmesg or "").splitlines() if "killed process" in ln.lower()]
        if oom:
            evidence.append(f"[openEuler OOM 取证] dmesg 中发现 OOM Killer 记录：{_clip(oom[-1], 200)}")
        else:
            evidence.append(
                "[openEuler OOM 取证] dmesg 中未见 killed process 记录（可能无权限读取，或为人为 kill -9）"
            )
    elif sig_name == "SIGILL":
        evidence.append(
            f"[openEuler 指令集判定] 当前架构 {arch}，SIGILL 通常意味着二进制编译指令集与本机 CPU 不匹配"
        )


def _probe_resource(errno_code: int, target: str, evidence: List[str]) -> None:
    if errno_code == -28:  # ENOSPC
        path = target if target.startswith("/") else "/"
        df = _run(["df", "-h", path])
        if df and not df.startswith("<"):
            evidence.append(f"[openEuler 磁盘容量探测] df -h {path}：{_clip(df.splitlines()[-1] if df.splitlines() else df, 200)}")
        dfi = _run(["df", "-i", path])
        if dfi and not dfi.startswith("<"):
            evidence.append(f"[openEuler inode 探测] df -i {path}：{_clip(dfi.splitlines()[-1] if dfi.splitlines() else dfi, 200)}")
    elif errno_code == -24:  # EMFILE
        lim = _run(["sh", "-c", "ulimit -n"])
        if lim and not lim.startswith("<"):
            evidence.append(f"[openEuler 文件句柄上限] 当前 shell ulimit -n = {lim.strip()}")
        evidence.append("[openEuler 句柄建议] limits.conf 对 systemd 服务无效，需同时设置单元文件的 LimitNOFILE")


def _probe_missing_command(
    cmd_name: str,
    stderr: str,
    evidence: List[str],
    dnf_budget: Optional[List[int]] = None,
) -> None:
    which_path = shutil.which(cmd_name)
    if not which_path:
        which_out = _run(["sh", "-c", f"command -v {shlex.quote(cmd_name)}"])
        if which_out and not which_out.startswith("<") and which_out.strip():
            which_path = which_out.strip().splitlines()[0]
    if which_path:
        evidence.append(f"[openEuler 命令定位] {cmd_name} 实际存在：{which_path}")
        return
    evidence.append(f"[openEuler 命令定位] 系统中不存在可执行文件 {cmd_name}（execve 返回 -ENOENT，进程退出码 127）")
    if dnf_budget is not None:
        if dnf_budget[0] <= 0:
            return
        dnf_budget[0] -= 1
    dnf_out = _run(
        [
            "dnf",
            "provides",
            "-C",
            "--setopt=timeout=5",
            "--setopt=retries=1",
            "--setopt=ip_resolve=4",
            f"*/{cmd_name}",
        ],
        timeout=min(TIMEOUT_DNF, 6.0),
    )
    rpm_lines = [
        ln.strip()
        for ln in (dnf_out or "").splitlines()
        if " : " in ln and not ln.lower().startswith(("上次", "last", "错误", "error"))
    ]
    if rpm_lines:
        evidence.append(f"[DNF 软件源查询] {cmd_name} 归属软件包：{_clip(rpm_lines[0], 200)}")


# ----------------------------------------------------------------------------
# RAG 检索
# ----------------------------------------------------------------------------
def _rule_boost(entry_id: str, ctx: Dict[str, Any]) -> int:
    """基于内核行为特征的规则加权，弥补纯关键字匹配的盲区。"""
    errnos = ctx["errnos"]
    syscalls = ctx["syscalls"]
    ports = ctx["ports"]
    signals = ctx["signals"]

    if entry_id == "kb_031":
        # 特权端口：bind + EACCES/EPERM + 端口 < 1024
        if "bind" in syscalls and any(e in (-13, -1) for e in errnos) and any(p < 1024 for p in ports):
            return 12
    if entry_id == "kb_036" and "SIGSEGV" in signals:
        return 12
    if entry_id == "kb_037" and "SIGABRT" in signals:
        return 12
    if entry_id == "kb_038" and "SIGILL" in signals:
        return 12
    if entry_id == "kb_039" and "SIGKILL" in signals:
        return 12
    if entry_id == "kb_040" and -28 in errnos:
        return 10
    if entry_id == "kb_041" and -24 in errnos:
        return 10
    if entry_id == "kb_033":
        # 执行脚本没权限：execve + EACCES
        if "execve" in syscalls and -13 in errnos:
            return 10
    if entry_id == "kb_044":
        if ctx.get("bad_interpreter"):
            return 10
    return 0


def _match_rag(kb: List[Dict[str, Any]], ctx: Dict[str, Any], top_k: int = 3) -> List[Dict[str, Any]]:
    targets_l = [t.lower() for t in ctx["targets"]]
    basenames = {_basename(t).lower() for t in ctx["targets"] if t}
    stderr_l = ctx["stderr"].lower()
    errnos = ctx["errnos"]

    # 上下文门控：这类条目的关键字是"通用报错短语"（如 Permission denied），
    # 只在对应的系统调用真的出现过时才允许命中，否则极易误匹配。
    #   kb_033 脚本缺 +x        -> 必须出现 execve
    #   kb_044 shebang 解释器失效 -> 必须出现 bad interpreter / shebang 线索
    gates = {
        "kb_033": lambda c: "execve" in c["syscalls"],
        "kb_044": lambda c: bool(c.get("bad_interpreter")),
    }

    scored: List[Tuple[int, Dict[str, Any]]] = []
    for entry in kb:
        kw = str(entry.get("keyword", "")).lower().strip()
        if not kw:
            continue
        eid = str(entry.get("id"))
        gate = gates.get(eid)
        if gate and not gate(ctx):
            continue

        score = 0
        hit = False

        # 1) 关键字直接命中目标路径 / 库名
        for t in targets_l:
            if kw in t:
                score += 8
                hit = True
                break
        if kw in basenames:
            score += 6
            hit = True
        # 2) 关键字出现在 stderr
        if kw in stderr_l:
            score += 5
            hit = True
        # 3) 端口号命中
        if kw.isdigit() and int(kw) in ctx["ports"]:
            score += 10
            hit = True
        # 4) 信号名命中
        if kw.upper() in ctx["signals"]:
            score += 9
            hit = True
        # 5) 错误码一致性
        if entry.get("errno_code") in errnos:
            score += 3
        # 6) 与"致命事件"错误码一致：进程退出前的最后一个事件才是真正死因。
        #    没有这条时，Python 解释器启动阶段成片的 -ENOENT 噪音会和真实故障同分，
        #    再按 JSON 顺序排序就会把不相干条目顶到首位。
        if ctx.get("last_errno") is not None and entry.get("errno_code") == ctx.get("last_errno"):
            score += 5

        score += _rule_boost(str(entry.get("id")), ctx)

        # 过滤：关键字没命中时，只允许由规则加权挑出来的条目；
        # 通用 ENOENT(-2) 极易误命中，必须有关键字支撑。
        if not hit and score < 9:
            continue
        if entry.get("errno_code") == -2 and not hit and score < 12:
            continue
        if score <= 0:
            continue
        scored.append((score, entry))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [e for _, e in scored[:top_k]]


# ----------------------------------------------------------------------------
# 对外主入口
# ----------------------------------------------------------------------------
def probe_openeuler_context(trace_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    结合 eBPF 抓到的异常事件，动态探测 openEuler 真实环境状态，并做本地 RAG 检索。
    对任意陌生程序都适用：见招拆招，不依赖任何写死的故障编号。
    """
    _CMD_CACHE.clear()

    trace_result = trace_result or {}
    events = _iter_events(trace_result)
    stderr = str(trace_result.get("stderr") or "")
    stdout_text = str(trace_result.get("stdout") or "")

    evidence: List[str] = []
    ctx: Dict[str, Any] = {
        "targets": [],
        "errnos": set(),
        "syscalls": set(),
        "ports": set(),
        "signals": set(),
        "stderr": stderr,
        "last_errno": None,
        "bad_interpreter": ("bad interpreter" in stderr.lower()) or ("no such file or directory" in stderr.lower() and "#!/" in stderr),
    }

    handled: set = set()
    dnf_budget = [MAX_DNF_PROVIDES_PER_PROBE]
    missing_file_probes = 0
    stderr_low = stderr.lower()

    for ev in events:
        syscall = str(ev.get("syscall") or "").strip()
        target = str(ev.get("target") or "").strip()
        try:
            code = int(ev.get("errno_code"))
        except (TypeError, ValueError):
            code = 0

        # ---- 噪音预筛（必须在写入 ctx 之前）----
        # 两类事件不是故障，而是我们自己造成的探测痕迹：
        #   1. 追踪器把 /tmp/euler_doctor_sandbox/ 注入 LD_LIBRARY_PATH，
        #      目标进程每查一次动态库都会先在那里失败一次；
        #   2. Python 包导入时成片探测 __init__.py，返回 -ENOENT 属正常。
        # 必须在入口跳过，而不是等到下面的文件系统分支再 continue：
        # 事件按时间顺序遍历，last_errno 取"最后一个"，
        # 序列末尾如果恰是噪音，就会把 last_errno 污染成 -2，
        # 进而影响 RAG 第 6 条致命事件加权（把"缺库/权限"错判成"文件不存在"）。
        # 只对文件系统类调用生效，signal / bind / connect / execve 一律不受影响。
        if (
            syscall in FS_SYSCALLS
            and target
            and (target.startswith(SANDBOX_LIB_PREFIX) or target.endswith(IGNORED_SUFFIXES))
        ):
            continue

        ctx["syscalls"].add(syscall)
        ctx["errnos"].add(code)
        ctx["last_errno"] = code  # 事件按时间顺序遍历，最后一个即"致命事件"的错误码
        if target:
            ctx["targets"].append(target)

        # ---- 崩溃信号 ----
        if syscall == "signal":
            sig_name = str((ev.get("extra") or {}).get("signal") or "").upper()
            if not sig_name and code in SIGNAL_NAMES:
                sig_name = SIGNAL_NAMES[code]
            if not sig_name:
                m = re.match(r"(SIG[A-Z]+)", target.upper())
                sig_name = m.group(1) if m else ""
            if sig_name:
                ctx["signals"].add(sig_name)
                if ("signal", sig_name) not in handled:
                    handled.add(("signal", sig_name))
                    _probe_signal(sig_name, evidence)
            continue

        # ---- 端口相关（bind 占用 / 特权端口 / connect 被拒）----
        if syscall in ("bind", "connect"):
            port = _event_port(ev)
            if not port:
                port = _stderr_port(stderr)
            if port:
                ctx["ports"].add(port)
            if code == -13 or code == -1:
                if port and port < 1024 and ("priv", port) not in handled:
                    handled.add(("priv", port))
                    _probe_privileged_port(port, evidence)
                    _probe_permission(target, evidence)
                elif ("perm", target) not in handled:
                    handled.add(("perm", target))
                    _probe_permission(target, evidence)
            elif port and ("port", port, code) not in handled:
                handled.add(("port", port, code))
                _probe_port(port, evidence)
            continue

        # ---- 文件系统类 ----
        if syscall in FS_SYSCALLS:
            # 过滤我们自己注入的沙箱搜索路径，以及 Python 包导入的正常探测失败，
            # 否则这类噪音会盖过真正的故障事件（Case 5 曾被 libtinfo.so.6 抢走主因）
            if target.startswith(SANDBOX_LIB_PREFIX) or target.endswith(IGNORED_SUFFIXES):
                continue
            if code == -2 and ".so" in target:
                lib_name = _basename(target)
                if ("lib", lib_name) not in handled:
                    handled.add(("lib", lib_name))
                    if (
                        dnf_budget[0] <= 1
                        and lib_name.lower() not in stderr_low
                        and not lib_name.endswith("_dri.so")
                    ):
                        _probe_missing_lib(lib_name, evidence, dnf_budget=[0])
                    else:
                        _probe_missing_lib(lib_name, evidence, dnf_budget=dnf_budget)
            elif code == -2:
                if ("missing", target) not in handled:
                    handled.add(("missing", target))
                    if missing_file_probes < MAX_MISSING_FILES_PER_PROBE:
                        missing_file_probes += 1
                        evidence.append(
                            f"[openEuler 文件缺失取证] 内核 openat/newfstatat 访问 {target} 返回 -ENOENT，目标确实不存在"
                        )
                        parent = os.path.dirname(target) or "/"
                        ls_parent = _run(["ls", "-ld", parent])
                        if ls_parent and not ls_parent.startswith("<"):
                            evidence.append(f"[openEuler 目录存在性判定] 父目录 {parent}：{_clip(ls_parent, 180)}")
            elif code in (-13, -1) and ("perm", target) not in handled:
                handled.add(("perm", target))
                _probe_permission(target, evidence)
            elif code in (-28, -24) and ("res", code) not in handled:
                handled.add(("res", code))
                _probe_resource(code, target, evidence)
            continue

        # ---- 缺命令 / shebang 失效 ----
        if syscall == "execve" and code == -2:
            cmd_name = _basename(target) or "?"
            if ("cmd", cmd_name) not in handled:
                handled.add(("cmd", cmd_name))
                _probe_missing_command(cmd_name, stderr, evidence, dnf_budget=dnf_budget)
            continue

        # ---- 其它错误码兜底 ----
        if code in (-28, -24) and ("res", code) not in handled:
            handled.add(("res", code))
            _probe_resource(code, target, evidence)
        elif code in (-13, -1) and target and ("perm", target) not in handled:
            handled.add(("perm", target))
            _probe_permission(target, evidence)

    # 网络类事件但 eBPF 没带端口：常见于非阻塞 connect（内核返回 -EINPROGRESS 被过滤，
    # 真正的 ECONNREFUSED 是程序从 getsockopt(SO_ERROR) 读到的）。
    # 此时从目标程序自身的 stdout 里还原连接目标，避免整个网络故障被误判成缺库。
    if not ctx["ports"] and (
        (ctx["syscalls"] & {"bind", "connect"})
        or "connection refused" in stderr.lower()
        or "address already in use" in stderr.lower()
    ):
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})", stdout_text or "")
        if m:
            recovered = int(m.group(2))
            ctx["ports"].add(recovered)
            evidence.append(
                f"[openEuler 目标端口还原] eBPF 事件未携带端口（疑似非阻塞 connect 走了 -EINPROGRESS），"
                f"从目标程序输出还原连接目标 {m.group(1)}:{recovered}"
            )
            _probe_port(recovered, evidence)

    # 内核事件可能被降级模式过滤掉，用 stderr 做一次补充判定
    if not events and stderr:
        low = stderr.lower()
        if ("cannot open shared object file" in low) or (".so" in low and "no such file" in low):
            m = re.search(r"([\w.+-]+\.so(?:\.\d+)*)", stderr)
            if m:
                ctx["targets"].append(m.group(1))
                ctx["errnos"].add(-2)
                _probe_missing_lib(m.group(1), evidence)
        elif "no such file or directory" in low or "cannot access" in low or "cannot find" in low:
            # 通用缺失路径：ls: cannot access '/x': No such file / open() "/x" failed
            m = (re.search(r"['\"](/[^'\"]+)['\"]", stderr)
                 or re.search(r"((?:/[^\s:'\"]+)+)", stderr))
            if m:
                missing = m.group(1)
                ctx["targets"].append(missing)
                ctx["errnos"].add(-2)
                evidence.append(
                    f"[openEuler 文件缺失取证] stderr 指明目标路径 {missing} 不存在（-ENOENT），"
                    "内核 openat/newfstatat 已在该路径上失败"
                )
                parent = os.path.dirname(missing.rstrip("/")) or "/"
                ls_parent = _run(["ls", "-ld", parent])
                if ls_parent and not ls_parent.startswith("<"):
                    evidence.append(f"[openEuler 目录存在性判定] 父目录 {parent}：{_clip(ls_parent, 180)}")
                else:
                    evidence.append(
                        f"[openEuler 目录存在性判定] 父目录 {parent} 也不存在，说明是整条路径层级缺失，而非单个文件被删"
                    )
        if "address already in use" in low or "errno 98" in low:
            port = _stderr_port(stderr)
            if port:
                ctx["ports"].add(port)
                ctx["errnos"].add(-98)
                _probe_port(port, evidence)
        if "permission denied" in low or "errno 13" in low:
            m = re.search(r"['\"](/[^'\"]+)['\"]", stderr)
            target = m.group(1) if m else ""
            ctx["errnos"].add(-13)
            if target:
                ctx["targets"].append(target)
            _probe_permission(target, evidence)
        if "connection refused" in low or "errno 111" in low:
            port = _stderr_port(stderr)
            ctx["errnos"].add(-111)
            if port:
                ctx["ports"].add(port)
                _probe_port(port, evidence)

    # 图形 / Mesa DRI / AppImage FUSE 环境补充取证（仅在命中相关错误特征时触发）
    _probe_graphics_context(events, stderr, evidence)

    # 系统基础信息（无论有没有事件都给，前端要展示）
    os_pretty = _read_os_release()
    if not os_pretty:
        os_pretty = "openEuler LTS (未能读取 /etc/os-release)"
    kernel_arch = f"{platform.system()} {platform.release()} ({platform.machine()})"

    if not evidence:
        evidence.append(
            "[openEuler 环境探针] 未在 eBPF 事件流中发现失败的系统调用，目标进程可能正常退出，或追踪处于降级模式"
        )

    # 去重并按出现顺序裁剪
    seen = set()
    ordered: List[str] = []
    for item in evidence:
        if item in seen:
            continue
        seen.add(item)
        ordered.append(item)
    ordered = ordered[:MAX_EVIDENCE]

    kb = _load_kb()
    rag_matches = _match_rag(kb, ctx) if kb else []
    if not kb:
        ordered.append("[openEuler RAG 提示] 未读取到 knowledge_base.json，本地知识库检索已跳过")

    return {
        "os_pretty_name": os_pretty,
        "kernel_arch": kernel_arch,
        "system_evidence": ordered,
        "rag_matches": rag_matches,
    }


if __name__ == "__main__":
    # 便于单文件调试：喂一段模拟事件看探针输出
    demo = {
        "cmd": "demo",
        "pid": 1234,
        "exit_code": 1,
        "stderr": "OSError: libffi.so.7: cannot open shared object file",
        "kernel_events": [
            {
                "timestamp": 0.16, "pid": 1234, "comm": "python3", "syscall": "openat",
                "target": "/lib64/libffi.so.7", "errno_code": -2,
                "errno_str": "-ENOENT (-2)", "extra": {},
            }
        ],
    }
    print(json.dumps(probe_openeuler_context(demo), ensure_ascii=False, indent=2))

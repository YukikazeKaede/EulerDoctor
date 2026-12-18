#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - 受控高权限修复执行器、X11 活体画面黑屏检测器与深度二进制/环境取证器

安全边界（绝不导致系统崩溃/失联/数据毁损）：
  1. validate_safe_command(): 严格拦截关机/重启/内核卸载/分区格式化/根目录删除/
     系统关键配置篡改/核心系统包卸载/关键系统进程强杀/远程脚本管道执行；
  2. execute_privileged_commands(): 以 root 或桌面用户执行通过校验的修复指令，
     并写入 /tmp/euler_doctor_sandbox/tx_<tx_id>.json 事务快照，支持回滚审计；
  3. inspect_x11_window_visual(): 通过短生命子进程调用 libX11.so.6 采样窗口像素，
     客观判定 GUI 窗口是否仍为纯黑/空白（即使 stderr 无报错）；
  4. deep_inspect_app(): 提取 AppImage/ELF 框架类型、缺失 ldd 依赖、冲突自带库、
     openEuler Mesa/Keyring/EPOL/GLX 状态。
"""
from __future__ import annotations

import concurrent.futures
import glob
import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from edoctor import healer_sandbox

SANDBOX_APPS_DIR = os.path.join(healer_sandbox.SANDBOX_DIR, "apps")
SANDBOX_INSPECT_DIR = os.path.join(healer_sandbox.SANDBOX_DIR, "inspect")

_PROTECTED_PATH_PREFIXES = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/fstab",
    "/etc/ssh",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
)

_CRITICAL_REMOVE_PKGS = {
    "glibc",
    "glibc-common",
    "systemd",
    "systemd-libs",
    "kernel",
    "kernel-core",
    "bash",
    "rpm",
    "dnf",
    "openssh",
    "openssh-server",
    "python3",
    "sudo",
    "xorg-x11-server-xorg",
    "dbus",
    "dbus-daemon",
}

_CRITICAL_PROCESS_NAMES = {
    "systemd",
    "init",
    "sshd",
    "networkmanager",
    "firewalld",
    "dbus-daemon",
    "xorg",
    "xwayland",
    "gdm",
    "lightdm",
    "gnome-shell",
    "plasmashell",
    "edoctor",
}

_DANGEROUS_RM_ROOTS = {
    "/",
    "/*",
    "/usr",
    "/usr/*",
    "/etc",
    "/etc/*",
    "/var",
    "/var/*",
    "/lib",
    "/lib/*",
    "/lib64",
    "/lib64/*",
    "/bin",
    "/bin/*",
    "/sbin",
    "/sbin/*",
    "/boot",
    "/boot/*",
    "/home",
    "/home/*",
    "/root",
    "/root/*",
    "/opt",
    "/opt/*",
}

_RPM_CHECK_LIST = (
    "mesa-dri-drivers",
    "mesa-libGL",
    "mesa-libEGL",
    "libglvnd-egl",
    "libglvnd-gles",
    "libepoxy",
    "gnome-keyring",
    "libsecret",
    "libsodium",
    "sqlite-libs",
    "libappindicator-gtk3",
    "fuse",
    "dbus-x11",
    "xdg-desktop-portal-gtk",
)

_RPM_ELECTRON_LIST = (
    "nss",
    "nspr",
    "atk",
    "at-spi2-atk",
    "cups-libs",
    "libdrm",
    "mesa-libgbm",
    "alsa-lib",
    "libXcomposite",
    "libXdamage",
    "libXrandr",
    "libxkbcommon",
)

_RPM_QT_LIST = (
    "xcb-util-cursor",
    "xcb-util-wm",
    "xcb-util-image",
    "xcb-util-keysyms",
    "xcb-util-renderutil",
    "libxkbcommon-x11",
    "fontconfig",
)

_RPM_WEBKIT_LIST = (
    "webkit2gtk3",
    "libsecret",
)

_RPM_SCRIPT_LIST = (
    "python3-pip",
)

_EPOL_PACKAGES = {
    "gnome-keyring",
    "xcb-util-cursor",
    "libappindicator-gtk3",
    "xdg-desktop-portal-gtk",
    "fuse3",
    "webkit2gtk3",
    "mesa-vulkan-drivers",
}

_STATIC_INSPECT_CACHE: Dict[Tuple[str, float, int], Dict[str, Any]] = {}


def clear_inspect_cache() -> None:
    """清空静态二进制/脚本体检缓存（用于测试或重装应用后刷新）。"""
    _STATIC_INSPECT_CACHE.clear()

_CONFLICT_LIB_BASES = (
    "libstdc++.so.6",
    "libgcc_s.so.1",
    "libGL",
    "libEGL",
    "libdrm",
    "libepoxy",
)


def validate_safe_command(cmd: str) -> Tuple[bool, str]:
    """
    高权限命令安全防火墙：放行各类修复/诊断指令，严厉拦截任何会导致系统崩溃、
    破坏磁盘/关键系统文件或造成 SSH/桌面失联的高危命令。
    """
    raw = (cmd or "").strip()
    if not raw:
        return False, "命令为空"
    if len(raw) > 2000:
        return False, "命令过长（超过 2000 字符）"
    if "\n" in raw or "\r" in raw:
        return False, "命令禁止包含换行符"

    low = raw.lower()

    # 1. Fork 炸弹、远程脚本直接管道执行、eval
    if ":(){" in raw.replace(" ", "") or ":(){" in low:
        return False, "拦截疑似 Fork 炸弹"
    if re.search(r"\b(curl|wget)\b[^|]*\|\s*(ba|z|da)?sh\b", low):
        return False, "拦截远程下载并管道执行脚本 (curl|sh)"
    if re.search(r"(^|[;&|]\s*)eval\b", low):
        return False, "拦截 eval 动态执行"

    # 2. 电源、重启、内核模块与系统运行级别切换
    if re.search(r"(^|[;&|\s])(reboot|shutdown|poweroff|halt|kexec)\b", low):
        return False, "拦截系统关机/重启指令"
    if re.search(r"\b(telinit|init)\s+[06]\b", low):
        return False, "拦截运行级别切换 (init 0/6)"
    if "/proc/sysrq-trigger" in low:
        return False, "拦截 sysrq 内核触发"
    if re.search(r"\b(rmmod|modprobe\s+-r)\b", low):
        return False, "拦截卸载内核模块 (rmmod/modprobe -r)"
    if re.search(r"\bsystemctl\s+(isolate|reboot|poweroff|halt|kexec|emergency|rescue)\b", low):
        return False, "拦截高危 systemctl 系统状态切换"

    # 3. 磁盘格式化、分区与底层块设备覆写
    if re.search(r"\b(mkfs(\.\w+)?|fdisk|parted|gdisk|wipefs|shred)\b", low):
        return False, "拦截磁盘分区/格式化/擦除指令"
    if re.search(r"\bdd\b.*\bof\s*=\s*/(dev|boot)/", low):
        return False, "拦截向块设备或 /boot 写入的 dd 指令"
    if re.search(r">\s*/(dev/(sd|nvme|vd|hd|loop|mapper)|boot/)", low):
        return False, "拦截向块设备或 /boot 重定向写入"

    # 4. 受保护系统路径禁止修改/覆写/授权（放行无害 >/dev/null 或 2>/dev/null 丢弃输出重定向）
    low_no_devnull = re.sub(r"(?:[0-9]*>>?|&>>?)\s*/dev/null\b", "", low)
    for prot in _PROTECTED_PATH_PREFIXES:
        if prot in low_no_devnull:
            # 允许读取诊断（如 ls /proc/<pid> 或读取 /etc/fstab），禁止写入/修改权限/删除
            if re.search(rf"\b(rm|mv|cp|chmod|chown|sed\s+-i|tee|truncate)\b.*{re.escape(prot)}", low_no_devnull) or re.search(
                rf">{1,2}\s*{re.escape(prot)}", low_no_devnull
            ):
                return False, f"拦截修改受保护系统路径: {prot}"
    if re.search(
        r"\b(chmod|chown)\b[^\n]*\s+(-[a-z]*r[a-z]*|--recursive)\b[^\n]*\s+/(usr|etc|var|lib|lib64|bin|sbin|boot|home|root)?/?(\s|$)",
        low,
    ):
        return False, "拦截对系统顶层目录执行递归 chmod/chown -R"

    # 5. rm 严格限制：仅允许清理 /tmp/euler_doctor_* 或用户缓存/本地应用数据目录
    raw_rm_clean = re.sub(r"(?:[0-9]*>>?|&>>?)\s*/dev/null\b|\b[0-9]*>&[0-9]+\b", "", raw)
    for m in re.finditer(r"(?:^|[;&|]\s*)rm\b([^;&|]*)", raw_rm_clean):
        seg = m.group(1)
        try:
            toks = shlex.split(seg)
        except ValueError:
            return False, "拦截无法安全解析的 rm 参数"
        targets = [t for t in toks if t and not t.startswith("-")]
        if not targets:
            return False, "拦截无目标参数的 rm"
        for tgt in targets:
            norm = tgt.rstrip("/") or "/"
            if norm in _DANGEROUS_RM_ROOTS:
                return False, f"拦截删除系统关键目录: {tgt}"
            is_sandbox_tmp = norm.startswith("/tmp/euler_doctor_")
            is_user_cache = bool(
                re.match(r"^/home/[^/]+/\.(cache|local/share|config)/[^/]+", norm)
            )
            if not (is_sandbox_tmp or is_user_cache):
                return False, f"rm 仅允许清理沙箱临时目录 (/tmp/euler_doctor_*) 或应用缓存目录，已拦截: {tgt}"

    # 6. 禁止卸载核心系统包
    if re.search(r"\b(dnf|yum)\s+(remove|erase|autoremove)\b", low) or re.search(r"\brpm\s+-e\b", low):
        for pkg in _CRITICAL_REMOVE_PKGS:
            if re.search(rf"(?<![a-zA-Z0-9_-]){re.escape(pkg)}(?![a-zA-Z0-9_-])", low):
                return False, f"拦截卸载核心系统软件包: {pkg}"

    # 7. 禁止强杀关键系统进程或 EulerDoctor 自身
    if re.search(r"\b(kill|pkill|killall)\b", low):
        if re.search(r"\bkill\b[^\n]*\s(-?1|0)\b", low):
            return False, "拦截 kill 1 / -1 广播信号"
        for cname in _CRITICAL_PROCESS_NAMES:
            if re.search(rf"\b{re.escape(cname)}\b", low):
                return False, f"拦截终止关键系统进程: {cname}"

    return True, "ok"


_PIP_BREAK_SYS_CACHE: Optional[bool] = None


def _pip_supports_break_system_packages() -> bool:
    global _PIP_BREAK_SYS_CACHE
    if _PIP_BREAK_SYS_CACHE is not None:
        return _PIP_BREAK_SYS_CACHE
    if os.name != "posix" or not shutil.which("python3"):
        _PIP_BREAK_SYS_CACHE = False
        return False
    out = _quick_cmd(["python3", "-m", "pip", "install", "--help"], timeout=3.0)
    _PIP_BREAK_SYS_CACHE = "--break-system-packages" in out
    return _PIP_BREAK_SYS_CACHE


def _normalize_privileged_cmd(cmd: str, run_as: str) -> Tuple[str, str]:
    """
    自动加固高权限命令：
      1) dnf/yum install 自动补充 -y、--setopt=strict=0、--skip-broken、IPv4 与 15s 超时防卡死；
      2) dnf/yum provides/config-manager/makecache 补充 IPv4 与 15s 超时防卡死；
      3) pip/pip3/python3 -m pip install 自动补充超时、重试与清华 PyPI 镜像；
      4) npm install/ci 自动补充 npmmirror 国内镜像与超时重试；
      5) curl/wget 自动补充连接与传输超时防无限悬挂；
      6) gnome-keyring-daemon / dbus-update-activation-environment / systemctl --user 强制以桌面用户身份执行。
    """
    norm_cmd = cmd.strip()
    norm_user = run_as
    low = norm_cmd.lower()

    if re.search(r"\b(gnome-keyring-daemon|dbus-update-activation-environment|systemctl\s+--user)\b", low):
        norm_user = "user"

    if re.search(r"\b(dnf|yum)\s+install\b", low):
        flags = []
        if not re.search(r"(?:^|\s)(-y|--assumeyes)(?:\s|$)", low):
            flags.append("-y")
        if "--setopt=strict=0" not in low:
            flags.append("--setopt=strict=0")
        if "--skip-broken" not in low:
            flags.append("--skip-broken")
        if "--setopt=timeout=" not in low:
            flags.append("--setopt=timeout=15")
        if "--setopt=retries=" not in low:
            flags.append("--setopt=retries=2")
        if "--setopt=ip_resolve=" not in low:
            flags.append("--setopt=ip_resolve=4")
        if "--setopt=minrate=" not in low:
            flags.append("--setopt=minrate=4096")
        if "--setopt=metadata_expire=" not in low:
            flags.append("--setopt=metadata_expire=never")
        if "optional_metadata_types" not in low:
            flags.append("--setopt=optional_metadata_types=")
        if "--disablerepo" not in low:
            flags.append("--disablerepo=*debuginfo*,*source*")
        if flags:
            flag_str = " ".join(flags)
            norm_cmd = re.sub(
                r"\b(dnf|yum)\s+install\b",
                lambda m: f"{m.group(1)} install {flag_str}",
                norm_cmd,
                count=1,
            )
    elif re.search(r"\b(dnf|yum)\s+(provides|config-manager|makecache)\b", low):
        if "--setopt=timeout=" not in low:
            norm_cmd = re.sub(
                r"\b(dnf|yum)\s+(provides|config-manager|makecache)\b",
                lambda m: f"{m.group(1)} {m.group(2)} --setopt=timeout=15 --setopt=retries=2 --setopt=ip_resolve=4",
                norm_cmd,
                count=1,
            )

    low = norm_cmd.lower()
    if re.search(r"\b(pip3?|python3?\s+-m\s+pip)\s+install\b", low):
        pip_flags = []
        if "--no-input" not in low:
            pip_flags.append("--no-input")
        if "--default-timeout" not in low and "--timeout" not in low:
            pip_flags.append("--default-timeout=15")
        if "--retries" not in low:
            pip_flags.append("--retries 2")
        if not re.search(r"(?:^|\s)(-i|--index-url)\b", low):
            pip_flags.append("-i https://pypi.tuna.tsinghua.edu.cn/simple --trusted-host pypi.tuna.tsinghua.edu.cn")
        if "--break-system-packages" not in low and _pip_supports_break_system_packages():
            pip_flags.append("--break-system-packages")
        if pip_flags:
            pip_str = " ".join(pip_flags)
            norm_cmd = re.sub(
                r"\b(pip3?|python3?\s+-m\s+pip)\s+install\b",
                lambda m: f"{m.group(1)} install {pip_str}",
                norm_cmd,
                count=1,
            )

    low = norm_cmd.lower()
    if re.search(r"\bnpm\s+(install|i|ci)\b", low) and "--registry" not in low:
        norm_cmd = re.sub(
            r"\bnpm\s+(install|i|ci)\b",
            lambda m: f"npm {m.group(1)} --registry=https://registry.npmmirror.com --fetch-timeout=15000 --fetch-retries=2",
            norm_cmd,
            count=1,
        )

    low = norm_cmd.lower()
    if re.search(r"\bcurl\b", low) and "--connect-timeout" not in low and "--max-time" not in low and not re.search(r"(?:^|\s)-m(?:\s|\d|$)", low):
        norm_cmd = re.sub(
            r"\bcurl\b",
            "curl --connect-timeout 15 --max-time 60",
            norm_cmd,
            count=1,
        )

    low = norm_cmd.lower()
    if re.search(r"\bwget\b", low) and "--timeout" not in low and not re.search(r"(?:^|\s)-T(?:\s|\d|$)", low):
        norm_cmd = re.sub(
            r"\bwget\b",
            "wget --timeout=15 --tries=2",
            norm_cmd,
            count=1,
        )

    return norm_cmd, norm_user


def _has_epol_repo_file() -> bool:
    if os.name != "posix" or not os.path.isdir("/etc/yum.repos.d"):
        return False
    for path in glob.glob("/etc/yum.repos.d/*.repo"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                if re.search(r"(?m)^\s*\[EPOL\]\s*$", f.read()):
                    return True
        except OSError:
            continue
    return False


def _prune_installed_dnf_packages(cmd: str) -> Tuple[str, bool]:
    """
    剔除 dnf/yum install 中本机已经通过 rpm 安装的包，避免顺带升级系统无关包导致超时。
    返回 (裁剪后的命令, 是否已全部安装可跳过)。
    """
    if os.name != "posix" or not shutil.which("rpm"):
        return cmd, False
    if any(ch in cmd for ch in ("&&", "||", ";", "|", "$", "`", ">", "<")):
        return cmd, False
    try:
        toks = shlex.split(cmd)
    except ValueError:
        return cmd, False
    if "install" not in toks:
        return cmd, False

    inst_idx = toks.index("install")
    prefix = toks[: inst_idx + 1]
    rest = toks[inst_idx + 1 :]
    opts: List[str] = []
    pkgs: List[str] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok.startswith("-"):
            opts.append(tok)
            if tok in ("--enablerepo", "--disablerepo", "--setopt", "-c") and i + 1 < len(rest):
                i += 1
                opts.append(rest[i])
        elif re.fullmatch(r"[A-Za-z0-9_.+-]+", tok):
            pkgs.append(tok)
        else:
            return cmd, False
        i += 1

    if not pkgs:
        return cmd, False

    batch_out = _quick_cmd(["rpm", "-q", "--qf", "%{NAME}\n", *pkgs], timeout=3.0)
    installed_set = {
        ln.strip()
        for ln in batch_out.splitlines()
        if ln.strip() and "not installed" not in ln.lower() and "未安装" not in ln
    }
    missing_pkgs = [p for p in pkgs if p not in installed_set]
    if not missing_pkgs:
        return "", True

    if any(p in _EPOL_PACKAGES for p in missing_pkgs) and "--enablerepo=" not in cmd.lower() and _has_epol_repo_file():
        opts.append("--enablerepo=EPOL")

    new_toks = [*prefix, *opts, *missing_pkgs]
    return " ".join(shlex.quote(t) for t in new_toks), False


_OPENEULER_MIRROR_BASES = (
    "https://mirrors.aliyun.com/openeuler",
    "https://mirrors.huaweicloud.com/openeuler",
    "https://mirrors.tuna.tsinghua.edu.cn/openeuler",
    "https://mirrors.ustc.edu.cn/openeuler",
    "https://mirrors.nju.edu.cn/openeuler",
    "https://repo.openeuler.openatom.cn/openeuler",
)
_CACHED_FAST_MIRROR: Optional[str] = None
_CACHED_FAST_MIRRORS: Optional[List[str]] = None


def _detect_openeuler_repo_ver() -> str:
    if os.name != "posix":
        return ""
    for path in glob.glob("/etc/yum.repos.d/*.repo"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                m = re.search(r"(openEuler-[0-9.]+-LTS(?:-SP\d+)?)", f.read())
                if m:
                    return m.group(1)
        except OSError:
            continue
    return ""


def _probe_head_ok(url: str, timeout: float = 2.5) -> bool:
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= int(getattr(resp, "status", 200)) < 400
    except Exception:
        return False


def _detect_reachable_openeuler_mirrors(repo_ver: str) -> List[str]:
    global _CACHED_FAST_MIRROR, _CACHED_FAST_MIRRORS
    if _CACHED_FAST_MIRRORS is not None:
        return list(_CACHED_FAST_MIRRORS)
    if not repo_ver:
        return []
    arch = platform.machine() or "x86_64"
    # 若默认官方源可秒通则无需切换
    if _probe_head_ok(f"https://repo.openeuler.org/{repo_ver}/EPOL/main/{arch}/repodata/repomd.xml", timeout=1.8):
        _CACHED_FAST_MIRRORS = []
        return []

    def _check_base(base: str) -> str:
        url = f"{base}/{repo_ver}/EPOL/main/{arch}/repodata/repomd.xml"
        return base if _probe_head_ok(url, timeout=3.5) else ""

    hits: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(_OPENEULER_MIRROR_BASES)) as pool:
        futures = [pool.submit(_check_base, b) for b in _OPENEULER_MIRROR_BASES]
        try:
            for fut in concurrent.futures.as_completed(futures, timeout=4.0):
                try:
                    hit = fut.result()
                    if hit and hit not in hits:
                        hits.append(hit)
                except Exception:
                    continue
        except Exception:
            pass
    _CACHED_FAST_MIRRORS = hits
    if hits and not _CACHED_FAST_MIRROR:
        _CACHED_FAST_MIRROR = hits[0]
    return list(hits)


def _detect_fast_openeuler_mirror(repo_ver: str) -> str:
    global _CACHED_FAST_MIRROR
    if _CACHED_FAST_MIRROR:
        return _CACHED_FAST_MIRROR
    hits = _detect_reachable_openeuler_mirrors(repo_ver)
    return hits[0] if hits else ""


def _apply_openeuler_mirror_setopts(
    cmd: str,
    mirror_base: str,
    repo_ver: str,
    include_update: bool = False,
) -> str:
    if not mirror_base or not repo_ver or "baseurl=" in cmd.lower():
        return cmd
    arch = platform.machine() or "x86_64"
    parts = []
    if not include_update:
        parts.append("--disablerepo=update")
    parts.extend(
        [
            f"--setopt=OS.metalink= --setopt=OS.baseurl={mirror_base}/{repo_ver}/OS/{arch}/",
            f"--setopt=everything.metalink= --setopt=everything.baseurl={mirror_base}/{repo_ver}/everything/{arch}/",
            f"--setopt=EPOL.metalink= --setopt=EPOL.baseurl={mirror_base}/{repo_ver}/EPOL/main/{arch}/",
        ]
    )
    if include_update:
        parts.append(f"--setopt=update.metalink= --setopt=update.baseurl={mirror_base}/{repo_ver}/update/{arch}/")
    opts = " ".join(parts)
    return re.sub(
        r"\b(dnf|yum)\s+install\b",
        lambda m: f"{m.group(1)} install {opts}",
        cmd,
        count=1,
    )


def _stop_packagekit_if_running() -> None:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    if shutil.which("systemctl"):
        _quick_cmd(["systemctl", "stop", "packagekit", "dnf-makecache.service"], timeout=3.0)
    # 若后台 dnf makecache --timer 仍持有元数据锁并卡在死镜像上，安全终止它避免阻塞修复
    for lock_path in ("/var/cache/dnf/metadata_lock.pid", "/var/run/dnf.pid", "/run/dnf.pid"):
        if not os.path.isfile(lock_path):
            continue
        try:
            with open(lock_path, "r", encoding="utf-8", errors="replace") as f:
                raw_pid = f.read().strip()
            if not raw_pid.isdigit():
                continue
            pid = int(raw_pid)
            if pid <= 1 or pid == os.getpid():
                continue
            with open(f"/proc/{pid}/cmdline", "rb") as cf:
                cmdline = cf.read().replace(b"\x00", b" ").decode("utf-8", errors="replace").lower()
            if "dnf" in cmdline and "makecache" in cmdline:
                os.kill(pid, signal.SIGTERM)
                time.sleep(0.3)
                try:
                    os.kill(pid, 0)
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        except OSError:
            continue


def ensure_user_keyring_ready(desktop_ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    为桌面用户确定性初始化免密默认密钥环 (~/.local/share/keyrings/Default_keyring.keyring)
    并尝试在桌面用户会话下替换启动 gnome-keyring-daemon Secret Service。
    """
    if os.name != "posix":
        return {"ok": False, "installed": False, "daemon_active": False, "note": "non-posix"}

    ctx = desktop_ctx or {}
    home = (ctx.get("home") or "").strip()
    if not home:
        return {"ok": False, "installed": bool(shutil.which("gnome-keyring-daemon")), "daemon_active": False, "note": "no home"}

    uid = int(ctx.get("uid") or 0)
    gid = int(ctx.get("gid") or uid)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    kr_dir = os.path.join(home, ".local", "share", "keyrings")
    kr_file = os.path.join(kr_dir, "Default_keyring.keyring")
    default_ptr = os.path.join(kr_dir, "default")

    try:
        os.makedirs(kr_dir, exist_ok=True)
        os.chmod(kr_dir, 0o700)
        if is_root and uid > 0:
            for d in (os.path.join(home, ".local"), os.path.join(home, ".local", "share"), kr_dir):
                if os.path.isdir(d):
                    os.chown(d, uid, gid)

        if not os.path.isfile(kr_file) or os.path.getsize(kr_file) == 0:
            with open(kr_file, "w", encoding="utf-8", newline="\n") as f:
                f.write(
                    "[keyring]\n"
                    "display-name=Default keyring\n"
                    "ctime=1700000000\n"
                    "mtime=0\n"
                    "lock-on-idle=false\n"
                    "lock-after=false\n"
                )
        os.chmod(kr_file, 0o600)
        if is_root and uid > 0:
            os.chown(kr_file, uid, gid)

        with open(default_ptr, "w", encoding="utf-8", newline="\n") as f:
            f.write("Default_keyring")
        os.chmod(default_ptr, 0o600)
        if is_root and uid > 0:
            os.chown(default_ptr, uid, gid)
    except OSError as exc:
        return {
            "ok": False,
            "installed": bool(shutil.which("gnome-keyring-daemon")),
            "keyring_file": kr_file,
            "daemon_active": False,
            "note": f"写入默认密钥环失败: {exc}",
        }

    installed = bool(shutil.which("gnome-keyring-daemon"))
    if not installed:
        return {
            "ok": False,
            "installed": False,
            "keyring_file": kr_file,
            "daemon_active": False,
            "note": "未安装 gnome-keyring-daemon",
        }

    cmd = (
        "gnome-keyring-daemon --replace --daemonize --components=secrets >/dev/null 2>&1 || "
        "printf '\\n' | gnome-keyring-daemon --unlock --daemonize --components=secrets >/dev/null 2>&1 || true; "
        "command -v dbus-update-activation-environment >/dev/null 2>&1 && "
        "dbus-update-activation-environment --systemd DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS >/dev/null 2>&1 || true"
    )
    try:
        _run_subprocess_cmd(cmd, run_as="user", desktop_ctx=ctx, timeout_sec=15)
    except Exception:
        pass

    daemon_active = bool(
        shutil.which("pgrep") and _quick_cmd(["pgrep", "-f", "gnome-keyring-daemon"], timeout=2.0)
    )
    return {
        "ok": daemon_active,
        "installed": True,
        "keyring_file": kr_file,
        "daemon_active": daemon_active,
        "note": "免密默认密钥环已就绪并启动 Secret Service" if daemon_active else "密钥环文件已初始化，但守护进程未驻留",
    }


def _terminate_proc_group(proc: subprocess.Popen, grace_sec: float = 0.5) -> None:
    """优雅终止进程组，超时后强杀，避免遗留 dnf 子进程占用包管理锁。"""
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix" and hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.time() + max(0.05, grace_sec)
    while proc.poll() is None and time.time() < deadline:
        time.sleep(0.05)

    if proc.poll() is None:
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


def _run_subprocess_cmd(
    cmd: str,
    run_as: str,
    desktop_ctx: Dict[str, Any],
    timeout_sec: int,
) -> Tuple[int, str, str]:
    is_root = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
    user = (desktop_ctx.get("user") or "").strip()

    if run_as == "user" and is_root and user and user != "root" and shutil.which("runuser"):
        env_args = []
        dbus_addr = (desktop_ctx.get("dbus_address") or "").strip()
        xdg_rt = (desktop_ctx.get("xdg_runtime_dir") or "").strip()
        if not dbus_addr and xdg_rt and os.path.exists(os.path.join(xdg_rt, "bus")):
            dbus_addr = f"unix:path={os.path.join(xdg_rt, 'bus')}"
        for ek, val in (
            ("DISPLAY", desktop_ctx.get("display")),
            ("WAYLAND_DISPLAY", desktop_ctx.get("wayland_display")),
            ("XAUTHORITY", desktop_ctx.get("xauthority")),
            ("XDG_RUNTIME_DIR", xdg_rt),
            ("DBUS_SESSION_BUS_ADDRESS", dbus_addr),
        ):
            if val:
                env_args.append(f"{ek}={val}")
        argv = ["runuser", "-u", user, "--", "env", *env_args, "/bin/sh", "-c", cmd]
    elif os.name == "posix":
        argv = ["/bin/sh", "-c", cmd]
    else:
        argv = cmd

    # 使用 TemporaryFile 捕获输出而非 PIPE：daemonize 类后台守护进程即使继承 fd 也不会阻塞等待 EOF
    with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": out_f,
            "stderr": err_f,
            "shell": (os.name != "posix"),
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, **popen_kwargs)
        try:
            rc = proc.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            _terminate_proc_group(proc, grace_sec=0.5)
            raise

        out_f.seek(0)
        err_f.seek(0)
        out_str = out_f.read().decode("utf-8", errors="replace").strip()
        err_str = err_f.read().decode("utf-8", errors="replace").strip()
        return rc, out_str, err_str


def _record_safe_cmd_tx(
    tx_id: str,
    executed_steps: List[Dict[str, Any]],
    actions_taken: List[str],
    commands_req: List[Dict[str, Any]],
) -> None:
    if not executed_steps:
        return
    healer_sandbox._ensure_sandbox_dirs()
    clean_tx = re.sub(r"[^a-zA-Z0-9._-]", "_", tx_id.strip())
    tx_file = os.path.join(healer_sandbox.SANDBOX_DIR, f"tx_{clean_tx}.json")
    if os.path.exists(tx_file):
        try:
            with open(tx_file, "r", encoding="utf-8") as f:
                tx_record = json.load(f)
        except Exception:
            tx_record = {}
    else:
        tx_record = {}

    if not isinstance(tx_record, dict) or not tx_record:
        tx_record = {
            "tx_id": clean_tx,
            "status": "HEALED",
            "rolled_back": False,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "actions_requested": [],
            "actions_taken": [],
            "rollback_steps": [],
        }
    tx_record.setdefault("actions_requested", []).extend(commands_req)
    tx_record.setdefault("actions_taken", []).extend(actions_taken)
    tx_record.setdefault("rollback_steps", []).extend(executed_steps)

    with open(tx_file, "w", encoding="utf-8") as f:
        json.dump(tx_record, f, ensure_ascii=False, indent=2)


def execute_privileged_commands(
    commands: List[Dict[str, Any]],
    desktop_ctx: Optional[Dict[str, Any]] = None,
    tx_id: str = "",
    progress_cb: Optional[Any] = None,
    deadline_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """
    校验并执行通过安全防火墙的高权限修复指令，记录事务以便审计和回滚。
    """
    ctx = desktop_ctx or {}
    clean_tx = re.sub(r"[^a-zA-Z0-9._-]", "_", (tx_id or f"priv_{int(time.time() * 1000)}").strip())
    results: List[Dict[str, Any]] = []
    actions_taken: List[str] = []
    rollback_steps: List[Dict[str, Any]] = []
    blocked = 0
    succeeded = 0

    valid_items = [item for item in (commands or []) if isinstance(item, dict)]
    total_cmds = len(valid_items)
    pk_stopped = False
    for idx, item in enumerate(valid_items, 1):
        cmd = str(item.get("cmd") or "").strip()
        purpose = str(item.get("purpose") or cmd[:80]).strip()
        run_as = str(item.get("run_as") or "root").strip().lower()
        if run_as not in ("root", "user"):
            run_as = "root"
        rollback_cmd = str(item.get("rollback_cmd") or "").strip()

        ok, reason = validate_safe_command(cmd)
        if not ok:
            blocked += 1
            msg = f"[安全拦截] {purpose}: {reason}"
            actions_taken.append(msg)
            results.append({"cmd": cmd, "purpose": purpose, "status": "BLOCKED", "reason": reason})
            continue

        if rollback_cmd:
            rb_ok, rb_reason = validate_safe_command(rollback_cmd)
            if not rb_ok:
                rollback_cmd = ""

        cmd, run_as = _normalize_privileged_cmd(cmd, run_as)
        is_dnf_cmd = bool(re.search(r"\b(dnf|yum)\b", cmd.lower()))
        if re.search(r"\b(dnf|yum)\s+install\b", cmd.lower()):
            pruned_cmd, all_installed = _prune_installed_dnf_packages(cmd)
            if all_installed:
                succeeded += 1
                actions_taken.append(f"✔ [{run_as}] {purpose} (目标软件包均已安装，跳过 dnf)")
                results.append(
                    {
                        "cmd": cmd,
                        "purpose": purpose,
                        "run_as": run_as,
                        "status": "OK",
                        "returncode": 0,
                        "stdout_tail": "already installed",
                        "stderr_tail": "",
                    }
                )
                continue
            cmd = pruned_cmd
        base_cmd = cmd
        used_mirror = ""
        repo_ver = ""
        if is_dnf_cmd and not pk_stopped:
            _stop_packagekit_if_running()
            pk_stopped = True
        if os.name == "posix" and re.search(r"\b(dnf|yum)\s+install\b", cmd.lower()) and "baseurl=" not in cmd.lower():
            repo_ver = _detect_openeuler_repo_ver()
            if repo_ver:
                used_mirror = _detect_fast_openeuler_mirror(repo_ver)
                if used_mirror:
                    cmd = _apply_openeuler_mirror_setopts(cmd, used_mirror, repo_ver)

        timeout_sec = 180 if is_dnf_cmd else 25
        if deadline_ts is not None:
            remaining = deadline_ts - time.time()
            if remaining < 5:
                actions_taken.append(f"⚠ 达到总耗时预算上限，跳过剩余高权限命令: {purpose}")
                break
            timeout_sec = max(5, min(timeout_sec, int(remaining)))

        if callable(progress_cb):
            try:
                progress_cb(f"执行高权限命令 ({idx}/{total_cmds}): {purpose}")
            except Exception:
                pass

        try:
            rc, out, err = _run_subprocess_cmd(cmd, run_as=run_as, desktop_ctx=ctx, timeout_sec=timeout_sec)
            can_retry_dnf = (
                rc != 0
                and os.name == "posix"
                and bool(re.search(r"\b(dnf|yum)\s+install\b", base_cmd.lower()))
                and (deadline_ts is None or (deadline_ts - time.time()) >= 25)
            )
            if can_retry_dnf:
                err_blob = f"{out}\n{err}".lower()
                missing_match = any(
                    tok in err_blob for tok in ("no match", "unable to find", "nothing to do", "problem:")
                )
                retry_cmd = ""
                if missing_match and used_mirror and repo_ver and "--disablerepo=update" in cmd:
                    retry_cmd = _apply_openeuler_mirror_setopts(
                        base_cmd, used_mirror, repo_ver, include_update=True
                    )
                else:
                    if not repo_ver:
                        repo_ver = _detect_openeuler_repo_ver()
                    if repo_ver:
                        alt_mirrors = [
                            m for m in _detect_reachable_openeuler_mirrors(repo_ver) if m != used_mirror
                        ]
                        if alt_mirrors:
                            _stop_packagekit_if_running()
                            retry_cmd = _apply_openeuler_mirror_setopts(
                                base_cmd, alt_mirrors[0], repo_ver, include_update=False
                            )
                if retry_cmd and retry_cmd != cmd:
                    retry_timeout = timeout_sec
                    if deadline_ts is not None:
                        retry_timeout = max(5, min(timeout_sec, int(deadline_ts - time.time())))
                    try:
                        rc, out, err = _run_subprocess_cmd(
                            retry_cmd, run_as=run_as, desktop_ctx=ctx, timeout_sec=retry_timeout
                        )
                        cmd = retry_cmd
                    except Exception:
                        pass

            step_ok = rc == 0
            if step_ok:
                succeeded += 1
            actions_taken.append(
                f"{'✔' if step_ok else '⚠'} [{run_as}] {purpose} (rc={rc})"
            )
            results.append(
                {
                    "cmd": cmd,
                    "purpose": purpose,
                    "run_as": run_as,
                    "status": "OK" if step_ok else "FAILED",
                    "returncode": rc,
                    "stdout_tail": out[-600:],
                    "stderr_tail": err[-600:],
                }
            )
            rollback_steps.append(
                {
                    "action_type": "SAFE_CMD",
                    "cmd": cmd,
                    "purpose": purpose,
                    "run_as": run_as,
                    "rollback_cmd": rollback_cmd,
                    "returncode": rc,
                }
            )
        except subprocess.TimeoutExpired:
            retried_ok = False
            if (
                os.name == "posix"
                and bool(re.search(r"\b(dnf|yum)\s+install\b", base_cmd.lower()))
                and (deadline_ts is None or (deadline_ts - time.time()) >= 25)
            ):
                _stop_packagekit_if_running()
                if not repo_ver:
                    repo_ver = _detect_openeuler_repo_ver()
                alt_mirrors = [
                    m for m in (_detect_reachable_openeuler_mirrors(repo_ver) if repo_ver else []) if m != used_mirror
                ]
                if alt_mirrors:
                    retry_cmd = _apply_openeuler_mirror_setopts(
                        base_cmd, alt_mirrors[0], repo_ver, include_update=False
                    )
                    retry_timeout = timeout_sec
                    if deadline_ts is not None:
                        retry_timeout = max(5, min(timeout_sec, int(deadline_ts - time.time())))
                    try:
                        rc, out, err = _run_subprocess_cmd(
                            retry_cmd, run_as=run_as, desktop_ctx=ctx, timeout_sec=retry_timeout
                        )
                        cmd = retry_cmd
                        step_ok = rc == 0
                        if step_ok:
                            succeeded += 1
                        actions_taken.append(
                            f"{'✔' if step_ok else '⚠'} [{run_as}] {purpose} (镜像切换重试 rc={rc})"
                        )
                        results.append(
                            {
                                "cmd": cmd,
                                "purpose": purpose,
                                "run_as": run_as,
                                "status": "OK" if step_ok else "FAILED",
                                "returncode": rc,
                                "stdout_tail": out[-600:],
                                "stderr_tail": err[-600:],
                            }
                        )
                        rollback_steps.append(
                            {
                                "action_type": "SAFE_CMD",
                                "cmd": cmd,
                                "purpose": purpose,
                                "run_as": run_as,
                                "rollback_cmd": rollback_cmd,
                                "returncode": rc,
                            }
                        )
                        retried_ok = True
                    except subprocess.TimeoutExpired:
                        pass
            if not retried_ok:
                actions_taken.append(f"⚠ [{run_as}] {purpose} (超时 {timeout_sec}s)")
                results.append(
                    {
                        "cmd": cmd,
                        "purpose": purpose,
                        "run_as": run_as,
                        "status": "TIMEOUT",
                        "returncode": -1,
                        "stdout_tail": "",
                        "stderr_tail": f"执行超过 {timeout_sec}s",
                    }
                )
        except Exception as exc:
            actions_taken.append(f"⚠ [{run_as}] {purpose} (异常: {exc})")
            results.append(
                {
                    "cmd": cmd,
                    "purpose": purpose,
                    "run_as": run_as,
                    "status": "ERROR",
                    "returncode": -1,
                    "stdout_tail": "",
                    "stderr_tail": f"{type(exc).__name__}: {exc}",
                }
            )

    if rollback_steps:
        _record_safe_cmd_tx(clean_tx, rollback_steps, actions_taken, list(commands or []))

    status = "HEALED" if succeeded > 0 else ("BLOCKED" if blocked > 0 and not rollback_steps else "FAILED")
    return {
        "status": status,
        "tx_id": clean_tx if rollback_steps else "",
        "actions_taken": actions_taken,
        "command_results": results,
        "succeeded": succeeded,
        "blocked": blocked,
    }


# ----------------------------------------------------------------------------
# X11 活体窗口画面检测（判断 GUI 窗口是否真正在渲染还是纯黑/空白）
# ----------------------------------------------------------------------------
_X11_PROBE_SCRIPT = r"""
import ctypes, json, os, re, sys

target_pids = {int(x) for x in sys.argv[1].split(",") if x.strip().isdigit()}
raw_hint = (sys.argv[2] if len(sys.argv) > 2 else "").lower().strip()
STOP_TOKENS = {"appimage", "x86", "amd64", "arm64", "aarch64", "linux", "bin", "run", "sh", "desktop"}
hint_tokens = [
    t for t in re.split(r"[^a-z0-9]+", raw_hint)
    if len(t) >= 3 and not t.isdigit() and t not in STOP_TOKENS
]

def out(obj):
    print(json.dumps(obj, ensure_ascii=False))
    sys.exit(0)

lib_path = None
for cand in ("libX11.so.6", "/usr/lib64/libX11.so.6", "/usr/lib/x86_64-linux-gnu/libX11.so.6"):
    try:
        x11 = ctypes.CDLL(cand)
        lib_path = cand
        break
    except OSError:
        continue
if not lib_path:
    out({"checked": False, "window_found": False, "is_blank_or_black": False, "note": "libX11.so.6 unavailable"})

# 安装 X11 容错句柄，防止子窗口坐标/BadMatch 触发进程中止
ERR_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
_err_handler = ERR_CB(lambda d, e: 0)
try:
    x11.XSetErrorHandler.argtypes = [ERR_CB]
    x11.XSetErrorHandler.restype = ctypes.c_void_p
    x11.XSetErrorHandler(_err_handler)
except Exception:
    pass

class XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int), ("y", ctypes.c_int),
        ("width", ctypes.c_int), ("height", ctypes.c_int),
        ("border_width", ctypes.c_int), ("depth", ctypes.c_int),
        ("visual", ctypes.c_void_p), ("root", ctypes.c_ulong),
        ("c_class", ctypes.c_int), ("bit_gravity", ctypes.c_int),
        ("win_gravity", ctypes.c_int), ("backing_store", ctypes.c_int),
        ("backing_planes", ctypes.c_ulong), ("backing_pixel", ctypes.c_ulong),
        ("save_under", ctypes.c_int), ("colormap", ctypes.c_ulong),
        ("map_installed", ctypes.c_int), ("map_state", ctypes.c_int),
        ("all_event_masks", ctypes.c_long), ("your_event_mask", ctypes.c_long),
        ("do_not_propagate_mask", ctypes.c_long), ("override_redirect", ctypes.c_int),
        ("screen", ctypes.c_void_p),
    ]

x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
x11.XDefaultRootWindow.restype = ctypes.c_ulong
x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
x11.XInternAtom.restype = ctypes.c_ulong
x11.XQueryTree.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
                           ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.POINTER(ctypes.c_ulong)),
                           ctypes.POINTER(ctypes.c_uint)]
x11.XQueryTree.restype = ctypes.c_int
x11.XGetWindowAttributes.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(XWindowAttributes)]
x11.XGetWindowAttributes.restype = ctypes.c_int
x11.XTranslateCoordinates.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
                                      ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
                                      ctypes.POINTER(ctypes.c_ulong)]
x11.XTranslateCoordinates.restype = ctypes.c_int
x11.XGetWindowProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_long,
                                   ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
                                   ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
                                   ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
                                   ctypes.POINTER(ctypes.c_void_p)]
x11.XGetWindowProperty.restype = ctypes.c_int
x11.XFree.argtypes = [ctypes.c_void_p]
x11.XGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
                          ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_int]
x11.XGetImage.restype = ctypes.c_void_p
x11.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x11.XRaiseWindow.restype = ctypes.c_int
x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
x11.XSync.restype = ctypes.c_int
x11.XGetPixel.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
x11.XGetPixel.restype = ctypes.c_ulong
x11.XDestroyImage.argtypes = [ctypes.c_void_p]
x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

dpy = x11.XOpenDisplay(None)
if not dpy:
    out({"checked": False, "window_found": False, "is_blank_or_black": False, "note": "XOpenDisplay failed"})

try:
    root = x11.XDefaultRootWindow(dpy)
    root_attrs = XWindowAttributes()
    x11.XGetWindowAttributes(dpy, root, ctypes.byref(root_attrs))
    atom_pid = x11.XInternAtom(dpy, b"_NET_WM_PID", 1)
    atom_name = x11.XInternAtom(dpy, b"_NET_WM_NAME", 1)
    atom_wm_name = x11.XInternAtom(dpy, b"WM_NAME", 1)
    atom_wm_class = x11.XInternAtom(dpy, b"WM_CLASS", 1)

    def get_prop_pid(win):
        if not atom_pid:
            return None
        at = ctypes.c_ulong()
        af = ctypes.c_int()
        ni = ctypes.c_ulong()
        ba = ctypes.c_ulong()
        prop = ctypes.c_void_p()
        rc = x11.XGetWindowProperty(dpy, win, atom_pid, 0, 1, 0, 0,
                                    ctypes.byref(at), ctypes.byref(af),
                                    ctypes.byref(ni), ctypes.byref(ba), ctypes.byref(prop))
        if rc == 0 and prop.value and ni.value >= 1:
            val = ctypes.cast(prop, ctypes.POINTER(ctypes.c_uint32)).contents.value
            x11.XFree(prop)
            return int(val)
        if prop.value:
            x11.XFree(prop)
        return None

    def get_prop_text(win):
        texts = []
        for atom in (atom_name, atom_wm_name, atom_wm_class):
            if not atom:
                continue
            at = ctypes.c_ulong()
            af = ctypes.c_int()
            ni = ctypes.c_ulong()
            ba = ctypes.c_ulong()
            prop = ctypes.c_void_p()
            rc = x11.XGetWindowProperty(dpy, win, atom, 0, 256, 0, 0,
                                        ctypes.byref(at), ctypes.byref(af),
                                        ctypes.byref(ni), ctypes.byref(ba), ctypes.byref(prop))
            if rc == 0 and prop.value and ni.value > 0:
                raw = ctypes.string_at(prop.value, int(ni.value))
                x11.XFree(prop)
                texts.append(raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip())
            elif prop.value:
                x11.XFree(prop)
        return texts[0] if texts else "", " ".join(texts)

    matches = []
    queue = [root]
    visited = set()
    while queue and len(visited) < 1200:
        w = queue.pop(0)
        if w in visited:
            continue
        visited.add(w)
        r_ret = ctypes.c_ulong()
        p_ret = ctypes.c_ulong()
        ch_ptr = ctypes.POINTER(ctypes.c_ulong)()
        n_ch = ctypes.c_uint()
        if x11.XQueryTree(dpy, w, ctypes.byref(r_ret), ctypes.byref(p_ret), ctypes.byref(ch_ptr), ctypes.byref(n_ch)):
            for i in range(n_ch.value):
                cw = ch_ptr[i]
                queue.append(cw)
                attrs = XWindowAttributes()
                if x11.XGetWindowAttributes(dpy, cw, ctypes.byref(attrs)):
                    if attrs.map_state == 2 and attrs.width >= 80 and attrs.height >= 80:
                        wpid = get_prop_pid(cw)
                        wtitle, wblob = get_prop_text(cw)
                        wblob_low = wblob.lower()
                        score = 0
                        if wpid and wpid in target_pids:
                            score += 10
                        if hint_tokens:
                            token_hits = sum(1 for tk in hint_tokens if tk in wblob_low)
                            if token_hits:
                                score += 4 * token_hits
                        if score > 0:
                            matches.append((score, attrs.width * attrs.height, cw, attrs.width, attrs.height, wtitle or wblob[:40]))
            if ch_ptr:
                x11.XFree(ch_ptr)

    if not matches:
        out({"checked": True, "window_found": False, "is_blank_or_black": False,
             "note": f"未找到对应可见 X11 窗口 (tokens={hint_tokens}, pids={sorted(target_pids)[:5]})"})

    matches.sort(reverse=True)
    _, _, win, width, height, title = matches[0]

    # 转换到 root 绝对坐标并裁剪到屏幕可见区域内，优先尝试合成窗口 pixmap，再回退 root 截图
    try:
        x11.XRaiseWindow(dpy, win)
        x11.XSync(dpy, 0)
    except Exception:
        pass
    rx, ry = ctypes.c_int(0), ctypes.c_int(0)
    child_ret = ctypes.c_ulong()
    x11.XTranslateCoordinates(dpy, win, root, 0, 0, ctypes.byref(rx), ctypes.byref(ry), ctypes.byref(child_ret))
    sw = root_attrs.width or 1920
    sh = root_attrs.height or 1080
    pad_x = max(8, int(width * 0.12))
    pad_y = max(32, int(height * 0.12))
    inner_w = max(20, min(width - 2 * pad_x, sw))
    inner_h = max(20, min(height - pad_y - 8, sh))

    def _sample_img(drawable, ix, iy, iw, ih):
        im = x11.XGetImage(dpy, drawable, ix, iy, iw, ih, 0xFFFFFFFF, 2)
        if not im:
            return []
        try:
            pts = []
            grid = 12
            for gx in range(grid):
                px = min(iw - 1, max(0, int((gx + 0.5) * iw / grid)))
                for gy in range(grid):
                    py = min(ih - 1, max(0, int((gy + 0.5) * ih / grid)))
                    pts.append(int(x11.XGetPixel(im, px, py)) & 0xFFFFFF)
            return pts
        finally:
            x11.XDestroyImage(im)

    samples = _sample_img(win, pad_x, pad_y, inner_w, inner_h)
    x0 = max(0, rx.value + pad_x)
    y0 = max(0, ry.value + pad_y)
    x1 = min(sw, rx.value + width - pad_x)
    y1 = min(sh, ry.value + height - 8)
    cw, ch = x1 - x0, y1 - y0
    if (not samples or len(set(samples)) <= 1) and cw >= 20 and ch >= 20:
        root_samples = _sample_img(root, x0, y0, cw, ch)
        if root_samples:
            samples = root_samples
    if not samples:
        out({"checked": True, "window_found": True, "window_title": title, "width": width, "height": height,
             "is_blank_or_black": False, "note": "找到窗口但 XGetImage 返回空"})

    total = len(samples) or 1
    uniq = len(set(samples))
    black_cnt = sum(1 for p in samples if ((p >> 16) & 0xFF) < 12 and ((p >> 8) & 0xFF) < 12 and (p & 0xFF) < 12)
    most_common = max(samples.count(v) for v in set(samples))
    black_ratio = round(black_cnt / total, 3)
    uniform_ratio = round(most_common / total, 3)
    is_blank = (black_ratio >= 0.90) or (uniq <= 2 and uniform_ratio >= 0.96)
    out({
        "checked": True,
        "window_found": True,
        "window_title": title,
        "width": width,
        "height": height,
        "unique_colors": uniq,
        "black_ratio": black_ratio,
        "uniform_ratio": uniform_ratio,
        "is_blank_or_black": is_blank,
        "note": f"窗口 {title or '?'} ({width}x{height}) 采样 {total} 点：唯一色 {uniq}，纯黑占比 {black_ratio*100:.0f}%",
    })
finally:
    x11.XCloseDisplay(dpy)
"""


def inspect_x11_window_visual(
    pids: List[int],
    desktop_ctx: Optional[Dict[str, Any]] = None,
    app_hint: str = "",
) -> Dict[str, Any]:
    """探测目标进程 X11 窗口像素分布，判断是否存在无报错的纯黑/空白窗口。"""
    ctx = desktop_ctx or {}
    if os.name != "posix" or not ctx.get("display"):
        return {
            "checked": False,
            "window_found": False,
            "is_blank_or_black": False,
            "note": "非 X11 图形环境，跳过窗口像素探测",
        }

    pid_str = ",".join(str(int(p)) for p in (pids or []) if int(p) > 0)
    hint = re.sub(r"[^a-zA-Z0-9._ -]", "", (app_hint or "").split(".")[0])[:24]
    env_args = [f"DISPLAY={ctx['display']}"]
    if ctx.get("xauthority"):
        env_args.append(f"XAUTHORITY={ctx['xauthority']}")

    user = (ctx.get("user") or "").strip()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    base_cmd = [sys.executable, "-c", _X11_PROBE_SCRIPT, pid_str, hint]
    if is_root and user and user != "root" and shutil.which("runuser"):
        cmd = ["runuser", "-u", user, "--", "env", *env_args, *base_cmd]
    else:
        cmd = ["env", *env_args, *base_cmd]

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3,
            errors="replace",
        )
        line = (proc.stdout or "").strip().splitlines()[-1] if (proc.stdout or "").strip() else ""
        if line:
            data = json.loads(line)
            if isinstance(data, dict):
                return data
        err_tail = (proc.stderr or "").strip()[-160:]
        return {
            "checked": False,
            "window_found": False,
            "is_blank_or_black": False,
            "note": f"X11 像素探测未返回结果 (rc={proc.returncode}, err={err_tail or 'empty'})",
        }
    except Exception as exc:
        return {
            "checked": False,
            "window_found": False,
            "is_blank_or_black": False,
            "note": f"X11 像素探测异常: {type(exc).__name__}",
        }


# ----------------------------------------------------------------------------
# 深度应用与图形/安全生态 X 光取证
# ----------------------------------------------------------------------------
def _quick_cmd(cmd: List[str], timeout: float = 4.0, env: Optional[Dict[str, str]] = None) -> str:
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "text": True,
        "errors": "replace",
        "env": env,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    proc: Optional[subprocess.Popen] = None
    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
        out, _ = proc.communicate(timeout=timeout)
        return (out or "").strip()
    except subprocess.TimeoutExpired:
        if proc is not None:
            _terminate_proc_group(proc, grace_sec=0.2)
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        return ""
    except Exception:
        return ""


def _resolve_appimage_root(candidate: Dict[str, Any], target_path: str) -> Tuple[str, Optional[tempfile.TemporaryDirectory]]:
    """优先复用运行中的 /tmp/.mount_* 挂载根，否则临时解包到沙箱以做无侵入 ldd 体检。"""
    for pid in candidate.get("running_pids") or []:
        try:
            exe = os.readlink(f"/proc/{int(pid)}/exe")
            if "/tmp/.mount_" in exe:
                idx = exe.index("/tmp/.mount_")
                parts = exe[idx:].split("/")
                if len(parts) >= 3:
                    mount_root = "/" + "/".join(parts[1:3])
                    if os.path.isdir(mount_root):
                        return mount_root, None
        except OSError:
            pass

    if not target_path.lower().endswith(".appimage") or not os.path.isfile(target_path):
        return "", None

    os.makedirs(SANDBOX_INSPECT_DIR, exist_ok=True)
    tmp_dir = tempfile.TemporaryDirectory(dir=SANDBOX_INSPECT_DIR, prefix="app_")
    try:
        subprocess.run(
            [target_path, "--appimage-extract"],
            cwd=tmp_dir.name,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=8,
            env={**os.environ, "APPIMAGE_EXTRACT_AND_RUN": "1"},
        )
        sq = os.path.join(tmp_dir.name, "squashfs-root")
        if os.path.isdir(sq):
            return sq, tmp_dir
    except Exception:
        pass
    tmp_dir.cleanup()
    return "", None


def _classify_script_target(target_path: str) -> Tuple[str, bool]:
    """识别脚本语言（Python/Node/Shell）以及是否含有 Windows CRLF 换行。"""
    low = target_path.lower()
    has_crlf = False
    first_line = ""
    is_elf = False
    if os.path.isfile(target_path):
        try:
            with open(target_path, "rb") as f:
                head = f.read(4096)
            is_elf = head.startswith(b"\x7fELF")
            if not is_elf:
                has_crlf = b"\r\n" in head
                first_line = head.splitlines()[0].decode("utf-8", errors="replace").lower() if head.splitlines() else ""
        except OSError:
            pass
    if is_elf or low.endswith(".appimage"):
        return "", False
    if low.endswith(".py") or "python" in first_line:
        return "Python", has_crlf
    if low.endswith((".js", ".mjs", ".cjs")) or "node" in first_line:
        return "Node", has_crlf
    if low.endswith((".sh", ".bash")) or first_line.startswith("#!") and ("sh" in first_line):
        return "Shell", has_crlf
    return "", has_crlf


def _detect_framework_from_blob(blob: str) -> str:
    low = blob.lower()
    if "libflutter_linux_gtk" in low:
        return "Flutter"
    if "libffmpeg" in low or "chrome-sandbox" in low or "app.asar" in low or "libelectron" in low:
        return "Electron"
    if "libqt6" in low or "libqt5" in low or "libqt" in low:
        return "Qt"
    if "libwebkit2gtk" in low or "libwebkitgtk" in low:
        return "WebKitGTK"
    if "libgtk-4" in low:
        return "GTK4"
    if "libgtk-3" in low or "libgtk" in low:
        return "GTK"
    return ""


def _build_rpm_check_list(framework: str, is_gui: bool) -> List[str]:
    if framework in ("Python", "Node", "Shell") and not is_gui:
        return list(_RPM_SCRIPT_LIST) if framework == "Python" else []
    pkgs: List[str] = list(_RPM_CHECK_LIST)
    extra: Tuple[str, ...] = ()
    if framework == "Electron":
        extra = _RPM_ELECTRON_LIST
    elif framework == "Qt":
        extra = _RPM_QT_LIST
    elif framework == "WebKitGTK":
        extra = _RPM_WEBKIT_LIST
    for p in extra:
        if p not in pkgs:
            pkgs.append(p)
    return pkgs


def deep_inspect_app(candidate: Dict[str, Any], desktop_ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    在调用 AI 前对目标应用和 openEuler 桌面环境做深度体检：
      - 识别程序/GUI 框架 (Flutter / Electron / Qt / WebKitGTK / GTK4 / GTK / Python / Node / Shell / Native)
      - 对主程序及 AppImage 内部 lib/*.so 跑 ldd 抓出全部 `not found`（静态结果按 (realpath, mtime, size) 缓存复用）
      - 按检测到的框架精准检查宿主 Mesa/Keyring/Electron/Qt/WebKit/FUSE RPM 缺失情况与 EPOL 源状态
      - 检查 gnome-keyring / org.freedesktop.secrets D-Bus 服务与 glxinfo
    """
    ctx = desktop_ctx or {}
    target_path = str(candidate.get("path") or "")
    framework = "Native"
    has_crlf = False
    missing_ldd: List[str] = []
    bundled_conflicts: List[str] = []

    if os.name == "posix" and target_path:
        real_path = os.path.realpath(target_path) if os.path.exists(target_path) else target_path
        cache_key: Optional[Tuple[str, float, int]] = None
        if os.path.isfile(target_path):
            try:
                st = os.stat(target_path)
                cache_key = (real_path, float(st.st_mtime), int(st.st_size))
            except OSError:
                cache_key = None

        cached_static = _STATIC_INSPECT_CACHE.get(cache_key) if cache_key else None
        if cached_static is not None:
            framework = str(cached_static.get("framework") or "Native")
            has_crlf = bool(cached_static.get("has_crlf"))
            missing_ldd = list(cached_static.get("missing_ldd_libs") or [])
            bundled_conflicts = list(cached_static.get("bundled_conflict_libs") or [])
        else:
            script_fw, script_crlf = _classify_script_target(target_path)
            has_crlf = script_crlf
            if script_fw:
                framework = script_fw
            else:
                app_root, tmp_holder = _resolve_appimage_root(candidate, target_path)
                try:
                    scan_bins: List[str] = []
                    ld_env = os.environ.copy()
                    if app_root:
                        lib_dirs = [
                            d for d in (
                                os.path.join(app_root, "lib"),
                                os.path.join(app_root, "usr", "lib"),
                                os.path.join(app_root, "usr", "lib64"),
                            ) if os.path.isdir(d)
                        ]
                        if lib_dirs:
                            ld_env["LD_LIBRARY_PATH"] = ":".join(lib_dirs) + (
                                ":" + ld_env["LD_LIBRARY_PATH"] if ld_env.get("LD_LIBRARY_PATH") else ""
                            )

                        all_names: List[str] = []
                        for root_d, _, files in os.walk(app_root):
                            for fn in files:
                                fp = os.path.join(root_d, fn)
                                low = fn.lower()
                                all_names.append(low)
                                if ".so" in low and any(low.startswith(b.lower()) for b in _CONFLICT_LIB_BASES):
                                    bundled_conflicts.append(os.path.relpath(fp, app_root))
                                if ".so" in low and os.path.isfile(fp) and len(scan_bins) < 25:
                                    scan_bins.append(fp)
                                elif root_d == app_root and os.access(fp, os.X_OK) and fn not in ("AppRun",):
                                    scan_bins.insert(0, fp)

                        detected_fw = _detect_framework_from_blob(" ".join(all_names))
                        if detected_fw:
                            framework = detected_fw
                    elif os.path.isfile(target_path):
                        scan_bins.append(target_path)

                    ldd_blob_parts: List[str] = []
                    if shutil.which("ldd"):
                        for bin_p in scan_bins[:12]:
                            out = _quick_cmd(["ldd", bin_p], timeout=2.0, env=ld_env)
                            if out:
                                ldd_blob_parts.append(out)
                            for ln in out.splitlines():
                                if "not found" in ln or "GLIBCXX_" in ln or "CXXABI_" in ln:
                                    clean_ln = ln.strip()
                                    if clean_ln not in missing_ldd:
                                        missing_ldd.append(clean_ln)
                    if framework == "Native" and ldd_blob_parts:
                        detected_fw = _detect_framework_from_blob("\n".join(ldd_blob_parts))
                        if detected_fw:
                            framework = detected_fw
                finally:
                    if tmp_holder is not None:
                        tmp_holder.cleanup()

            if cache_key is not None:
                _STATIC_INSPECT_CACHE[cache_key] = {
                    "framework": framework,
                    "has_crlf": has_crlf,
                    "missing_ldd_libs": list(missing_ldd),
                    "bundled_conflict_libs": list(bundled_conflicts),
                }

    rpm_check_targets = _build_rpm_check_list(framework, bool(candidate.get("is_gui")))
    rpm_installed: List[str] = []
    rpm_missing: List[str] = []
    if rpm_check_targets and shutil.which("rpm"):
        batch_out = _quick_cmd(["rpm", "-q", "--qf", "%{NAME}\n", *rpm_check_targets], timeout=3.0)
        installed_set = {
            ln.strip()
            for ln in batch_out.splitlines()
            if ln.strip() and "not installed" not in ln.lower() and "未安装" not in ln
        }
        for pkg in rpm_check_targets:
            if pkg in installed_set:
                rpm_installed.append(pkg)
            else:
                rpm_missing.append(pkg)

    dri_files: List[str] = []
    if os.path.isdir("/usr/lib64/dri"):
        try:
            dri_files = sorted(f for f in os.listdir("/usr/lib64/dri") if f.endswith("_dri.so"))
        except OSError:
            pass

    epol_enabled = False
    everything_enabled = False
    if shutil.which("dnf"):
        repolist = _quick_cmd(["dnf", "repolist", "--enabled", "-C"], timeout=3.0)
        if not repolist:
            repolist = _quick_cmd(
                ["dnf", "repolist", "--enabled", "--setopt=timeout=5", "--setopt=retries=1", "--setopt=ip_resolve=4"],
                timeout=5.0,
            )
        epol_enabled = "epol" in repolist.lower()
        everything_enabled = "everything" in repolist.lower()

    keyring_active = False
    if shutil.which("pgrep"):
        if _quick_cmd(["pgrep", "-f", "gnome-keyring-daemon"], timeout=2.0):
            keyring_active = True

    glx_summary = ""
    if shutil.which("glxinfo") and ctx.get("display"):
        env_args = [f"DISPLAY={ctx['display']}"]
        if ctx.get("xauthority"):
            env_args.append(f"XAUTHORITY={ctx['xauthority']}")
        user = (ctx.get("user") or "").strip()
        is_root = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
        g_cmd = (
            ["runuser", "-u", user, "--", "env", *env_args, "glxinfo", "-B"]
            if (is_root and user and user != "root" and shutil.which("runuser"))
            else ["env", *env_args, "glxinfo", "-B"]
        )
        glx_out = _quick_cmd(g_cmd, timeout=3.0)
        glx_summary = "\n".join(glx_out.splitlines()[:10])

    return {
        "framework": framework,
        "has_crlf": has_crlf,
        "missing_ldd_libs": missing_ldd[:20],
        "bundled_conflict_libs": bundled_conflicts[:12],
        "rpm_installed": rpm_installed,
        "rpm_missing": rpm_missing,
        "dri_files": dri_files[:15],
        "epol_enabled": epol_enabled,
        "everything_enabled": everything_enabled,
        "keyring_active": keyring_active,
        "glx_summary": glx_summary,
    }

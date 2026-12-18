#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - 全自动软件故障发现、诊断、多轮沙箱修复与自启引擎（零命令行模式）

设计目标：
  用户在下载并运行软件失败（如 AppImage 黑屏/缺库、缺 +x 权限、动态库失配、崩溃等）后，
  只需启动或打开 EulerDoctor，系统自动完成：
    1. detect_desktop_context(): 自动识别当前桌面用户、DISPLAY / WAYLAND_DISPLAY / XAUTHORITY；
    2. scan_candidate_apps(): 自动从运行中异常进程 (/proc)、coredump/journal/xsession 日志、
       shell 历史及下载目录发现可疑/失败软件；
    3. build_traced_command() + run_with_ebpf_trace(): 在桌面用户会话下挂载 eBPF 追踪目标软件；
    4. probe_openeuler_context() + generate_ai_diagnosis(): 结合 DeepSeek + 探针定位根因与修复处方；
    5. execute_repair_actions(): 多轮沙箱修复 + 生成可回滚持久化启动器与桌面快捷方式；
    6. launch_repaired_app(): 验证通过后自动拉起已修复的软件。
"""
from __future__ import annotations

import glob
import hashlib
import os
import posixpath
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from edoctor import ai_doctor, ebpf_tracer, healer_sandbox, openeuler_probe, privileged_healer

_AUTO_PROGRESS_LOCK = threading.Lock()
_AUTO_PROGRESS: Dict[str, Any] = {
    "running": False,
    "stage": "idle",
    "message": "",
    "target": "",
    "round": 0,
    "max_rounds": 0,
    "started_at": 0.0,
    "elapsed_sec": 0.0,
    "steps": [],
    "status": "IDLE",
}


def get_auto_progress() -> Dict[str, Any]:
    """返回全自动急诊当前实时进度快照（线程安全，供前端轮询）。"""
    with _AUTO_PROGRESS_LOCK:
        snap = dict(_AUTO_PROGRESS)
        snap["steps"] = list(_AUTO_PROGRESS.get("steps") or [])
        if snap.get("running") and snap.get("started_at"):
            snap["elapsed_sec"] = round(max(0.0, time.time() - float(snap["started_at"])), 1)
        return snap


def _update_auto_progress(
    stage: str,
    message: str,
    *,
    running: Optional[bool] = None,
    target: Optional[str] = None,
    round_num: Optional[int] = None,
    max_rounds: Optional[int] = None,
    status: Optional[str] = None,
    reset_steps: bool = False,
) -> None:
    ts_str = time.strftime("%H:%M:%S")
    with _AUTO_PROGRESS_LOCK:
        if reset_steps:
            _AUTO_PROGRESS["steps"] = []
            _AUTO_PROGRESS["started_at"] = time.time()
            _AUTO_PROGRESS["elapsed_sec"] = 0.0
        if running is not None:
            _AUTO_PROGRESS["running"] = running
        if target is not None:
            _AUTO_PROGRESS["target"] = target
        if round_num is not None:
            _AUTO_PROGRESS["round"] = round_num
        if max_rounds is not None:
            _AUTO_PROGRESS["max_rounds"] = max_rounds
        if status is not None:
            _AUTO_PROGRESS["status"] = status
        _AUTO_PROGRESS["stage"] = stage
        _AUTO_PROGRESS["message"] = message
        if _AUTO_PROGRESS.get("started_at"):
            _AUTO_PROGRESS["elapsed_sec"] = round(
                max(0.0, time.time() - float(_AUTO_PROGRESS["started_at"])), 1
            )
        if message:
            entry = f"[{ts_str}] {message}"
            steps = _AUTO_PROGRESS.setdefault("steps", [])
            if not steps or steps[-1] != entry:
                steps.append(entry)
                if len(steps) > 15:
                    del steps[:-15]
    if message:
        print(f"[AutoDoctor] {message}", flush=True)

try:
    import pwd
except ImportError:  # Windows 等非 POSIX 平台单测兼容
    pwd = None  # type: ignore


APP_DOWNLOAD_SUBDIRS = (
    "下载",
    "Downloads",
    "桌面",
    "Desktop",
    "Applications",
    ".local/bin",
)

IGNORED_SYSTEM_PROCS = {
    "systemd",
    "init",
    "sshd",
    "bash",
    "zsh",
    "sh",
    "dash",
    "fish",
    "gnome-shell",
    "plasmashell",
    "kwin_x11",
    "kwin_wayland",
    "xfwm4",
    "xfce4-session",
    "mate-session",
    "lightdm",
    "gdm",
    "gdm-x-session",
    "Xorg",
    "Xwayland",
    "dbus-daemon",
    "pulseaudio",
    "pipewire",
    "firefox",
    "chromium",
    "google-chrome",
    "code",
    "python",
    "python3",
    "uvicorn",
    "gnome-terminal-server",
    "xfce4-terminal",
    "konsole",
}

ERROR_LOG_PATTERNS = re.compile(
    r"(mesa-loader|failed to load driver|_dri\.so|cannot open shared object file|"
    r"permission denied|segfault|core dumped|dumped core|segmentation fault|"
    r"appimages require fuse|libfuse\.so|no gl implementation|egl_not_initialized|"
    r"no such file or directory)",
    re.IGNORECASE,
)

DRI_ERR_PATTERNS = (
    "mesa-loader",
    "failed to load driver",
    "zink_dri.so",
    "swrast_dri.so",
    "no gl implementation",
    "failed to initialize glarea",
    "egl_not_initialized",
    "glxbadcontext",
)

FUSE_ERR_PATTERNS = (
    "appimages require fuse",
    "libfuse.so",
    "fuse: failed",
)


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9._-]+", "-", (name or "app").strip()).strip("-._")
    if not base:
        base = "app"
    digest = hashlib.sha1((name or "app").encode("utf-8", errors="replace")).hexdigest()[:6]
    return f"{base[:32]}-{digest}"


def _is_elf_file(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _read_proc_environ(pid: int) -> Dict[str, str]:
    env: Dict[str, str] = {}
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            raw = f.read()
    except OSError:
        return env
    for item in raw.split(b"\x00"):
        if b"=" not in item:
            continue
        k, v = item.split(b"=", 1)
        ks = k.decode("utf-8", errors="replace")
        vs = v.decode("utf-8", errors="replace")
        if ks:
            env[ks] = vs
    return env


def _read_proc_cmdline(pid: int) -> List[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        return [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    except OSError:
        return []


def _read_proc_uid(pid: int) -> Optional[int]:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1])
    except OSError:
        pass
    return None


def _lookup_passwd_user(username: str = "", uid: Optional[int] = None) -> Dict[str, Any]:
    if pwd is None:
        return {}
    try:
        rec = pwd.getpwnam(username) if username else pwd.getpwuid(int(uid))  # type: ignore[arg-type]
        return {
            "user": rec.pw_name,
            "uid": rec.pw_uid,
            "gid": rec.pw_gid,
            "home": rec.pw_dir,
        }
    except (KeyError, TypeError, ValueError):
        return {}


def _find_first_desktop_user() -> Dict[str, Any]:
    if pwd is not None:
        try:
            for rec in pwd.getpwall():
                if 1000 <= rec.pw_uid < 60000 and rec.pw_dir and os.path.isdir(rec.pw_dir):
                    return {
                        "user": rec.pw_name,
                        "uid": rec.pw_uid,
                        "gid": rec.pw_gid,
                        "home": rec.pw_dir,
                    }
        except Exception:
            pass
    if os.path.isdir("/home"):
        try:
            for name in sorted(os.listdir("/home")):
                home_dir = f"/home/{name}"
                if os.path.isdir(home_dir):
                    info = _lookup_passwd_user(username=name)
                    if info:
                        return info
                    return {"user": name, "uid": 1000, "gid": 1000, "home": home_dir}
        except OSError:
            pass
    return {"user": os.environ.get("USER", "root"), "uid": 0, "gid": 0, "home": os.path.expanduser("~")}


def detect_desktop_context() -> Dict[str, Any]:
    """
    自动发现当前桌面会话的用户、DISPLAY、WAYLAND_DISPLAY、XAUTHORITY 与 DBUS 地址。
    支持以 sudo / systemd root 身份运行时准确回溯到真实桌面用户（如 student）。
    """
    user_info: Dict[str, Any] = {}
    for env_u in (
        (os.environ.get("ED_ORIG_USER") or "").strip(),
        (os.environ.get("SUDO_USER") or "").strip(),
    ):
        if env_u and env_u != "root":
            user_info = _lookup_passwd_user(username=env_u) or {
                "user": env_u,
                "uid": 1000,
                "gid": 1000,
                "home": f"/home/{env_u}",
            }
            break

    display = (os.environ.get("ED_DISPLAY") or os.environ.get("DISPLAY") or "").strip()
    wayland = (os.environ.get("ED_WAYLAND_DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or "").strip()
    xauth = (os.environ.get("ED_XAUTH") or os.environ.get("XAUTHORITY") or "").strip()
    xdg_rt = (os.environ.get("ED_XDG_RUNTIME") or os.environ.get("XDG_RUNTIME_DIR") or "").strip()
    dbus = (os.environ.get("DBUS_SESSION_BUS_ADDRESS") or "").strip()

    # 从活跃用户图形进程 /proc/<pid>/environ 补充完整会话信息
    if os.name == "posix" and os.path.isdir("/proc"):
        for proc_dir in sorted(glob.glob("/proc/[0-9]*"), reverse=True):
            base = os.path.basename(proc_dir)
            if not base.isdigit():
                continue
            pid = int(base)
            uid = _read_proc_uid(pid)
            if uid is None or uid < 1000 or uid >= 60000:
                continue
            penv = _read_proc_environ(pid)
            p_disp = penv.get("DISPLAY", "").strip()
            p_way = penv.get("WAYLAND_DISPLAY", "").strip()
            if not p_disp and not p_way:
                continue
            if not user_info:
                user_info = _lookup_passwd_user(uid=uid) or {
                    "user": penv.get("USER", f"uid_{uid}"),
                    "uid": uid,
                    "gid": uid,
                    "home": penv.get("HOME", ""),
                }
            if not display and p_disp:
                display = p_disp
            if not wayland and p_way:
                wayland = p_way
            if not xauth and penv.get("XAUTHORITY"):
                xauth = penv["XAUTHORITY"]
            if not xdg_rt and penv.get("XDG_RUNTIME_DIR"):
                xdg_rt = penv["XDG_RUNTIME_DIR"]
            if not dbus and penv.get("DBUS_SESSION_BUS_ADDRESS"):
                dbus = penv["DBUS_SESSION_BUS_ADDRESS"]
            if user_info and (display or wayland):
                break

    if not user_info:
        user_info = _find_first_desktop_user()

    home = user_info.get("home") or os.path.expanduser("~")
    uid = user_info.get("uid", 1000)

    if not display and os.name == "posix" and os.path.isdir("/tmp/.X11-unix"):
        try:
            socks = sorted(f for f in os.listdir("/tmp/.X11-unix") if f.startswith("X"))
            if socks:
                display = ":" + socks[0][1:]
        except OSError:
            pass

    if not xauth and home:
        cand_xauth = posixpath.join(home, ".Xauthority")
        if os.path.exists(cand_xauth):
            xauth = cand_xauth

    if not xdg_rt and os.name == "posix":
        cand_rt = f"/run/user/{uid}"
        if os.path.isdir(cand_rt):
            xdg_rt = cand_rt

    if not dbus and xdg_rt and os.path.exists(posixpath.join(xdg_rt, "bus")):
        dbus = f"unix:path={posixpath.join(xdg_rt, 'bus')}"

    return {
        "user": user_info.get("user", "root"),
        "uid": uid,
        "gid": user_info.get("gid", uid),
        "home": home,
        "display": display,
        "wayland_display": wayland,
        "xauthority": xauth,
        "xdg_runtime_dir": xdg_rt,
        "dbus_address": dbus,
        "has_gui": bool(display or wayland),
    }


def _infer_kind_and_gui(path: str, is_appimage_proc: bool = False) -> Tuple[str, bool]:
    low = path.lower()
    if is_appimage_proc or low.endswith(".appimage"):
        return "AppImage", True
    if low.endswith(".desktop"):
        return "DesktopShortcut", True
    if low.endswith((".sh", ".bash", ".py", ".js", ".mjs", ".cjs")):
        return "Script", False
    if low.endswith((".run", ".bin")) or _is_elf_file(path):
        # 检查常见 CLI 工具关键词，其余下载目录下的 ELF 默认按可交互/GUI 兼容超时处理
        base = os.path.basename(low)
        cli_hints = ("cli", "tool", "server", "daemon", "agent", "test")
        is_gui = not any(h in base for h in cli_hints)
        return "Binary", is_gui
    return "Binary", False


def _ensure_candidate(
    pool: Dict[str, Dict[str, Any]],
    raw_path: str,
    desktop_ctx: Dict[str, Any],
    is_appimage_proc: bool = False,
) -> Optional[Dict[str, Any]]:
    if not raw_path:
        return None
    p = os.path.abspath(raw_path)
    if not os.path.isfile(p):
        return None
    real = os.path.realpath(p)
    if real in pool:
        return pool[real]

    base = os.path.basename(p)
    if base.startswith("eulerdoctor-") or base.endswith(".fixed.sh") or "/euler_doctor_sandbox/" in p:
        return None

    kind, is_gui = _infer_kind_and_gui(p, is_appimage_proc=is_appimage_proc)
    try:
        st = os.stat(p)
        mtime = float(st.st_mtime)
        executable = os.access(p, os.X_OK)
        owner = desktop_ctx.get("user", "student")
        if pwd is not None:
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                pass
    except OSError:
        mtime = 0.0
        executable = False
        owner = desktop_ctx.get("user", "student")

    cand = {
        "id": _slugify(p),
        "name": base,
        "display_name": re.sub(r"\.(AppImage|sh|run|bin)$", "", base, flags=re.IGNORECASE),
        "path": p,
        "kind": kind,
        "is_gui": is_gui,
        "owner": owner,
        "executable": executable,
        "running_pids": [],
        "mtime": mtime,
        "mtime_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime)) if mtime else "",
        "score": 0,
        "sources": [],
        "reasons": [],
        "log_clues": [],
    }
    pool[real] = cand
    return cand


def _add_reason(cand: Dict[str, Any], source: str, reason: str, weight: int) -> None:
    if source not in cand["sources"]:
        cand["sources"].append(source)
    if reason not in cand["reasons"]:
        cand["reasons"].append(reason)
    cand["score"] += weight


def _scan_running_processes(pool: Dict[str, Dict[str, Any]], desktop_ctx: Dict[str, Any]) -> None:
    if os.name != "posix" or not os.path.isdir("/proc"):
        return
    home = desktop_ctx.get("home") or ""
    user_dirs = tuple(
        d for d in (
            *(os.path.join(home, sub) for sub in APP_DOWNLOAD_SUBDIRS if home),
            "/tmp",
        )
        if d
    )
    for proc_dir in glob.glob("/proc/[0-9]*"):
        base = os.path.basename(proc_dir)
        if not base.isdigit():
            continue
        pid = int(base)
        cmdline = _read_proc_cmdline(pid)
        if not cmdline:
            continue
        joined = " ".join(cmdline)
        if "edoctor." in joined or "auto_start.py" in joined:
            continue

        penv = _read_proc_environ(pid)
        appimage_path = (penv.get("APPIMAGE") or "").strip()
        exe_path = ""
        try:
            exe_path = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            pass
        comm = ""
        try:
            comm = open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace").read().strip()
        except OSError:
            pass

        if comm in IGNORED_SYSTEM_PROCS and not appimage_path:
            continue

        target_path = ""
        is_appimage = False
        if appimage_path and os.path.isfile(appimage_path):
            target_path = appimage_path
            is_appimage = True
        elif exe_path and user_dirs and exe_path.startswith(user_dirs) and "/euler_doctor_sandbox/" not in exe_path:
            target_path = exe_path
        elif cmdline[0].startswith("/") and user_dirs and cmdline[0].startswith(user_dirs):
            target_path = cmdline[0]

        if not target_path:
            continue

        cand = _ensure_candidate(pool, target_path, desktop_ctx, is_appimage_proc=is_appimage)
        if cand is None:
            continue
        if pid not in cand["running_pids"]:
            cand["running_pids"].append(pid)
        _add_reason(
            cand,
            "running_proc",
            f"检测到正在运行的用户{'AppImage' if is_appimage else '软件'}进程 (PID {pid})",
            50 if is_appimage else 40,
        )


def _read_recent_error_lines(desktop_ctx: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    home = desktop_ctx.get("home") or ""
    if home:
        xsess = os.path.join(home, ".xsession-errors")
        if os.path.isfile(xsess):
            try:
                if time.time() - os.path.getmtime(xsess) <= 86400:
                    with open(xsess, "r", encoding="utf-8", errors="replace") as f:
                        lines.extend(f.read().splitlines()[-120:])
            except OSError:
                pass

    if shutil.which("coredumpctl"):
        try:
            proc = subprocess.run(
                ["coredumpctl", "list", "--no-pager", "--since", "30 min ago"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
                errors="replace",
            )
            if proc.stdout:
                lines.extend(proc.stdout.splitlines()[-40:])
        except Exception:
            pass

    if shutil.which("journalctl"):
        try:
            proc = subprocess.run(
                ["journalctl", "--since", "30 min ago", "--no-pager", "-n", "120"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
                errors="replace",
            )
            if proc.stdout:
                lines.extend(proc.stdout.splitlines())
        except Exception:
            pass

    return [ln for ln in lines if ERROR_LOG_PATTERNS.search(ln)]


def _parse_desktop_exec(desktop_file: str) -> str:
    try:
        with open(desktop_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Exec="):
                    val = line.split("=", 1)[1].strip()
                    parts = shlex.split(val)
                    for tok in parts:
                        if not tok.startswith("%"):
                            return tok
                    break
    except Exception:
        pass
    return ""


def _scan_download_dirs(
    pool: Dict[str, Dict[str, Any]],
    desktop_ctx: Dict[str, Any],
    recent_hours: int,
) -> None:
    home = desktop_ctx.get("home") or ""
    if not home or not os.path.isdir(home):
        return
    now = time.time()
    cutoff = now - max(1, recent_hours) * 3600

    for sub in APP_DOWNLOAD_SUBDIRS:
        base_dir = os.path.join(home, sub)
        if not os.path.isdir(base_dir):
            continue
        for root, dirs, files in os.walk(base_dir):
            rel_depth = 0 if root == base_dir else len(os.path.relpath(root, base_dir).split(os.sep))
            if rel_depth >= 2:
                dirs[:] = []
            for fn in files:
                fp = os.path.join(root, fn)
                low = fn.lower()
                if fn.startswith("eulerdoctor-") or low.endswith(".fixed.sh"):
                    continue
                if low.endswith(".desktop"):
                    exec_target = _parse_desktop_exec(fp)
                    if exec_target and exec_target.startswith(home):
                        fp = exec_target
                        low = os.path.basename(fp).lower()
                    else:
                        continue

                is_appimage = low.endswith(".appimage")
                is_script = low.endswith((".sh", ".py", ".run", ".bin"))
                if not is_appimage and not is_script:
                    if low.endswith((".so", ".o", ".a", ".zip", ".tar", ".gz", ".deb", ".rpm", ".txt", ".md", ".pdf", ".png", ".jpg")):
                        continue
                    if not os.access(fp, os.X_OK) or not _is_elf_file(fp):
                        continue

                cand = _ensure_candidate(pool, fp, desktop_ctx, is_appimage_proc=is_appimage)
                if cand is None:
                    continue

                age = max(0.0, now - cand["mtime"]) if cand["mtime"] else 999999.0
                if is_appimage:
                    _add_reason(cand, "download_dir", f"在 {sub}/ 发现 AppImage 软件", 25)
                else:
                    _add_reason(cand, "download_dir", f"在 {sub}/ 发现可执行软件", 15)

                if cand["mtime"] >= cutoff:
                    recency_bonus = 25 if age <= 1800 else (16 if age <= 14400 else 8)
                    _add_reason(cand, "recent_download", f"最近修改/下载于 {cand['mtime_str']}", recency_bonus)

                if not cand["executable"]:
                    _add_reason(cand, "missing_exec_bit", "缺少可执行权限 (+x)", 25)


def _scan_shell_history(pool: Dict[str, Dict[str, Any]], desktop_ctx: Dict[str, Any]) -> None:
    home = desktop_ctx.get("home") or ""
    if not home:
        return
    search_dirs = [home] + [os.path.join(home, sub) for sub in APP_DOWNLOAD_SUBDIRS]
    for hist_name in (".bash_history", ".zsh_history"):
        hp = os.path.join(home, hist_name)
        if not os.path.isfile(hp):
            continue
        try:
            with open(hp, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()[-40:]
        except OSError:
            continue
        for raw_ln in reversed(lines):
            ln = raw_ln.split(";", 1)[-1].strip() if hist_name == ".zsh_history" and raw_ln.startswith(":") else raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            try:
                toks = shlex.split(ln)
            except ValueError:
                toks = ln.split()
            if not toks:
                continue
            cmd_tok = toks[0]
            if cmd_tok in ("sudo", "env", "LIBGL_ALWAYS_SOFTWARE=1", "bash", "sh") and len(toks) > 1:
                for t in toks[1:]:
                    if "=" not in t and not t.startswith("-"):
                        cmd_tok = t
                        break
            resolved = ""
            if cmd_tok.startswith("/"):
                resolved = cmd_tok
            elif cmd_tok.startswith("./"):
                rel = cmd_tok[2:]
                for d in search_dirs:
                    cand_p = os.path.join(d, rel)
                    if os.path.isfile(cand_p):
                        resolved = cand_p
                        break
            if resolved:
                cand = _ensure_candidate(pool, resolved, desktop_ctx)
                if cand is not None:
                    _add_reason(cand, "shell_history", f"近期终端曾尝试运行: {os.path.basename(resolved)}", 30)


def scan_candidate_apps(
    desktop_ctx: Optional[Dict[str, Any]] = None,
    recent_hours: int = 72,
    max_candidates: int = 10,
) -> List[Dict[str, Any]]:
    """
    自动扫描桌面用户最近下载/运行并可能出错的软件候选列表，按可疑度从高到低排序。
    """
    ctx = desktop_ctx or detect_desktop_context()
    pool: Dict[str, Dict[str, Any]] = {}

    _scan_running_processes(pool, ctx)
    _scan_download_dirs(pool, ctx, recent_hours=recent_hours)
    _scan_shell_history(pool, ctx)

    err_lines = _read_recent_error_lines(ctx)
    if err_lines:
        for cand in pool.values():
            name_low = cand["name"].lower()
            stem_low = cand["display_name"].lower()
            matched = [ln for ln in err_lines if name_low in ln.lower() or (len(stem_low) >= 4 and stem_low in ln.lower())]
            if matched:
                cand["log_clues"] = matched[-3:]
                _add_reason(cand, "system_logs", "系统/桌面错误日志中出现崩溃或加载异常线索", 45)

    ranked = sorted(
        pool.values(),
        key=lambda c: (int(c.get("score") or 0), float(c.get("mtime") or 0.0)),
        reverse=True,
    )
    return ranked[:max_candidates]


def build_traced_command(
    candidate: Dict[str, Any],
    desktop_ctx: Dict[str, Any],
    env_patch: Optional[Dict[str, str]] = None,
    app_args: Optional[List[str]] = None,
    override_exec_path: str = "",
) -> List[str]:
    """构造在桌面用户图形会话中受 eBPF 追踪的执行命令行。"""
    target_path = override_exec_path or candidate["path"]
    safe_args = ai_doctor.sanitize_app_args(app_args or [])
    env_pairs: List[str] = []
    if desktop_ctx.get("display"):
        env_pairs.append(f"DISPLAY={desktop_ctx['display']}")
    if desktop_ctx.get("wayland_display"):
        env_pairs.append(f"WAYLAND_DISPLAY={desktop_ctx['wayland_display']}")
    if desktop_ctx.get("xauthority"):
        env_pairs.append(f"XAUTHORITY={desktop_ctx['xauthority']}")
    if desktop_ctx.get("xdg_runtime_dir"):
        env_pairs.append(f"XDG_RUNTIME_DIR={desktop_ctx['xdg_runtime_dir']}")
    if desktop_ctx.get("dbus_address"):
        env_pairs.append(f"DBUS_SESSION_BUS_ADDRESS={desktop_ctx['dbus_address']}")

    env_pairs.append(f"LD_LIBRARY_PATH={healer_sandbox.SANDBOX_LIB_DIR}")
    if env_patch:
        for k, v in env_patch.items():
            if k == "LD_LIBRARY_PATH" and v:
                env_pairs[-1] = f"LD_LIBRARY_PATH={v}:{healer_sandbox.SANDBOX_LIB_DIR}"
            elif v is not None and str(v) != "":
                env_pairs.append(f"{k}={v}")

    user = (desktop_ctx.get("user") or "").strip()
    is_root = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root and user and user != "root" and shutil.which("runuser"):
        return ["runuser", "-u", user, "--", "env", *env_pairs, target_path, *safe_args]
    if env_pairs:
        return ["env", *env_pairs, target_path, *safe_args]
    return [target_path, *safe_args]


def _trace_with_visual_probe(
    candidate: Dict[str, Any],
    desktop_ctx: Dict[str, Any],
    env_patch: Optional[Dict[str, str]] = None,
    app_args: Optional[List[str]] = None,
    override_exec_path: str = "",
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """追踪目标进程，并在 GUI 采样窗口即将结束前抓拍 X11 活体窗口像素。"""
    is_gui = bool(candidate.get("is_gui"))
    is_appimage = (
        str(candidate.get("path") or "").lower().endswith(".appimage")
        or candidate.get("kind") == "AppImage"
    )
    timeout_sec = 14 if (is_gui and is_appimage) else (12 if is_gui else 15)
    visual_holder: Dict[str, Any] = {}
    target_real = os.path.realpath(str(candidate.get("path") or "")) if candidate.get("path") else ""

    def _collect_pids(live_pids: Any) -> List[int]:
        pid_set = {int(p) for p in (live_pids or []) if int(p) > 0}
        if os.name == "posix" and os.path.isdir("/proc") and target_real:
            for proc_dir in glob.glob("/proc/[0-9]*"):
                base = os.path.basename(proc_dir)
                if not base.isdigit():
                    continue
                pid = int(base)
                penv = _read_proc_environ(pid)
                app_p = (penv.get("APPIMAGE") or "").strip()
                if app_p and os.path.realpath(app_p) == target_real:
                    pid_set.add(pid)
        return sorted(pid_set)

    def _hook(live_pids: Any) -> None:
        if not is_gui:
            return
        app_hint = str(candidate.get("display_name") or candidate.get("name") or "")
        rep = privileged_healer.inspect_x11_window_visual(
            _collect_pids(live_pids),
            desktop_ctx=desktop_ctx,
            app_hint=app_hint,
        )
        if rep.get("checked") and (not rep.get("window_found") or rep.get("is_blank_or_black")):
            time.sleep(1.0)
            rep2 = privileged_healer.inspect_x11_window_visual(
                _collect_pids(live_pids),
                desktop_ctx=desktop_ctx,
                app_hint=app_hint,
            )
            if rep2.get("checked"):
                rep = rep2
        visual_holder["report"] = rep

    tr = ebpf_tracer.run_with_ebpf_trace(
        build_traced_command(
            candidate,
            desktop_ctx,
            env_patch=env_patch,
            app_args=app_args,
            override_exec_path=override_exec_path,
        ),
        env_extra=env_patch,
        timeout_sec=timeout_sec,
        pre_timeout_hook=_hook if is_gui else None,
    )
    return tr, visual_holder.get("report")


def evaluate_trace_health(
    trace_res: Dict[str, Any],
    candidate: Optional[Dict[str, Any]] = None,
    visual_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    综合退出码、采样超时标记、eBPF 事件、stdout/stderr 与 X11 活体画面像素判定应用是否健康。
    """
    exit_code = trace_res.get("exit_code")
    timed_out = bool(trace_res.get("timed_out"))
    stdout = str(trace_res.get("stdout") or "")
    stderr = str(trace_res.get("stderr") or "")
    combined_raw = f"{stdout}\n{stderr}"
    combined_low = combined_raw.lower()
    events = [e for e in (trace_res.get("kernel_events") or []) if isinstance(e, dict)]

    reasons: List[str] = []
    missing_libs: List[str] = []
    missing_module = ""
    dri_driver = ""
    category = "HEALTHY"

    signals = [
        ev for ev in events
        if str(ev.get("syscall")) == "signal"
        and not (timed_out and ev.get("errno_code") in (-9, -15))
    ]
    if signals:
        sig_str = str(signals[0].get("target") or signals[0].get("errno_str") or "SIGNAL")
        reasons.append(f"内核捕获致命信号 {sig_str}")
        category = "FATAL_SIGNAL"

    for ev in events:
        sc = str(ev.get("syscall") or "")
        target = str(ev.get("target") or "")
        code = ev.get("errno_code")
        if target.startswith(healer_sandbox.SANDBOX_DIR):
            continue
        if sc == "execve" and code in (-13, -1):
            reasons.append(f"execve({target}) 返回权限拒绝 ({code})")
            if category == "HEALTHY":
                category = "PERMISSION_DENIED"
        elif code == -2 and "_dri.so" in target.lower():
            dri_driver = os.path.basename(target)
            reasons.append(f"Mesa DRI 驱动加载失败: {target} (-ENOENT)")
            category = "GRAPHICS_DRI"
        elif code == -2 and ".so" in target and not ai_doctor._is_python_internal(os.path.basename(target)):
            lib_name = os.path.basename(target)
            if lib_name not in missing_libs:
                missing_libs.append(lib_name)

    if any(
        tok in combined_low
        for tok in (
            "running as root without --no-sandbox",
            "suid sandbox helper binary",
            "setuid_sandbox",
            "no usable sandbox",
            "chrome-sandbox",
        )
    ):
        reasons.append("Electron/Chromium 沙箱权限或 SUID Helper 受限")
        if category in ("HEALTHY", "FATAL_SIGNAL") and (
            not signals or signals[0].get("errno_code") == -6 or "sigabrt" in str(signals[0].get("target") or "").lower()
        ):
            category = "ELECTRON_SANDBOX"

    if any(
        tok in combined_low
        for tok in (
            "could not load the qt platform plugin",
            "could not find the qt platform plugin",
            "qt.qpa.plugin",
            "libxcb-cursor.so",
        )
    ):
        reasons.append("Qt 平台插件 (xcb) 或相关 XCB 依赖缺失")
        if category in ("HEALTHY", "FATAL_SIGNAL") and (
            not signals or signals[0].get("errno_code") == -6 or "sigabrt" in str(signals[0].get("target") or "").lower()
        ):
            category = "QT_PLATFORM_PLUGIN"

    py_mod_m = re.search(
        r"(?:ModuleNotFoundError|ImportError):\s*No module named ['\"]?([A-Za-z0-9_.-]+)['\"]?",
        combined_raw,
    )
    if py_mod_m:
        missing_module = py_mod_m.group(1)
        reasons.append(f"Python 缺少运行模块: {missing_module}")
        if category == "HEALTHY":
            category = "PYTHON_MISSING_MODULE"

    node_mod_m = re.search(r"Cannot find module ['\"]([^'\"]+)['\"]", combined_raw)
    if node_mod_m and not missing_module:
        missing_module = node_mod_m.group(1)
        reasons.append(f"Node.js 缺少依赖模块: {missing_module}")
        if category == "HEALTHY":
            category = "NODE_MISSING_MODULE"

    if any(
        tok in combined_low
        for tok in (
            "bad interpreter",
            "^m: bad interpreter",
            "/usr/bin/env: 'bash\r'",
            "/usr/bin/env: 'python3\r'",
            "cannot execute: required file not found",
        )
    ):
        reasons.append("脚本换行符 (CRLF) 或 Shebang 解释器路径无效")
        if category == "HEALTHY":
            category = "BAD_INTERPRETER"

    if re.search(r"(?:GLIBCXX_3\.4\.\d+|CXXABI_1\.3\.\d+)[^\n]*not found", combined_raw):
        reasons.append("C++ 运行库 libstdc++ / GLIBCXX ABI 版本冲突")
        if category == "HEALTHY":
            category = "GLIBCXX_CONFLICT"

    if exit_code == 127 and ("command not found" in combined_low or "not found" in combined_low):
        reasons.append("脚本或程序依赖的外部命令未安装 (exit 127)")
        if category == "HEALTHY":
            category = "COMMAND_NOT_FOUND"

    if any(tok in combined_low for tok in DRI_ERR_PATTERNS):
        if not dri_driver:
            m = re.search(r"([a-zA-Z0-9_.-]+_dri\.so)", combined_raw)
            if m:
                dri_driver = m.group(1)
        reasons.append(f"图形渲染驱动初始化失败 ({dri_driver or 'Mesa/OpenGL'})")
        if category == "HEALTHY":
            category = "GRAPHICS_DRI"

    if any(tok in combined_low for tok in FUSE_ERR_PATTERNS):
        reasons.append("AppImage FUSE 运行环境缺失")
        if category == "HEALTHY":
            category = "APPIMAGE_FUSE"

    if any(tok in combined_low for tok in ("libsecret error", "failed to unlock the keyring", "org.freedesktop.secrets", "gnome-keyring")):
        reasons.append("桌面密钥环 / Libsecret 服务未就绪")
        if category == "HEALTHY":
            category = "KEYRING_ERROR"

    benign_warning_re = re.compile(
        r"(?:mesa-loader.*_dri\.so|glx:\s*failed to create dri3 screen|libgl error:\s*failed to load driver|"
        r"gtk-warning|at-spi|fontconfig warning|dbusmenu-glib-warning)",
        re.IGNORECASE,
    )
    non_dri_combined_low = "\n".join(
        ln for ln in combined_low.splitlines() if not benign_warning_re.search(ln)
    )
    if any(tok in non_dri_combined_low for tok in ("platformexception", "unhandled exception", "failed to load dynamic library", "cannot open shared object file")):
        reasons.append("运行时标准输出/错误捕获动态库或平台异常")
        if category == "HEALTHY":
            category = "RUNTIME_EXCEPTION"

    if "permission denied" in combined_low:
        reasons.append("文件或执行权限不足 (Permission denied)")
        if category == "HEALTHY":
            category = "PERMISSION_DENIED"

    if missing_libs and category in ("HEALTHY", "MISSING_LIB"):
        if exit_code not in (0, None) or "cannot open shared object file" in combined_low or "failed to load dynamic library" in combined_low:
            reasons.append(f"缺失动态库: {', '.join(missing_libs[:3])}")
            category = "MISSING_LIB"

    if visual_report and visual_report.get("window_found") and visual_report.get("is_blank_or_black"):
        br = visual_report.get("black_ratio", 1.0)
        uc = visual_report.get("unique_colors", 1)
        reasons.append(f"X11 画面检测确认应用窗口仍为纯黑/空白 (black_ratio={br}, unique_colors={uc})")
        if category == "HEALTHY":
            category = "GUI_BLACK_SCREEN"

    is_gui = bool((candidate or {}).get("is_gui"))
    visual_confirmed_ok = bool(
        visual_report
        and visual_report.get("checked")
        and visual_report.get("window_found")
        and not visual_report.get("is_blank_or_black")
    )
    # 虚拟机中 Mesa 在切到 llvmpipe 前仍会探测 zink_dri.so 并打印无害警告；
    # 只要 X11 活体画面已确认正常渲染且无崩溃/密钥环/异常报错，不应把良性驱动/GTK探测警告判为故障。
    if (
        is_gui
        and visual_confirmed_ok
        and (timed_out or exit_code == 0)
        and category == "GRAPHICS_DRI"
        and not signals
        and "cannot open shared object file" not in non_dri_combined_low
        and "failed to load dynamic library" not in non_dri_combined_low
    ):
        reasons = []
        category = "HEALTHY"

    if not reasons and not timed_out and exit_code not in (0, None):
        reasons.append(f"进程异常退出 (ExitCode {exit_code})")
        category = "EXIT_NONZERO"

    if reasons:
        healthy = False
    elif exit_code == 0:
        healthy = True
    elif timed_out and (is_gui or not signals):
        healthy = True
    else:
        healthy = False

    return {
        "healthy": healthy,
        "failure_category": "HEALTHY" if healthy else category,
        "failure_reasons": reasons,
        "detected_dri_driver": dri_driver,
        "detected_missing_libs": missing_libs,
        "detected_missing_module": missing_module,
        "visual_report": visual_report,
    }


def build_persistent_launcher_actions(
    candidate: Dict[str, Any],
    desktop_ctx: Dict[str, Any],
    runtime_env: Dict[str, str],
    needs_sandbox_lib: bool = False,
    app_args: Optional[List[str]] = None,
    override_exec_path: str = "",
    ensure_keyring: bool = False,
) -> Tuple[List[Dict[str, Any]], str, str]:
    """
    通过白名单原语（WRITE_CONF + CHMOD_FIX）生成可回滚的兼容启动器与桌面快捷方式，
    让用户在桌面双击即可直接用修复后的环境运行软件。
    """
    clean_env = ai_doctor.sanitize_runtime_env(runtime_env)
    safe_args = ai_doctor.sanitize_app_args(app_args or [])
    if not clean_env and not needs_sandbox_lib and not safe_args and not override_exec_path and not ensure_keyring:
        return [], "", ""

    target_path = override_exec_path or candidate["path"]
    slug = _slugify(candidate["path"])
    launcher_dir = posixpath.join(healer_sandbox.SANDBOX_DIR, "launchers")
    launcher_path = posixpath.join(launcher_dir, f"{slug}.sh")

    lines = [
        "#!/usr/bin/env bash",
        "# Generated by EulerDoctor (reversible via rollback_transaction)",
    ]
    if ensure_keyring:
        lines.append('export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}"')
        lines.append(
            'mkdir -p "${HOME}/.local/share/keyrings" && chmod 700 "${HOME}/.local/share/keyrings" && '
            '[ -s "${HOME}/.local/share/keyrings/Default_keyring.keyring" ] || '
            'printf "[keyring]\\ndisplay-name=Default keyring\\nctime=1700000000\\nmtime=0\\nlock-on-idle=false\\nlock-after=false\\n" '
            '> "${HOME}/.local/share/keyrings/Default_keyring.keyring"; '
            'printf "Default_keyring" > "${HOME}/.local/share/keyrings/default"; '
            'chmod 600 "${HOME}/.local/share/keyrings/Default_keyring.keyring" "${HOME}/.local/share/keyrings/default" 2>/dev/null || true'
        )
        lines.append(
            'if command -v gnome-keyring-daemon >/dev/null 2>&1; then '
            'gnome-keyring-daemon --replace --daemonize --components=secrets >/dev/null 2>&1 || '
            'printf "\\n" | gnome-keyring-daemon --unlock --daemonize --components=secrets >/dev/null 2>&1 || true; fi'
        )
    for k, v in sorted(clean_env.items()):
        lines.append(f"export {k}={shlex.quote(v)}")
    if needs_sandbox_lib:
        lines.append(
            f'export LD_LIBRARY_PATH="{healer_sandbox.SANDBOX_LIB_DIR}${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}"'
        )
    args_str = (" " + " ".join(shlex.quote(a) for a in safe_args)) if safe_args else ""
    lines.append(f"exec {shlex.quote(target_path)}{args_str} \"$@\"")
    wrapper_content = "\n".join(lines) + "\n"

    actions: List[Dict[str, Any]] = [
        {
            "action_type": "WRITE_CONF",
            "params": {"path": launcher_path, "content": wrapper_content},
            "risk_level": "LOW",
        },
        {
            "action_type": "CHMOD_FIX",
            "params": {"path": launcher_path, "mode": "0755"},
            "risk_level": "LOW",
        },
    ]

    home = (desktop_ctx.get("home") or "").strip()
    desktop_shortcut = ""
    if home and home.startswith("/home/"):
        disp = candidate.get("display_name") or candidate.get("name") or "App"
        desktop_body = (
            "[Desktop Entry]\n"
            "Type=Application\n"
            f"Name={disp} (EulerDoctor已修复)\n"
            "Comment=由 EulerDoctor 自动修复兼容环境并安全托管启动\n"
            f"Exec={shlex.quote(launcher_path)}\n"
            "Terminal=false\n"
            "Categories=Utility;\n"
        )
        app_entry = posixpath.join(home, ".local", "share", "applications", f"eulerdoctor-{slug}.desktop")
        actions.extend(
            [
                {
                    "action_type": "WRITE_CONF",
                    "params": {"path": app_entry, "content": desktop_body},
                    "risk_level": "LOW",
                },
                {
                    "action_type": "CHMOD_FIX",
                    "params": {"path": app_entry, "mode": "0755"},
                    "risk_level": "LOW",
                },
            ]
        )

        desk_dir = ""
        for dname in ("桌面", "Desktop"):
            cand_dir = os.path.join(home, dname)
            if os.path.isdir(cand_dir):
                desk_dir = posixpath.join(home, dname)
                break
        if desk_dir:
            desktop_shortcut = posixpath.join(desk_dir, f"eulerdoctor-{slug}.desktop")
            actions.extend(
                [
                    {
                        "action_type": "WRITE_CONF",
                        "params": {"path": desktop_shortcut, "content": desktop_body},
                        "risk_level": "LOW",
                    },
                    {
                        "action_type": "CHMOD_FIX",
                        "params": {"path": desktop_shortcut, "mode": "0755"},
                        "risk_level": "LOW",
                    },
                ]
            )

    if clean_env.get("LIBGL_ALWAYS_SOFTWARE") == "1":
        profile_script = (
            "# Generated by EulerDoctor (reversible via rollback_transaction)\n"
            "export LIBGL_ALWAYS_SOFTWARE=1\n"
            "export GALLIUM_DRIVER=llvmpipe\n"
        )
        actions.append(
            {
                "action_type": "WRITE_CONF",
                "params": {"path": "/etc/profile.d/eulerdoctor-mesa-sw.sh", "content": profile_script},
                "risk_level": "LOW",
            }
        )

    return actions, launcher_path, desktop_shortcut


def stop_candidate_processes(candidate: Dict[str, Any]) -> List[int]:
    """安全终止目标软件残留的旧异常实例（跳过所有受保护系统进程）。"""
    stopped: List[int] = []
    pids = [int(p) for p in (candidate.get("running_pids") or []) if int(p) > 1]
    if not pids:
        return stopped
    for pid in pids:
        if healer_sandbox._is_protected_pid(pid):
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            stopped.append(pid)
        except OSError:
            pass
    if stopped:
        time.sleep(0.3)
        for pid in stopped:
            try:
                os.kill(pid, 0)
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    return stopped


def launch_repaired_app(
    candidate: Dict[str, Any],
    desktop_ctx: Optional[Dict[str, Any]] = None,
    env_patch: Optional[Dict[str, str]] = None,
    launcher_path: str = "",
) -> Dict[str, Any]:
    """在桌面用户图形会话中脱离终端自动拉起修复后的应用。"""
    ctx = desktop_ctx or detect_desktop_context()
    if launcher_path and os.path.isfile(launcher_path):
        user = (ctx.get("user") or "").strip()
        env_args = []
        for ek, pk in (
            ("DISPLAY", "display"),
            ("WAYLAND_DISPLAY", "wayland_display"),
            ("XAUTHORITY", "xauthority"),
            ("XDG_RUNTIME_DIR", "xdg_runtime_dir"),
            ("DBUS_SESSION_BUS_ADDRESS", "dbus_address"),
        ):
            if ctx.get(pk):
                env_args.append(f"{ek}={ctx[pk]}")
        is_root = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
        if is_root and user and user != "root" and shutil.which("runuser"):
            cmd = ["runuser", "-u", user, "--", "env", *env_args, launcher_path]
        else:
            cmd = ["env", *env_args, launcher_path] if env_args else [launcher_path]
    else:
        cmd = build_traced_command(candidate, ctx, env_patch=env_patch)

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {
            "launched": True,
            "pid": proc.pid,
            "cmd": " ".join(cmd),
            "message": f"已在桌面会话 ({ctx.get('user')} / {ctx.get('display') or ctx.get('wayland_display') or 'default'}) 自动启动 {candidate.get('name')} (PID {proc.pid})",
        }
    except Exception as exc:
        return {
            "launched": False,
            "pid": 0,
            "cmd": " ".join(cmd),
            "message": f"自动拉起失败：{type(exc).__name__}: {exc}",
        }


def _select_target_and_initial_trace(
    candidates: List[Dict[str, Any]],
    desktop_ctx: Dict[str, Any],
    target_path: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    if target_path:
        pool: Dict[str, Dict[str, Any]] = {}
        explicit = _ensure_candidate(pool, target_path, desktop_ctx)
        if explicit is None:
            explicit = {
                "id": _slugify(target_path),
                "name": os.path.basename(target_path),
                "display_name": os.path.basename(target_path),
                "path": target_path,
                "kind": "Binary",
                "is_gui": target_path.lower().endswith(".appimage"),
                "owner": desktop_ctx.get("user", "student"),
                "executable": os.path.exists(target_path) and os.access(target_path, os.X_OK),
                "running_pids": [],
                "mtime": 0.0,
                "mtime_str": "",
                "score": 100,
                "sources": ["explicit"],
                "reasons": ["指定待诊断软件"],
                "log_clues": [],
            }
        tr, vis = _trace_with_visual_probe(explicit, desktop_ctx)
        hl = evaluate_trace_health(tr, explicit, visual_report=vis)
        if explicit.get("running_pids") and hl["healthy"] and not tr.get("timed_out") and not tr.get("stderr"):
            stop_candidate_processes(explicit)
            tr, vis = _trace_with_visual_probe(explicit, desktop_ctx)
            hl = evaluate_trace_health(tr, explicit, visual_report=vis)
        return explicit, tr, hl, vis

    first_quad: Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[Dict[str, Any]], Optional[Dict[str, Any]]] = (
        None, None, None, None
    )
    for cand in candidates[:3]:
        tr, vis = _trace_with_visual_probe(cand, desktop_ctx)
        hl = evaluate_trace_health(tr, cand, visual_report=vis)
        # 若为单实例 GUI 应用（旧黑屏窗口还在跑导致新拉起立即 exit 0 退出），先终止旧实例再重抓一次
        if cand.get("running_pids") and hl["healthy"] and not tr.get("timed_out") and not tr.get("stderr"):
            stop_candidate_processes(cand)
            tr, vis = _trace_with_visual_probe(cand, desktop_ctx)
            hl = evaluate_trace_health(tr, cand, visual_report=vis)
        if first_quad[0] is None:
            first_quad = (cand, tr, hl, vis)
        if not hl["healthy"]:
            return cand, tr, hl, vis
    return first_quad


def run_auto_doctor(
    api_key: str = "",
    target_path: str = "",
    auto_heal: bool = True,
    auto_launch: bool = True,
    max_rounds: int = 5,
    allow_privileged: bool = True,
    max_total_sec: int = 420,
) -> Dict[str, Any]:
    """
    零命令行全自动急诊主流程：
    自动发现出错软件 -> eBPF + X11像素取证 -> 深度应用体检 -> AI 多轮高权限修复 -> 自动验证与拉起。
    """
    capped_rounds = max(1, int(max_rounds))
    _update_auto_progress(
        "init",
        "正在识别桌面会话与异常软件候选...",
        running=True,
        target=os.path.basename(target_path) if target_path else "",
        round_num=0,
        max_rounds=capped_rounds,
        status="RUNNING",
        reset_steps=True,
    )
    started_at = time.time()
    deadline_ts = started_at + max(15, int(max_total_sec))
    try:
        res = _run_auto_doctor_core(
            api_key=api_key,
            target_path=target_path,
            auto_heal=auto_heal,
            auto_launch=auto_launch,
            max_rounds=capped_rounds,
            allow_privileged=allow_privileged,
            started_at=started_at,
            deadline_ts=deadline_ts,
            max_total_sec=max_total_sec,
        )
        _update_auto_progress(
            "done",
            str(res.get("summary") or res.get("status") or "完成"),
            running=False,
            status=str(res.get("status") or "DONE"),
        )
        return res
    except Exception as exc:
        _update_auto_progress(
            "error",
            f"全自动急诊异常中断: {type(exc).__name__}: {exc}",
            running=False,
            status="ERROR",
        )
        raise
    finally:
        with _AUTO_PROGRESS_LOCK:
            _AUTO_PROGRESS["running"] = False
            if _AUTO_PROGRESS.get("started_at"):
                _AUTO_PROGRESS["elapsed_sec"] = round(
                    max(0.0, time.time() - float(_AUTO_PROGRESS["started_at"])), 1
                )


def _run_auto_doctor_core(
    *,
    api_key: str,
    target_path: str,
    auto_heal: bool,
    auto_launch: bool,
    max_rounds: int,
    allow_privileged: bool,
    started_at: float,
    deadline_ts: float,
    max_total_sec: int,
) -> Dict[str, Any]:
    desktop_ctx = detect_desktop_context()
    candidates = scan_candidate_apps(desktop_ctx=desktop_ctx)

    if target_path and not any(os.path.realpath(c["path"]) == os.path.realpath(target_path) for c in candidates if os.path.exists(target_path)):
        pool: Dict[str, Dict[str, Any]] = {}
        extra = _ensure_candidate(pool, target_path, desktop_ctx)
        if extra:
            candidates = [extra, *candidates]

    if not candidates and not target_path:
        return {
            "status": "NO_CANDIDATE",
            "summary": "未在桌面会话或下载目录检测到可疑的异常软件，系统当前状态正常。",
            "desktop_context": desktop_ctx,
            "candidates": [],
            "selected_target": None,
            "deep_forensics": None,
            "visual_report": None,
            "rounds": [],
            "initial_trace": None,
            "openeuler_probe": None,
            "ai_diagnosis": None,
            "healing_action": None,
            "verification_trace": None,
            "tx_id": "",
            "tx_ids": [],
            "env_patch": {},
            "app_args": [],
            "privileged_logs": [],
            "launcher_path": "",
            "desktop_shortcut": "",
            "launch_result": None,
            "elapsed_sec": round(time.time() - started_at, 1),
            "budget_exhausted": False,
        }

    _update_auto_progress("initial_trace", "正在挂载 eBPF 探针并抓拍窗口初始画面...")
    selected, cur_trace, cur_health, cur_visual = _select_target_and_initial_trace(
        candidates, desktop_ctx, target_path=target_path
    )
    if selected is None or cur_trace is None or cur_health is None:
        return {
            "status": "NO_CANDIDATE",
            "summary": "未找到可追踪的目标软件。",
            "desktop_context": desktop_ctx,
            "candidates": candidates,
            "selected_target": None,
            "deep_forensics": None,
            "visual_report": None,
            "rounds": [],
            "initial_trace": None,
            "openeuler_probe": None,
            "ai_diagnosis": None,
            "healing_action": None,
            "verification_trace": None,
            "tx_id": "",
            "tx_ids": [],
            "env_patch": {},
            "app_args": [],
            "privileged_logs": [],
            "launcher_path": "",
            "desktop_shortcut": "",
            "launch_result": None,
            "elapsed_sec": round(time.time() - started_at, 1),
            "budget_exhausted": False,
        }

    target_name = str(selected.get("name") or target_path or "目标应用")
    _update_auto_progress(
        "deep_forensics",
        f"正在对 {target_name} 执行深度依赖与图形环境体检...",
        target=target_name,
    )
    initial_trace = cur_trace
    deep_forensics = privileged_healer.deep_inspect_app(selected, desktop_ctx) if allow_privileged else {}
    rounds_log: List[Dict[str, Any]] = []
    previous_rounds_summary: List[Dict[str, Any]] = []
    tx_ids: List[str] = []
    accumulated_env: Dict[str, str] = {}
    accumulated_args: List[str] = []
    override_exec_path = ""
    last_probe: Optional[Dict[str, Any]] = None
    last_diag: Optional[Dict[str, Any]] = None
    last_heal: Optional[Dict[str, Any]] = None
    privileged_logs: List[str] = []
    launcher_path = ""
    desktop_shortcut = ""
    needs_sandbox_lib = False
    budget_exhausted = False

    if cur_health["healthy"]:
        last_probe = openeuler_probe.probe_openeuler_context(cur_trace)
        last_diag = ai_doctor.generate_ai_diagnosis(cur_trace, last_probe, api_key=api_key, target_context=selected)
        return {
            "status": "HEALTHY",
            "summary": f"已自动检测 {selected['name']}，运行健康，画面正常渲染。",
            "desktop_context": desktop_ctx,
            "candidates": candidates,
            "selected_target": selected,
            "deep_forensics": deep_forensics,
            "visual_report": cur_visual,
            "rounds": rounds_log,
            "initial_trace": initial_trace,
            "openeuler_probe": last_probe,
            "ai_diagnosis": last_diag,
            "healing_action": None,
            "verification_trace": cur_trace,
            "tx_id": "",
            "tx_ids": [],
            "env_patch": {},
            "app_args": [],
            "privileged_logs": [],
            "launcher_path": "",
            "desktop_shortcut": "",
            "launch_result": None,
            "elapsed_sec": round(time.time() - started_at, 1),
            "budget_exhausted": False,
        }

    final_status = "DETECTED"
    verify_trace: Optional[Dict[str, Any]] = None
    seen_plan_sigs = set()

    def _plan_signature(plan_obj: Dict[str, Any]) -> Tuple[Any, ...]:
        raw_acts = [
            (str((a or {}).get("action_type") or "").upper(), tuple(sorted(((a or {}).get("params") or {}).items())))
            for a in (plan_obj.get("repair_actions") or [])
            if str((a or {}).get("action_type", "")).upper().strip() not in ("", "NONE")
        ]
        cmds_sig = tuple(
            str((c or {}).get("cmd") or "").strip()
            for c in (plan_obj.get("privileged_commands") or [])
            if isinstance(c, dict)
        )
        env_sig = tuple(sorted(ai_doctor.sanitize_runtime_env(plan_obj.get("runtime_env")).items()))
        args_sig = tuple(ai_doctor.sanitize_app_args(plan_obj.get("app_args")))
        ov_sig = str(plan_obj.get("override_exec_path") or "").strip()
        return (cmds_sig, env_sig, args_sig, ov_sig, tuple(raw_acts))

    for round_idx in range(1, max(1, int(max_rounds)) + 1):
        if round_idx > 1 and time.time() >= deadline_ts:
            budget_exhausted = True
            _update_auto_progress(
                "budget",
                f"达到总耗时预算上限 ({max_total_sec}s)，提前结束并返回已完成轮次结果",
                round_num=round_idx - 1,
            )
            final_status = "FAILED"
            break

        _update_auto_progress(
            "probe",
            f"第 {round_idx}/{max_rounds} 轮：正在汇总环境探针与 RAG 匹配...",
            round_num=round_idx,
        )
        probe_res = openeuler_probe.probe_openeuler_context(cur_trace)
        target_ctx = {
            "name": selected.get("name"),
            "path": selected.get("path"),
            "kind": selected.get("kind"),
            "is_gui": selected.get("is_gui"),
            "desktop_user": desktop_ctx.get("user"),
            "display": desktop_ctx.get("display"),
            "log_clues": selected.get("log_clues") or [],
            "round": round_idx,
        }
        _update_auto_progress(
            "ai_plan",
            f"第 {round_idx}/{max_rounds} 轮：AI 正在规划修复方案...",
            round_num=round_idx,
        )
        diag = ai_doctor.generate_agentic_repair_plan(
            cur_trace,
            probe_res,
            api_key=api_key,
            target_context=target_ctx,
            deep_forensics=deep_forensics,
            visual_report=cur_visual,
            previous_rounds=previous_rounds_summary,
            allow_privileged=allow_privileged,
        )
        plan_sig = _plan_signature(diag)
        if (
            round_idx > 1
            and plan_sig in seen_plan_sigs
            and allow_privileged
            and cur_health.get("failure_category") != "FATAL_SIGNAL"
        ):
            fb_diag = ai_doctor._fallback_hypothesis_step(
                cur_trace,
                probe_res,
                target_ctx,
                deep_forensics,
                cur_visual,
                previous_rounds_summary,
                allow_privileged=True,
            )
            fb_sig = _plan_signature(fb_diag)
            if fb_sig != plan_sig and any(fb_sig):
                diag = fb_diag
                plan_sig = fb_sig
        seen_plan_sigs.add(plan_sig)

        last_probe = probe_res
        last_diag = diag

        raw_actions = diag.get("repair_actions") or []
        exec_actions = [
            a for a in raw_actions
            if str((a or {}).get("action_type", "")).upper().strip() not in ("", "NONE")
        ]
        priv_cmds = list(diag.get("privileged_commands") or []) if allow_privileged else []
        rt_env = ai_doctor.sanitize_runtime_env(diag.get("runtime_env"))
        new_args = ai_doctor.sanitize_app_args(diag.get("app_args"))
        new_override = str(diag.get("override_exec_path") or "").strip()

        round_entry: Dict[str, Any] = {
            "round": round_idx,
            "health_before": cur_health,
            "visual_before": cur_visual,
            "trace": cur_trace,
            "probe": probe_res,
            "diagnosis": diag,
            "privileged_result": None,
            "heal": None,
        }

        if not auto_heal:
            rounds_log.append(round_entry)
            final_status = "DETECTED"
            break

        if not exec_actions and not priv_cmds and not rt_env and not new_args and not new_override:
            rounds_log.append(round_entry)
            final_status = "FAILED" if tx_ids else "MANUAL_REQUIRED"
            break

        tx_id = f"auto_{selected['id']}_r{round_idx}_{int(time.time() * 1000)}"
        prev_cat = cur_health.get("failure_category")
        priv_res: Optional[Dict[str, Any]] = None
        if priv_cmds:
            _update_auto_progress(
                "privileged",
                f"第 {round_idx}/{max_rounds} 轮：正在执行 {len(priv_cmds)} 条高权限修复命令...",
                round_num=round_idx,
            )
            priv_res = privileged_healer.execute_privileged_commands(
                priv_cmds,
                desktop_ctx=desktop_ctx,
                tx_id=tx_id,
                progress_cb=lambda msg, r=round_idx: _update_auto_progress(
                    "privileged", f"第 {r}/{max_rounds} 轮：{msg}", round_num=r
                ),
                deadline_ts=deadline_ts,
            )
            round_entry["privileged_result"] = priv_res
            privileged_logs.extend(priv_res.get("actions_taken") or [])

        framework_name = str((deep_forensics or {}).get("framework") or "")
        trace_blob_low = f"{cur_trace.get('stdout', '')}\n{cur_trace.get('stderr', '')}".lower()
        keyring_relevant = bool(
            selected.get("is_gui")
            and (
                prev_cat == "KEYRING_ERROR"
                or (framework_name == "Flutter" and not (deep_forensics or {}).get("keyring_active"))
                or any(tok in str(c.get("cmd", "")).lower() for c in priv_cmds for tok in ("keyring", "libsecret"))
                or any(tok in trace_blob_low for tok in ("libsecret", "gnome-keyring", "org.freedesktop.secrets"))
            )
        )
        if allow_privileged and keyring_relevant:
            kr_res = privileged_healer.ensure_user_keyring_ready(desktop_ctx)
            if kr_res.get("installed"):
                kr_line = (
                    "✔ [user] 已初始化免密默认密钥环并启动 gnome-keyring-daemon"
                    if kr_res.get("daemon_active")
                    else f"⚠ [user] {kr_res.get('note') or '密钥环守护进程未驻留'}"
                )
                privileged_logs.append(kr_line)
                if priv_res is not None:
                    priv_res.setdefault("actions_taken", []).append(kr_line)

        for a in exec_actions:
            if str(a.get("action_type", "")).upper() == "SYMLINK_LIB":
                needs_sandbox_lib = True

        merged_env = dict(accumulated_env)
        for ukey in (diag.get("unset_env") or []):
            merged_env.pop(str(ukey).strip().upper(), None)
        merged_env.update(rt_env)
        merged_args = list(accumulated_args)
        for arg in new_args:
            if arg not in merged_args:
                merged_args.append(arg)
        if new_override and os.path.isfile(new_override):
            override_exec_path = new_override

        ensure_kr = keyring_relevant

        round_actions = list(exec_actions)
        if merged_env or needs_sandbox_lib or merged_args or override_exec_path or ensure_kr:
            persist_actions, l_path, d_path = build_persistent_launcher_actions(
                selected,
                desktop_ctx,
                merged_env,
                needs_sandbox_lib=needs_sandbox_lib,
                app_args=merged_args,
                override_exec_path=override_exec_path,
                ensure_keyring=ensure_kr,
            )
            round_actions.extend(persist_actions)
            if l_path:
                launcher_path = l_path
            if d_path:
                desktop_shortcut = d_path

        _update_auto_progress(
            "sandbox",
            f"第 {round_idx}/{max_rounds} 轮：正在写入沙箱补丁与启动器...",
            round_num=round_idx,
        )
        heal_res = healer_sandbox.execute_repair_actions(round_actions, tx_id=tx_id)
        if priv_res and priv_res.get("actions_taken"):
            merged_taken = list(priv_res["actions_taken"]) + list(heal_res.get("actions_taken") or [])
            heal_res["actions_taken"] = merged_taken
            if heal_res.get("status") == "SKIPPED" and priv_res.get("status") == "HEALED":
                heal_res["status"] = "HEALED"
                heal_res["tx_id"] = priv_res.get("tx_id") or tx_id

        last_heal = heal_res
        round_entry["heal"] = heal_res

        if heal_res.get("tx_id"):
            tx_ids.append(str(heal_res["tx_id"]))

        if heal_res.get("status") in ("BLOCKED", "SKIPPED") and not merged_env and not merged_args and not priv_res:
            rounds_log.append(round_entry)
            final_status = "FAILED"
            break

        accumulated_env = dict(merged_env)
        accumulated_args = list(merged_args)
        re_env = dict(heal_res.get("env_patch") or {})
        re_env.update(accumulated_env)

        # 高权限安装完包后刷新一次深层取证状态供下一轮参考
        if priv_cmds and allow_privileged and time.time() < deadline_ts:
            deep_forensics = privileged_healer.deep_inspect_app(selected, desktop_ctx)

        _update_auto_progress(
            "verify",
            f"第 {round_idx}/{max_rounds} 轮：正在重启 {target_name} 并做 eBPF/X11 画面复检...",
            round_num=round_idx,
        )
        verify_trace, cur_visual = _trace_with_visual_probe(
            selected,
            desktop_ctx,
            env_patch=re_env,
            app_args=accumulated_args,
            override_exec_path=override_exec_path,
        )
        cur_trace = verify_trace
        cur_health = evaluate_trace_health(verify_trace, selected, visual_report=cur_visual)
        had_priv_failure = bool(
            priv_res
            and (
                priv_res.get("succeeded", 0) == 0
                or any(r.get("status") != "OK" for r in (priv_res.get("command_results") or []))
            )
        )
        visual_checked = bool(cur_visual and cur_visual.get("checked"))
        visual_confirmed_ok = bool(
            cur_visual and cur_visual.get("window_found") and not cur_visual.get("is_blank_or_black")
        )
        prev_was_visual_or_keyring = prev_cat in (
            "GUI_BLACK_SCREEN",
            "KEYRING_ERROR",
            "GRAPHICS_DRI",
            "UNVERIFIED_GUI",
        )
        if cur_health["healthy"] and selected.get("is_gui"):
            if had_priv_failure and not visual_confirmed_ok:
                cur_health["healthy"] = False
                cur_health["failure_category"] = "UNVERIFIED_GUI"
                cur_health["failure_reasons"].append(
                    "本轮存在失败或超时的修复命令，且 X11 画面未确认正常渲染"
                )
            elif prev_was_visual_or_keyring and visual_checked and not visual_confirmed_ok:
                cur_health["healthy"] = False
                cur_health["failure_category"] = "UNVERIFIED_GUI"
                cur_health["failure_reasons"].append(
                    "应用此前存在黑屏/密钥环/渲染异常，本轮 X11 画面未捕获到正常渲染窗口，禁止误判为已修复"
                )
        round_entry["health_after"] = cur_health
        round_entry["visual_after"] = cur_visual
        rounds_log.append(round_entry)

        previous_rounds_summary.append(
            {
                "round": round_idx,
                "privileged_commands": [
                    {
                        "cmd": r.get("cmd"),
                        "rc": r.get("returncode"),
                        "status": r.get("status"),
                        "stderr_tail": r.get("stderr_tail", "")[-200:],
                    }
                    for r in ((priv_res or {}).get("command_results") or [])
                ],
                "repair_actions": exec_actions,
                "runtime_env": accumulated_env,
                "app_args": accumulated_args,
                "health_after": cur_health.get("failure_category"),
                "failure_reasons_after": cur_health.get("failure_reasons"),
                "visual_after": cur_visual,
            }
        )

        if cur_health["healthy"]:
            final_status = "HEALED"
            break
    else:
        final_status = "FAILED"

    launch_result = None
    if final_status == "HEALED" and auto_launch and selected.get("is_gui"):
        _update_auto_progress("launch", f"验证通过，正在桌面自动拉起 {target_name}...")
        stop_candidate_processes(selected)
        launch_result = launch_repaired_app(
            selected,
            desktop_ctx=desktop_ctx,
            env_patch=accumulated_env,
            launcher_path=launcher_path,
        )

    if final_status == "HEALED":
        summary = f"已自动检测并修复 {selected['name']}，重跑与画面检查通过"
        if launch_result and launch_result.get("launched"):
            summary += "并已在桌面自动重新启动。"
    elif final_status == "MANUAL_REQUIRED":
        summary = f"已定位 {selected['name']} 存在程序级缺陷（NONE 拦截，未修改系统）。"
    elif final_status == "DETECTED":
        summary = f"已自动发现异常软件 {selected['name']} 并完成根因诊断，等待执行修复。"
    else:
        reasons_txt = "；".join(cur_health.get("failure_reasons") or [])
        summary = f"已对 {selected['name']} 执行 {len(rounds_log)} 轮自动修复，但重跑验证仍未通过（{reasons_txt or cur_health.get('failure_category')}），可一键回滚。"

    return {
        "status": final_status,
        "summary": summary,
        "desktop_context": desktop_ctx,
        "candidates": candidates,
        "selected_target": selected,
        "deep_forensics": deep_forensics,
        "visual_report": cur_visual,
        "rounds": rounds_log,
        "initial_trace": initial_trace,
        "openeuler_probe": last_probe,
        "ai_diagnosis": last_diag,
        "healing_action": last_heal,
        "verification_trace": verify_trace,
        "tx_id": tx_ids[-1] if tx_ids else "",
        "tx_ids": tx_ids,
        "env_patch": accumulated_env,
        "app_args": accumulated_args,
        "privileged_logs": privileged_logs,
        "launcher_path": launcher_path,
        "desktop_shortcut": desktop_shortcut,
        "launch_result": launch_result,
        "elapsed_sec": round(time.time() - started_at, 1),
        "budget_exhausted": budget_exhausted,
    }

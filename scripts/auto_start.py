#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor（欧拉急诊室）- 一键自动部署、环境修复与启动引擎

全部基于 Python 3 标准库实现，不依赖任何第三方包，确保在全新的 openEuler 虚拟机上
直接运行 `bash start.sh`（输入一次 sudo 密码）即可完成环境检查、依赖安装、
端口冲突处理、防火墙放行、服务拉起、健康探测与访问入口展示。
"""
from __future__ import annotations

import argparse
import glob
import importlib
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PID_FILE = "/tmp/euler_doctor_web.pid"
STATE_FILE = "/tmp/euler_doctor_web.json"
LOG_FILE = "/tmp/euler_doctor_web.log"
SERVICE_NAME = "euler-doctor.service"
SERVICE_PATH = f"/etc/systemd/system/{SERVICE_NAME}"
TSINGHUA_PYPI = "https://pypi.tuna.tsinghua.edu.cn/simple"
REQUIRED_WEB_MODULES = ("fastapi", "uvicorn", "pydantic", "rich")


def _default_port_from_env() -> int:
    raw = (os.environ.get("EULER_DOCTOR_PORT") or "").strip()
    if raw.isdigit():
        val = int(raw)
        if 1 <= val <= 65535:
            return val
    return 8000


def build_parser() -> argparse.ArgumentParser:
    """构建自动启动命令行解析器。"""
    parser = argparse.ArgumentParser(
        prog="start.sh",
        description="EulerDoctor 一键自动启动程序：自动检查环境、解决端口冲突并启动 Web 急诊大屏",
    )
    parser.add_argument(
        "--host",
        default=(os.environ.get("EULER_DOCTOR_HOST") or "0.0.0.0").strip() or "0.0.0.0",
        help="监听地址（默认 0.0.0.0）",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=_default_port_from_env(),
        help="优先监听端口（默认 8000，被占用时自动顺延）",
    )
    parser.add_argument("--bg", action="store_true", help="后台守护模式运行（验证就绪后返回）")
    parser.add_argument("--stop", action="store_true", help="停止正在运行的 EulerDoctor Web 服务")
    parser.add_argument("--status", action="store_true", help="查看当前服务运行状态与访问地址")
    parser.add_argument("--reset", action="store_true", help="启动前先复位 7 个故障靶场与沙箱快照")
    parser.add_argument("--skip-setup", action="store_true", help="跳过环境与依赖自动检查安装")
    parser.add_argument("--force-setup", action="store_true", help="强制重新执行 setup_openeuler.sh")
    parser.add_argument("--no-browser", action="store_true", help="桌面环境下不自动打开浏览器")
    parser.add_argument(
        "--enable-autostart",
        action="store_true",
        help="安装并启用 systemd 开机自启服务（euler-doctor.service）并立即启动",
    )
    parser.add_argument(
        "--disable-autostart",
        action="store_true",
        help="停止并移除 systemd 开机自启服务",
    )
    parser.add_argument(
        "--install-desktop",
        action="store_true",
        help="在桌面与开始菜单生成 EulerDoctor 快捷图标（双击即可打开，无需手动开终端）",
    )
    return parser


# --------------------------------------------------------------------------
# 环境检测与自动补齐
# --------------------------------------------------------------------------
def _has_bcc_module() -> bool:
    for mod_name in ("bcc", "bpfcc"):
        if importlib.util.find_spec(mod_name) is not None:
            return True

    for pattern in ("/usr/lib/python3*/site-packages", "/usr/lib64/python3*/site-packages"):
        for sp_dir in sorted(glob.glob(pattern), reverse=True):
            if os.path.isdir(os.path.join(sp_dir, "bcc")) or os.path.isdir(
                os.path.join(sp_dir, "bpfcc")
            ):
                return True
    return False


def _has_kernel_headers() -> bool:
    if os.name != "posix":
        return False
    env_src = (os.environ.get("BCC_KERNEL_SOURCE") or "").strip()
    if env_src and os.path.isdir(os.path.join(env_src, "include")):
        return True
    try:
        kver = os.uname().release
    except AttributeError:
        return False
    if os.path.exists(f"/lib/modules/{kver}/build"):
        return True
    for cand in glob.glob("/usr/src/kernels/*"):
        if os.path.isdir(os.path.join(cand, "include")):
            return True
    return False


def _try_heal_kernel_headers() -> None:
    if PROJECT_ROOT not in sys.path:
        sys.path.insert(0, PROJECT_ROOT)
    try:
        from edoctor.ebpf_tracer import _ensure_kernel_headers

        _ensure_kernel_headers()
    except Exception:
        pass


def _refresh_import_state() -> None:
    """在子进程安装完 pip/rpm 依赖后刷新当前解释器的导入缓存与 site-packages 路径。"""
    importlib.invalidate_caches()
    sys.path_importer_cache.clear()
    try:
        import site

        for sp in site.getsitepackages():
            if os.path.isdir(sp) and sp not in sys.path:
                site.addsitedir(sp)
    except Exception:
        pass


def check_env_status() -> Dict[str, Any]:
    """检测 Web 依赖、BCC/eBPF、内核头文件及常用系统工具是否就绪。"""
    missing_web = [m for m in REQUIRED_WEB_MODULES if importlib.util.find_spec(m) is None]
    has_bcc = _has_bcc_module()
    has_headers = _has_kernel_headers()
    has_strace = shutil.which("strace") is not None
    has_ss = shutil.which("ss") is not None
    return {
        "missing_web": missing_web,
        "has_bcc": has_bcc,
        "has_kernel_headers": has_headers,
        "has_strace": has_strace,
        "has_ss": has_ss,
        "ready": (not missing_web) and has_bcc and has_headers,
    }


def _pip_supports_break_system_packages() -> bool:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--help"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        return "--break-system-packages" in (proc.stdout or "")
    except Exception:
        return False


def _install_web_deps_via_pip() -> None:
    req_file = os.path.join(PROJECT_ROOT, "requirements.txt")
    pkg_args = ["-r", req_file] if os.path.isfile(req_file) else list(REQUIRED_WEB_MODULES)
    common = ["--no-input", "--default-timeout=15", "--retries", "2"]
    if _pip_supports_break_system_packages():
        common.append("--break-system-packages")
    commands = [
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "-i",
            TSINGHUA_PYPI,
            "--trusted-host",
            "pypi.tuna.tsinghua.edu.cn",
            *common,
            *pkg_args,
        ],
        [sys.executable, "-m", "pip", "install", *common, *pkg_args],
    ]
    for cmd in commands:
        try:
            proc = subprocess.run(cmd, cwd=PROJECT_ROOT)
            if proc.returncode == 0:
                return
        except Exception:
            continue


def ensure_environment(skip_setup: bool = False, force_setup: bool = False) -> Dict[str, Any]:
    """确保运行环境就绪；缺依赖时自动调用 setup_openeuler.sh 与 pip 兜底。"""
    _try_heal_kernel_headers()
    status = check_env_status()
    if skip_setup:
        return status

    if status["ready"] and not force_setup:
        print("[OK] 运行环境已就绪（BCC/eBPF + FastAPI/Uvicorn + Rich），跳过安装")
        return status

    missing_parts = []
    if status["missing_web"]:
        missing_parts.append(f"Python 依赖({', '.join(status['missing_web'])})")
    if not status["has_bcc"]:
        missing_parts.append("BCC/bpfcc")
    if not status["has_kernel_headers"]:
        missing_parts.append("kernel-devel 头文件")
    reason = "、".join(missing_parts) if missing_parts else "用户指定强制重装"
    print(f"[INFO] 检测到环境待初始化（{reason}），正在自动配置 openEuler 运行环境...")

    setup_script = os.path.join(PROJECT_ROOT, "scripts", "setup_openeuler.sh")
    if os.path.isfile(setup_script):
        subprocess.run(["bash", setup_script], cwd=PROJECT_ROOT)

    _try_heal_kernel_headers()
    _refresh_import_state()
    status = check_env_status()

    if status["missing_web"]:
        print("[INFO] 正在补齐 Web/CLI Python 依赖（优先清华镜像，支持官方源回退）...")
        _install_web_deps_via_pip()
        _refresh_import_state()
        status = check_env_status()

    if status["missing_web"]:
        missing_str = ", ".join(status["missing_web"])
        raise RuntimeError(
            f"缺少核心 Python 依赖: {missing_str}。\n"
            f"请检查网络后手动执行：\n"
            f"  sudo pip3 install -r {os.path.join(PROJECT_ROOT, 'requirements.txt')} -i {TSINGHUA_PYPI}\n"
            f"或：sudo dnf install -y python3-fastapi python3-uvicorn python3-rich"
        )

    if not status["has_bcc"] or not status["has_kernel_headers"]:
        print(
            "[WARN] 提示：当前 BCC 或 kernel-devel 尚未完全就绪，Web 大屏仍可正常启动，"
            "但 eBPF 追踪将暂时工作在 FALLBACK_TRACE 降级模式。"
        )
    return status


# --------------------------------------------------------------------------
# 端口冲突解决与进程管理
# --------------------------------------------------------------------------
def _read_state_file() -> Dict[str, Any]:
    if not os.path.isfile(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def is_edoctor_web_pid(pid: int) -> bool:
    """判断指定 PID 是否为 EulerDoctor Web 服务进程。"""
    if pid <= 1:
        return False
    cmdline_path = f"/proc/{pid}/cmdline"
    try:
        with open(cmdline_path, "r", encoding="utf-8", errors="replace") as f:
            cmdline = f.read().replace("\x00", " ")
        return "edoctor.web_server" in cmdline
    except OSError:
        return False


def find_listening_pids(port: int) -> List[int]:
    """查找正在监听指定 TCP 端口的 PID 列表。"""
    pids = set()
    if shutil.which("ss"):
        try:
            out = subprocess.check_output(
                ["ss", "-lntp"], stderr=subprocess.DEVNULL, text=True, timeout=3
            )
            for line in out.splitlines():
                if re.search(rf":{port}(?:\s|$)", line):
                    for m in re.finditer(r"pid=(\d+)", line):
                        pids.add(int(m.group(1)))
        except Exception:
            pass

    if not pids and shutil.which("lsof"):
        try:
            out = subprocess.check_output(
                ["lsof", "-ti", f"tcp:{port}"], stderr=subprocess.DEVNULL, text=True, timeout=3
            )
            for tok in out.split():
                if tok.isdigit():
                    pids.add(int(tok))
        except Exception:
            pass

    if not pids:
        state = _read_state_file()
        try:
            st_pid = int(state.get("pid") or 0)
            st_port = int(state.get("port") or 0)
        except (TypeError, ValueError):
            st_pid, st_port = 0, 0
        if st_pid > 1 and st_port == port and _pid_alive(st_pid) and is_edoctor_web_pid(st_pid):
            pids.add(st_pid)

    return sorted(pids)


def stop_pids(pids: List[int], wait_sec: float = 3.0) -> List[int]:
    """优雅终止目标 PID 列表，超时后强杀。"""
    self_pid = os.getpid()
    parent_pid = os.getppid()
    stopped: List[int] = []
    targets = [p for p in sorted(set(pids)) if p > 1 and p not in (self_pid, parent_pid)]
    if not targets:
        return stopped

    for pid in targets:
        try:
            os.kill(pid, signal.SIGTERM)
            stopped.append(pid)
        except ProcessLookupError:
            continue
        except PermissionError:
            continue

    deadline = time.time() + max(0.2, wait_sec)
    while time.time() < deadline:
        alive = [p for p in stopped if _pid_alive(p)]
        if not alive:
            return stopped
        time.sleep(0.1)

    for pid in stopped:
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except PermissionError:
                pass
    return stopped


def is_port_available(host: str, port: int) -> bool:
    """检查指定端口当前是否可绑定监听。"""
    if port <= 0 or port > 65535:
        return False
    if find_listening_pids(port):
        return False
    bind_host = "0.0.0.0" if host in ("", "0.0.0.0", "*") else host
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((bind_host, port))
        return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def resolve_listen_port(host: str, preferred_port: int) -> Tuple[int, str]:
    """
    自动处理端口冲突：
      - 空闲：直接返回 preferred_port
      - 被旧 EulerDoctor 实例占用：自动关闭旧实例并复用 preferred_port
      - 被其他进程占用：自动顺延选取下一个可用端口
    """
    if is_port_available(host, preferred_port):
        return preferred_port, "clean"

    pids = find_listening_pids(preferred_port)
    self_pid = os.getpid()
    non_self = [p for p in pids if p != self_pid]
    if non_self and all(is_edoctor_web_pid(p) for p in non_self):
        stop_pids(non_self)
        time.sleep(0.2)
        if is_port_available(host, preferred_port):
            return preferred_port, "restarted_stale"

    upper = min(preferred_port + 100, 65536)
    for cand in range(preferred_port + 1, upper):
        if is_port_available(host, cand):
            return cand, "switched_port"

    raise RuntimeError(f"端口 {preferred_port}~{upper - 1} 均被占用，请使用 --port 指定空闲端口")


# --------------------------------------------------------------------------
# 防火墙、子进程环境与健康检查
# --------------------------------------------------------------------------
def ensure_firewall_port(port: int) -> str:
    """若系统启用了 firewalld，自动放行指定 TCP 端口。"""
    if not shutil.which("firewall-cmd"):
        return "unavailable"
    try:
        state_proc = subprocess.run(
            ["firewall-cmd", "--state"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
        if state_proc.returncode != 0 or "running" not in (state_proc.stdout or "").lower():
            return "inactive"

        q_proc = subprocess.run(
            ["firewall-cmd", f"--query-port={port}/tcp"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        if q_proc.returncode == 0:
            return "already_open"

        add_perm = subprocess.run(
            ["firewall-cmd", f"--add-port={port}/tcp", "--permanent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if add_perm.returncode == 0:
            rel = subprocess.run(
                ["firewall-cmd", "--reload"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
            )
            if rel.returncode == 0:
                return "opened"

        add_tmp = subprocess.run(
            ["firewall-cmd", f"--add-port={port}/tcp"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return "opened" if add_tmp.returncode == 0 else "failed"
    except Exception:
        return "failed"


def build_child_env(
    host: str,
    port: int,
    base_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """构造传递给 edoctor.web_server 的安全环境变量（绝不传空端口串）。"""
    env = dict(base_env if base_env is not None else os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    pp_parts = [p for p in existing_pp.split(os.pathsep) if p and p != PROJECT_ROOT]
    env["PYTHONPATH"] = os.pathsep.join([PROJECT_ROOT, *pp_parts]) if pp_parts else PROJECT_ROOT
    env["EULER_DOCTOR_HOST"] = (host or "0.0.0.0").strip() or "0.0.0.0"
    env["EULER_DOCTOR_PORT"] = str(int(port))
    if not (env.get("DEEPSEEK_API_KEY") or "").strip():
        env.pop("DEEPSEEK_API_KEY", None)
    return env


def probe_health(port: int, timeout: float = 1.5) -> Optional[Dict[str, Any]]:
    """直连本地 /api/health 接口（显式绕过所有 HTTP 代理环境变量）；404 时兼容旧版 /api/cases 与 /。"""
    base_url = f"http://127.0.0.1:{int(port)}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    req = urllib.request.Request(f"{base_url}/api/health", method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if isinstance(data, dict) and data.get("status") == "ok":
            return data
        return None
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            return None
    except Exception:
        return None

    for fallback_path in ("/api/cases", "/"):
        fb_req = urllib.request.Request(f"{base_url}{fallback_path}", method="GET")
        try:
            with opener.open(fb_req, timeout=timeout) as resp:
                if resp.status == 200:
                    return {"status": "ok", "legacy": True, "endpoint": fallback_path}
        except Exception:
            continue
    return None


def wait_for_health(
    port: int,
    proc: Optional[subprocess.Popen] = None,
    timeout: float = 20.0,
    interval: float = 0.3,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """轮询等待服务健康就绪；若子进程提前退出则立即返回失败。"""
    deadline = time.time() + max(0.5, timeout)
    while time.time() < deadline:
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                return False, f"服务进程提前退出（exit_code={rc}）", None
        data = probe_health(port, timeout=1.0)
        if data is not None:
            return True, "ok", data
        time.sleep(interval)
    return False, f"等待超过 {timeout:.0f}s 仍未响应 /api/health", None


# --------------------------------------------------------------------------
# IP 识别、浏览器拉起与信息展示
# --------------------------------------------------------------------------
def _is_lan_ip(ip: str) -> bool:
    if ip.startswith(("192.168.", "10.")):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) == 4 and parts[1].isdigit():
            second = int(parts[1])
            return 16 <= second <= 31
    return False


def _is_virtual_bridge_ip(ip: str) -> bool:
    return ip.startswith(("172.17.", "172.18.", "192.168.122."))


def prioritize_ips(ips: List[str]) -> List[str]:
    """过滤回环/链路本地地址，并优先把 VM 局域网地址排在前面。"""
    uniq: List[str] = []
    for raw in ips:
        ip = raw.strip()
        if not ip or ip == "127.0.0.1" or ip.startswith(("127.", "169.254.")):
            continue
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip):
            continue
        if ip not in uniq:
            uniq.append(ip)

    def _sort_key(ip: str) -> Tuple[int, int]:
        if _is_virtual_bridge_ip(ip):
            return (2, 0)
        if _is_lan_ip(ip):
            return (0, 0)
        return (1, 0)

    return sorted(uniq, key=_sort_key)


def get_access_ips() -> List[str]:
    """自动获取虚拟机可用于宿主机浏览器访问的 IPv4 地址列表。"""
    found: List[str] = []
    if shutil.which("ip"):
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "scope", "global"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
            )
            found.extend(re.findall(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", out))
        except Exception:
            pass

    if not found and shutil.which("hostname"):
        try:
            out = subprocess.check_output(
                ["hostname", "-I"], stderr=subprocess.DEVNULL, text=True, timeout=3
            )
            found.extend(out.split())
        except Exception:
            pass

    if not found:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("10.255.255.255", 1))
            found.append(sock.getsockname()[0])
        except OSError:
            pass
        finally:
            sock.close()

    return prioritize_ips(found)


def try_open_browser(url: str) -> bool:
    """在带图形界面的虚拟机里自动以原桌面用户打开浏览器，无 GUI 时静默跳过。"""
    display = os.environ.get("ED_DISPLAY") or os.environ.get("DISPLAY") or ""
    wayland = os.environ.get("ED_WAYLAND_DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or ""
    if not display and not wayland:
        return False
    xdg_open = shutil.which("xdg-open")
    if not xdg_open:
        return False

    env = os.environ.copy()
    if display:
        env["DISPLAY"] = display
    if wayland:
        env["WAYLAND_DISPLAY"] = wayland
    xauth = os.environ.get("ED_XAUTH") or ""
    if xauth:
        env["XAUTHORITY"] = xauth
    xdg_rt = os.environ.get("ED_XDG_RUNTIME") or ""
    if xdg_rt:
        env["XDG_RUNTIME_DIR"] = xdg_rt

    orig_user = (os.environ.get("ED_ORIG_USER") or os.environ.get("SUDO_USER") or "").strip()
    cmd = [xdg_open, url]
    if os.name == "posix" and os.geteuid() == 0 and orig_user and orig_user != "root":
        if shutil.which("runuser"):
            cmd = ["runuser", "-u", orig_user, "--", xdg_open, url]

    try:
        subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except Exception:
        return False


def print_ready_banner(
    host: str,
    port: int,
    env_status: Dict[str, Any],
    background: bool = False,
    autostart: bool = False,
    health_data: Optional[Dict[str, Any]] = None,
) -> None:
    """打印清晰的操作指南与访问地址。"""
    ips = get_access_ips() if host in ("0.0.0.0", "::", "") else [host]
    primary_ip = ips[0] if ips else "127.0.0.1"
    ebpf_ok = bool(env_status.get("has_bcc") and env_status.get("has_kernel_headers"))
    ebpf_text = "BCC_KERNEL_EBPF（内核态全功能就绪）" if ebpf_ok else "FALLBACK_TRACE（降级模式，缺少 BCC 或 kernel-devel）"
    key_ok = bool((os.environ.get("DEEPSEEK_API_KEY") or "").strip())
    key_text = "已检测到 DEEPSEEK_API_KEY" if key_ok else "未配置（自动走本地 44 条 RAG，可在网页右上角填写）"
    is_legacy = bool(isinstance(health_data, dict) and health_data.get("legacy"))

    print("")
    print("=" * 70)
    print("[EulerDoctor] 欧拉急诊室已启动并就绪！")
    print("-" * 70)
    print(f"-> 宿主机浏览器访问: http://{primary_ip}:{port}")
    for extra_ip in ips[1:]:
        print(f"   备选访问地址    : http://{extra_ip}:{port}")
    print(f"-> 虚拟机本机访问  : http://127.0.0.1:{port}")
    if is_legacy:
        print(
            "[WARN] 检测到当前目录的 edoctor/web_server.py 为旧版本（无 /api/health 接口），"
            "建议同步最新 edoctor/ 与 chaos_lab/ 目录以获得全部新功能。"
        )
    else:
        print(f"-> 健康检查接口    : http://127.0.0.1:{port}/api/health")
    print(f"-> eBPF 探针状态   : {ebpf_text}")
    print(f"-> AI 推理引擎     : {key_text}")
    if autostart:
        print(f"-> 运行模式        : systemd 开机自启（{SERVICE_NAME}）")
        print("   关闭自启        : bash start.sh --disable-autostart")
    elif background:
        print(f"-> 运行模式        : 后台守护进程（日志: {LOG_FILE}）")
        print("   查看状态/停止   : bash start.sh --status  |  bash start.sh --stop")
    else:
        print("-> 运行模式        : 前台运行（按 Ctrl+C 可停止服务，或改用 bash start.sh --bg）")
    print("=" * 70)
    print("")


# --------------------------------------------------------------------------
# 生命周期子命令（启动 / 停止 / 状态 / systemd 开机自启）
# --------------------------------------------------------------------------
def _write_pid_state(pid: int, host: str, port: int) -> None:
    try:
        with open(PID_FILE, "w", encoding="utf-8") as f:
            f.write(str(pid))
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "pid": pid,
                    "host": host,
                    "port": port,
                    "root": PROJECT_ROOT,
                    "log_file": LOG_FILE,
                    "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                },
                f,
                ensure_ascii=False,
                indent=2,
            )
    except OSError:
        pass


def _cleanup_pid_state(expected_pid: Optional[int] = None) -> None:
    state = _read_state_file()
    if expected_pid is not None and state.get("pid") not in (None, expected_pid):
        return
    for path in (PID_FILE, STATE_FILE):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass


def _find_all_edoctor_web_pids() -> List[int]:
    pids = set()
    state = _read_state_file()
    try:
        st_pid = int(state.get("pid") or 0)
        if st_pid > 1 and _pid_alive(st_pid) and is_edoctor_web_pid(st_pid):
            pids.add(st_pid)
    except (TypeError, ValueError):
        pass

    if os.path.isfile(PID_FILE):
        try:
            raw = open(PID_FILE, "r", encoding="utf-8").read().strip()
            if raw.isdigit() and _pid_alive(int(raw)) and is_edoctor_web_pid(int(raw)):
                pids.add(int(raw))
        except Exception:
            pass

    for proc_dir in glob.glob("/proc/[0-9]*"):
        base = os.path.basename(proc_dir)
        if base.isdigit():
            pid = int(base)
            if is_edoctor_web_pid(pid):
                pids.add(pid)
    return sorted(pids)


def _systemd_status() -> Tuple[bool, bool]:
    if not shutil.which("systemctl"):
        return False, False
    try:
        en = subprocess.run(
            ["systemctl", "is-enabled", SERVICE_NAME],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
        act = subprocess.run(
            ["systemctl", "is-active", SERVICE_NAME],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
        return (en.returncode == 0, act.returncode == 0)
    except Exception:
        return False, False


def _maybe_reset_lab() -> None:
    reset_script = os.path.join(PROJECT_ROOT, "chaos_lab", "reset_lab.sh")
    if os.path.isfile(reset_script):
        print("[INFO] 正在复位 7 个故障靶场与沙箱事务...")
        subprocess.run(["bash", reset_script], cwd=PROJECT_ROOT)


def _tail_file(path: str, lines: int = 20) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read().splitlines()
        return "\n".join(content[-lines:])
    except OSError:
        return ""


def cmd_start(args: argparse.Namespace) -> int:
    if args.reset:
        _maybe_reset_lab()

    try:
        env_status = ensure_environment(skip_setup=args.skip_setup, force_setup=args.force_setup)
    except RuntimeError as exc:
        print(f"[ERR] 环境初始化失败：{exc}", file=sys.stderr)
        return 1

    port, port_state = resolve_listen_port(args.host, args.port)
    if port_state == "restarted_stale":
        print(f"[INFO] 检测到旧的 EulerDoctor 实例占用端口 {args.port}，已自动平滑重启并复用该端口。")
    elif port_state == "switched_port":
        print(f"[WARN] 端口 {args.port} 已被其他程序占用，已自动切换至空闲端口 {port}。")

    fw = ensure_firewall_port(port)
    if fw == "opened":
        print(f"[INFO] 已自动放行防火墙端口 {port}/tcp")

    child_env = build_child_env(args.host, port)
    cmd = [sys.executable, "-m", "edoctor.web_server"]

    if args.bg:
        log_fh = open(LOG_FILE, "w", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=PROJECT_ROOT,
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            log_fh.close()

        _write_pid_state(proc.pid, args.host, port)
        ok, reason, health_data = wait_for_health(port, proc=proc, timeout=20.0)
        if not ok:
            print(f"[ERR] EulerDoctor 后台启动失败：{reason}", file=sys.stderr)
            tail = _tail_file(LOG_FILE)
            if tail:
                print("--- 日志末尾 ---\n" + tail, file=sys.stderr)
            stop_pids([proc.pid])
            _cleanup_pid_state(proc.pid)
            return 1

        print_ready_banner(
            args.host, port, env_status, background=True, health_data=health_data
        )
        if not args.no_browser:
            try_open_browser(f"http://127.0.0.1:{port}")
        return 0

    proc = subprocess.Popen(cmd, cwd=PROJECT_ROOT, env=child_env)
    _write_pid_state(proc.pid, args.host, port)

    def _forward_sig(signum: int, _frame: Any) -> None:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    old_int = signal.signal(signal.SIGINT, _forward_sig)
    old_term = signal.signal(signal.SIGTERM, _forward_sig)
    try:
        ok, reason, health_data = wait_for_health(port, proc=proc, timeout=20.0)
        if not ok:
            print(f"[ERR] EulerDoctor 启动失败：{reason}", file=sys.stderr)
            if proc.poll() is None:
                stop_pids([proc.pid])
            _cleanup_pid_state(proc.pid)
            return 1

        print_ready_banner(
            args.host, port, env_status, background=False, health_data=health_data
        )
        if not args.no_browser:
            try_open_browser(f"http://127.0.0.1:{port}")
        rc = proc.wait()
        return 0 if rc in (0, -signal.SIGINT, -signal.SIGTERM) else rc
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)
        _cleanup_pid_state(proc.pid)


def cmd_stop() -> int:
    _, sysd_active = _systemd_status()
    stopped_any = False
    if sysd_active and shutil.which("systemctl"):
        subprocess.run(["systemctl", "stop", SERVICE_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"[OK] 已停止 systemd 服务 {SERVICE_NAME}")
        stopped_any = True

    pids = _find_all_edoctor_web_pids()
    if pids:
        killed = stop_pids(pids)
        print(f"[OK] 已停止 EulerDoctor Web 进程 PID: {killed}")
        stopped_any = True

    _cleanup_pid_state()
    if not stopped_any:
        print("[INFO] 当前没有正在运行的 EulerDoctor Web 服务。")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state = _read_state_file()
    port = int(state.get("port") or args.port or 8000)
    host = str(state.get("host") or args.host or "0.0.0.0")
    pids = _find_all_edoctor_web_pids()
    health = probe_health(port, timeout=1.5)
    sysd_enabled, sysd_active = _systemd_status()

    print("=" * 64)
    print("[EulerDoctor] 运行状态")
    print("-" * 64)
    if health:
        ips = get_access_ips() if host in ("0.0.0.0", "::", "") else [host]
        primary_ip = ips[0] if ips else "127.0.0.1"
        print(f"  服务状态   : [OK] 运行中 (PID: {pids or 'systemd托管'}, 端口: {port})")
        print(f"  宿主机访问 : http://{primary_ip}:{port}")
        print(f"  本机访问   : http://127.0.0.1:{port}")
    elif pids:
        print(f"  服务状态   : [WARN] 进程存在 (PID: {pids}) 但端口 {port} /api/health 未响应")
    else:
        print("  服务状态   : [STOPPED] 未运行（启动命令：bash start.sh）")
    print(f"  开机自启   : {'[OK] 已启用' if sysd_enabled else '未启用'} (systemd active={sysd_active})")
    print("=" * 64)
    return 0 if health else 1


def render_systemd_unit(project_root: str, python_bin: str, host: str, port: int) -> str:
    """生成 systemd 服务单元配置内容。"""
    clean_host = (host or "0.0.0.0").strip() or "0.0.0.0"
    clean_port = int(port)
    return (
        "[Unit]\n"
        "Description=EulerDoctor Web Console (openEuler eBPF + AI Fault Diagnosis)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={project_root}\n"
        f'Environment="PYTHONPATH={project_root}"\n'
        f'Environment="EULER_DOCTOR_HOST={clean_host}"\n'
        f'Environment="EULER_DOCTOR_PORT={clean_port}"\n'
        f"ExecStart={python_bin} -m edoctor.web_server\n"
        "Restart=on-failure\n"
        "RestartSec=3\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def cmd_enable_autostart(args: argparse.Namespace) -> int:
    if not shutil.which("systemctl"):
        print("[ERR] 当前环境无 systemctl，无法注册 systemd 开机自启（可改用 bash start.sh --bg）。", file=sys.stderr)
        return 1

    try:
        env_status = ensure_environment(skip_setup=args.skip_setup, force_setup=args.force_setup)
    except RuntimeError as exc:
        print(f"[ERR] 环境初始化失败：{exc}", file=sys.stderr)
        return 1

    # 若当前已有手动启动的独立进程，先释放端口避免 systemd 启动冲突
    stale = [p for p in _find_all_edoctor_web_pids()]
    if stale:
        stop_pids(stale)
        _cleanup_pid_state()

    port, _ = resolve_listen_port(args.host, args.port)
    ensure_firewall_port(port)

    unit_text = render_systemd_unit(PROJECT_ROOT, sys.executable, args.host, port)
    os.makedirs(os.path.dirname(SERVICE_PATH), exist_ok=True)
    with open(SERVICE_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write(unit_text)

    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", SERVICE_NAME], check=True)

    ok, reason, health_data = wait_for_health(port, timeout=20.0)
    if not ok:
        print(f"[ERR] systemd 服务启动后健康检查未通过：{reason}", file=sys.stderr)
        return 1

    _write_pid_state(0, args.host, port)
    print_ready_banner(
        args.host, port, env_status, background=True, autostart=True, health_data=health_data
    )
    return 0


def cmd_disable_autostart() -> int:
    if shutil.which("systemctl"):
        subprocess.run(
            ["systemctl", "disable", "--now", SERVICE_NAME],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    if os.path.exists(SERVICE_PATH):
        os.remove(SERVICE_PATH)
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _cleanup_pid_state()
    print(f"[OK] 已关闭并移除开机自启服务 {SERVICE_NAME}。")
    return 0


def cmd_install_desktop() -> int:
    """在桌面用户目录生成可双击启动 EulerDoctor 急诊大屏的桌面快捷图标。"""
    if PROJECT_ROOT not in sys.path:
        sys.path.insert(0, PROJECT_ROOT)
    from edoctor import auto_doctor

    ctx = auto_doctor.detect_desktop_context()
    home = (ctx.get("home") or "").strip()
    if not home:
        print("[ERR] 未检测到桌面用户家目录，无法安装桌面图标。", file=sys.stderr)
        return 1

    start_script = os.path.join(PROJECT_ROOT, "start.sh")
    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=EulerDoctor 欧拉急诊室\n"
        "Comment=一键自动检测并修复出错软件（无需输入命令）\n"
        f'Exec=bash -lc "bash {start_script}"\n'
        "Icon=utilities-system-monitor\n"
        "Terminal=true\n"
        "Categories=System;Utility;\n"
    )
    written: List[str] = []
    targets = [os.path.join(home, ".local", "share", "applications", "EulerDoctor.desktop")]
    for dname in ("桌面", "Desktop"):
        ddir = os.path.join(home, dname)
        if os.path.isdir(ddir):
            targets.append(os.path.join(ddir, "EulerDoctor.desktop"))
            break

    uid, gid = int(ctx.get("uid", 0)), int(ctx.get("gid", 0))
    for path in targets:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(desktop_content)
        if os.name == "posix":
            try:
                os.chmod(path, 0o755)
                if os.geteuid() == 0 and uid > 0:
                    os.chown(path, uid, gid)
            except OSError:
                pass
        written.append(path)
    print(f"[OK] 已生成 EulerDoctor 桌面快捷方式: {', '.join(written)}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.stop:
        return cmd_stop()
    if args.status:
        return cmd_status(args)
    if args.disable_autostart:
        return cmd_disable_autostart()
    if args.enable_autostart:
        return cmd_enable_autostart(args)
    if args.install_desktop:
        return cmd_install_desktop()
    return cmd_start(args)


if __name__ == "__main__":
    sys.exit(main())

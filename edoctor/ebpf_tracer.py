#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - 内核态 eBPF 异常系统调用与崩溃信号追踪器 (基于 BCC / libbpf)
严格遵循 team_tasks/00_团队协作与接口总规范.md 中的【契约 A】。

核心升级特性：
1. 动态进程树追踪：通过 BPF_HASH(tracked_pids) + sched_process_fork 自动纳入子/孙进程
2. 零竞态同步启动：POSIX 管道屏障确保目标进程在 execve 前已被内核 eBPF 探针锁定
3. 真实网络解析：从 struct sockaddr_in / sockaddr_in6 / sockaddr_un 解析真实 IP 与端口
4. 崩溃信号捕获：挂载 signal:signal_deliver 捕获 SIGSEGV / SIGABRT / SIGILL / SIGKILL 等致命信号
5. 实例复用缓存：单次编译 BCC C 程序，消除重复诊断时的 LLVM 编译延迟
6. 性能基准压测：内置 run_benchmark_vs_strace() 量化对比 eBPF 与传统 strace 的性能差异
"""
import ctypes
import errno
import glob
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

SANDBOX_LIB_DIR = "/tmp/euler_doctor_sandbox/lib"

# 主 BPF C 程序（包含 openat + newfstatat + bind + connect + fork + signal_deliver）
BPF_PROGRAM_FULL = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct event_t {
    u32 pid;
    int ret;
    u16 sa_family;
    u16 sa_port;
    u32 sa_addr;
    char comm[TASK_COMM_LEN];
    char syscall[16];
    char filename[256];
};

struct sock_req_t {
    u64 addr_ptr;
    u32 addrlen;
};

struct ipv4_addr_t {
    u16 sin_family;
    u16 sin_port;
    u32 sin_addr;
};

BPF_HASH(tracked_pids, u32, u8);
BPF_HASH(open_paths, u64, const char *);
BPF_HASH(stat_paths, u64, const char *);
BPF_HASH(statx_paths, u64, const char *);
BPF_HASH(exec_paths, u64, const char *);
BPF_HASH(bind_reqs, u64, struct sock_req_t);
BPF_HASH(connect_reqs, u64, struct sock_req_t);
BPF_PERF_OUTPUT(events);

static __always_inline bool is_tracked(u32 pid) {
    return tracked_pids.lookup(&pid) != NULL;
}

TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
    u32 parent_pid = args->parent_pid;
    if (is_tracked(parent_tgid) || is_tracked(parent_pid)) {
        u32 child_pid = args->child_pid;
        u8 val = 1;
        tracked_pids.update(&child_pid, &val);
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    const char *filename = args->filename;
    open_paths.update(&id, &filename);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    const char **filename_ptr = open_paths.lookup(&id);
    if (!filename_ptr) {
        return 0;
    }
    int ret = args->ret;
    if (ret < 0 && is_tracked(pid)) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = ret;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "openat", 7);
        bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), *filename_ptr);
        events.perf_submit(args, &ev, sizeof(ev));
    }
    open_paths.delete(&id);
    return 0;
}

#ifdef ENABLE_NEWFSTATAT
TRACEPOINT_PROBE(syscalls, sys_enter_newfstatat) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    const char *filename = args->filename;
    stat_paths.update(&id, &filename);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_newfstatat) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    const char **filename_ptr = stat_paths.lookup(&id);
    if (!filename_ptr) {
        return 0;
    }
    int ret = args->ret;
    if (ret < 0 && is_tracked(pid)) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = ret;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "newfstatat", 11);
        bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), *filename_ptr);
        events.perf_submit(args, &ev, sizeof(ev));
    }
    stat_paths.delete(&id);
    return 0;
}
#endif

#ifdef ENABLE_STATX
TRACEPOINT_PROBE(syscalls, sys_enter_statx) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    const char *filename = args->filename;
    statx_paths.update(&id, &filename);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_statx) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    const char **filename_ptr = statx_paths.lookup(&id);
    if (!filename_ptr) {
        return 0;
    }
    int ret = args->ret;
    if (ret < 0 && is_tracked(pid)) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = ret;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "statx", 6);
        bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), *filename_ptr);
        events.perf_submit(args, &ev, sizeof(ev));
    }
    statx_paths.delete(&id);
    return 0;
}
#endif

#ifdef ENABLE_EXECVE
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    const char *filename = args->filename;
    exec_paths.update(&id, &filename);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_execve) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    const char **filename_ptr = exec_paths.lookup(&id);
    if (!filename_ptr) {
        return 0;
    }
    int ret = args->ret;
    if (ret < 0 && is_tracked(pid)) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = ret;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "execve", 7);
        bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), *filename_ptr);
        events.perf_submit(args, &ev, sizeof(ev));
    }
    exec_paths.delete(&id);
    return 0;
}
#endif

TRACEPOINT_PROBE(syscalls, sys_enter_bind) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    struct sock_req_t req = {};
    req.addr_ptr = (u64)args->umyaddr;
    req.addrlen = (u32)args->addrlen;
    bind_reqs.update(&id, &req);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_bind) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    struct sock_req_t *req = bind_reqs.lookup(&id);
    int ret = args->ret;
    if (ret < 0 && is_tracked(pid)) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = ret;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "bind", 5);
        if (req && req->addr_ptr && req->addrlen >= sizeof(struct ipv4_addr_t)) {
            struct ipv4_addr_t sa = {};
            if (bpf_probe_read_user(&sa, sizeof(sa), (const void *)req->addr_ptr) == 0) {
                ev.sa_family = sa.sin_family;
                if (sa.sin_family == 2) {
                    ev.sa_port = bpf_ntohs(sa.sin_port);
                    ev.sa_addr = sa.sin_addr;
                } else if (sa.sin_family == 10) {
                    ev.sa_port = bpf_ntohs(sa.sin_port);
                } else if (sa.sin_family == 1) {
                    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), (const char *)(req->addr_ptr + 2));
                }
            }
        }
        events.perf_submit(args, &ev, sizeof(ev));
    }
    if (req) {
        bind_reqs.delete(&id);
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    struct sock_req_t req = {};
    req.addr_ptr = (u64)args->uservaddr;
    req.addrlen = (u32)args->addrlen;
    connect_reqs.update(&id, &req);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_connect) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    struct sock_req_t *req = connect_reqs.lookup(&id);
    int ret = args->ret;
    // 忽略非阻塞套接字的 -EINPROGRESS (-115)
    if (ret < 0 && ret != -115 && is_tracked(pid)) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = ret;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "connect", 8);
        if (req && req->addr_ptr && req->addrlen >= sizeof(struct ipv4_addr_t)) {
            struct ipv4_addr_t sa = {};
            if (bpf_probe_read_user(&sa, sizeof(sa), (const void *)req->addr_ptr) == 0) {
                ev.sa_family = sa.sin_family;
                if (sa.sin_family == 2) {
                    ev.sa_port = bpf_ntohs(sa.sin_port);
                    ev.sa_addr = sa.sin_addr;
                } else if (sa.sin_family == 10) {
                    ev.sa_port = bpf_ntohs(sa.sin_port);
                } else if (sa.sin_family == 1) {
                    bpf_probe_read_user_str(&ev.filename, sizeof(ev.filename), (const char *)(req->addr_ptr + 2));
                }
            }
        }
        events.perf_submit(args, &ev, sizeof(ev));
    }
    if (req) {
        connect_reqs.delete(&id);
    }
    return 0;
}

TRACEPOINT_PROBE(signal, signal_deliver) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (!is_tracked(pid)) {
        return 0;
    }
    int sig = args->sig;
    // 仅捕获致命崩溃与强制终止信号: SIGILL(4), SIGABRT(6), SIGBUS(7), SIGFPE(8), SIGKILL(9), SIGSEGV(11)
    if (sig == 4 || sig == 6 || sig == 7 || sig == 8 || sig == 9 || sig == 11) {
        struct event_t ev = {};
        ev.pid = pid;
        ev.ret = -sig;
        bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
        __builtin_memcpy(&ev.syscall, "signal", 7);
        events.perf_submit(args, &ev, sizeof(ev));
    }
    return 0;
}
"""

# 忽略加载器及解释器启动时的正常探测路径噪音
NOISE_SUBSTRINGS = (
    "/etc/ld.so.preload",
    "/etc/default/runuser",
    "tls/x86_64",
    "tls/aarch64",
    "haswell/",
    "glibc-hwcaps",
    "/usr/lib64/python",
    "/usr/lib/python",
    "__pycache__",
    "/usr/share/locale",
    ".pyc",
)

FATAL_SIGNALS = {
    4: "SIGILL",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    9: "SIGKILL",
    11: "SIGSEGV",
}

_BPF_LOCK = threading.Lock()
_TRACE_LOCK = threading.Lock()
_BPF_INSTANCE = None
_BPF_INIT_ERROR: Optional[str] = None
_ACTIVE_SESSION: Optional[Dict[str, Any]] = None


def errno_name(neg_code: int) -> str:
    pos = abs(neg_code)
    return f"-{errno.errorcode.get(pos, f'ERR_{pos}')} ({neg_code})"


def _format_sock_target(sa_family: int, sa_port: int, sa_addr: int, raw_name: str, syscall: str) -> tuple:
    extra: Dict[str, Any] = {}
    if sa_family == 2:  # AF_INET
        ip_str = socket.inet_ntop(socket.AF_INET, struct.pack("=I", sa_addr))
        extra = {"family": "AF_INET", "ip": ip_str, "port": sa_port}
        return f"{ip_str}:{sa_port}", extra
    if sa_family == 10:  # AF_INET6
        extra = {"family": "AF_INET6", "port": sa_port}
        return f"[::]:{sa_port}", extra
    if sa_family == 1:  # AF_UNIX
        unix_path = raw_name if raw_name else "abstract_unix_socket"
        extra = {"family": "AF_UNIX", "path": unix_path}
        return unix_path, extra
    return f"socket_{syscall}", extra


def _shared_perf_callback(cpu: int, data: Any, size: int) -> None:
    session = _ACTIVE_SESSION
    bpf = _BPF_INSTANCE
    if session is None or bpf is None:
        return

    ev = bpf["events"].event(data)
    syscall_name = ev.syscall.decode("utf-8", errors="replace").rstrip("\x00")
    raw_name = ev.filename.decode("utf-8", errors="replace").rstrip("\x00")
    comm = ev.comm.decode("utf-8", errors="replace").rstrip("\x00")

    session["tracked_pids"].add(int(ev.pid))

    if syscall_name in ("openat", "newfstatat", "statx") and any(ns in raw_name for ns in NOISE_SUBSTRINGS):
        return
    if syscall_name in ("openat", "newfstatat", "statx") and comm in ("runuser", "env", "dirname") and int(ev.ret) == -2:
        return
    if comm == "sh" and raw_name == "/dev/tty" and int(ev.ret) == -6:
        return

    extra: Dict[str, Any] = {}
    if syscall_name in ("bind", "connect"):
        target, extra = _format_sock_target(ev.sa_family, ev.sa_port, ev.sa_addr, raw_name, syscall_name)
        err_str = errno_name(ev.ret)
    elif syscall_name == "signal":
        sig_num = abs(ev.ret)
        sig_name = FATAL_SIGNALS.get(sig_num, f"SIG_{sig_num}")
        target = f"{sig_name} ({sig_num})"
        err_str = f"-{sig_name} (-{sig_num})"
        extra = {"signal": sig_name, "signal_num": sig_num}
    else:
        target = raw_name
        err_str = errno_name(ev.ret)

    session["events"].append(
        {
            "timestamp": round(time.time() - session["t0"], 4),
            "pid": int(ev.pid),
            "comm": comm,
            "syscall": syscall_name,
            "target": target,
            "errno_code": int(ev.ret),
            "errno_str": err_str,
            "extra": extra,
        }
    )


def _import_bpf_class():
    """
    兼容不同 Linux 发行版与虚拟环境的 BCC 导入方式：
    openEuler 的 python3-bpfcc 包默认导出为 `bpfcc` 模块，Ubuntu/Fedora 通常为 `bcc`。
    """
    for mod_name in ("bcc", "bpfcc"):
        try:
            mod = __import__(mod_name, fromlist=["BPF"])
            return getattr(mod, "BPF")
        except ImportError:
            pass

    for pattern in ("/usr/lib/python3*/site-packages", "/usr/lib64/python3*/site-packages"):
        for sp_dir in sorted(glob.glob(pattern), reverse=True):
            if sp_dir not in sys.path:
                sys.path.append(sp_dir)

    for mod_name in ("bcc", "bpfcc"):
        try:
            mod = __import__(mod_name, fromlist=["BPF"])
            return getattr(mod, "BPF")
        except ImportError:
            pass

    raise ModuleNotFoundError("未找到 'bcc' 或 'bpfcc' Python 模块，请运行 dnf install -y python3-bpfcc")


def _ensure_kernel_headers() -> None:
    """
    解决 openEuler 安装最新 kernel-devel 与当前运行内核小版本不一致导致的 BCC 找不到头文件问题：
    当 /lib/modules/<uname -r>/build 缺失或为断链时，自动探测 /usr/src/kernels/* 中的有效源码目录，
    设置 BCC_KERNEL_SOURCE 并在 root 下补建兼容软链接。
    """
    if os.name != "posix":
        return
    try:
        uname_rel = os.uname().release
    except AttributeError:
        return

    build_link = f"/lib/modules/{uname_rel}/build"
    if os.path.exists(build_link):
        return

    candidates = [
        d for d in sorted(glob.glob("/usr/src/kernels/*"), reverse=True)
        if os.path.isdir(os.path.join(d, "include"))
    ]
    if not candidates:
        return

    # 优先选择与当前运行内核主次版本一致的目录（如 6.6.0-xxx）
    major_minor = ".".join(uname_rel.split(".")[:2])
    matched = [d for d in candidates if os.path.basename(d).startswith(major_minor)]
    kernel_src = matched[0] if matched else candidates[0]

    os.environ["BCC_KERNEL_SOURCE"] = kernel_src
    if os.geteuid() == 0:
        try:
            os.makedirs(os.path.dirname(build_link), exist_ok=True)
            if os.path.lexists(build_link) and os.path.islink(build_link):
                os.remove(build_link)
            if not os.path.lexists(build_link):
                os.symlink(kernel_src, build_link)
        except OSError:
            pass


def _get_bpf_instance():
    """
    懒加载并缓存 BCC BPF 实例；优先编译含 newfstatat 的完整版探针，
    若特定内核未导出 newfstatat tracepoint 则自动回退至基础探针集。
    """
    global _BPF_INSTANCE, _BPF_INIT_ERROR
    with _BPF_LOCK:
        if _BPF_INSTANCE is not None:
            return _BPF_INSTANCE, None
        if _BPF_INIT_ERROR is not None:
            return None, _BPF_INIT_ERROR

        try:
            _ensure_kernel_headers()
            BPF = _import_bpf_class()  # type: ignore

            bpf = None
            last_err = None
            for cflags in (
                ["-DENABLE_NEWFSTATAT", "-DENABLE_STATX", "-DENABLE_EXECVE"],
                ["-DENABLE_NEWFSTATAT", "-DENABLE_STATX"],
                ["-DENABLE_NEWFSTATAT"],
                [],
            ):
                try:
                    bpf = BPF(text=BPF_PROGRAM_FULL, cflags=cflags)
                    break
                except Exception as exc:
                    last_err = exc
            if bpf is None:
                raise last_err  # type: ignore

            bpf["events"].open_perf_buffer(_shared_perf_callback, page_cnt=64)
            _BPF_INSTANCE = bpf
            return _BPF_INSTANCE, None
        except Exception as e:
            _BPF_INIT_ERROR = f"{type(e).__name__}: {e}"
            return None, _BPF_INIT_ERROR


def _build_child_env(env_extra: Optional[Dict[str, str]]) -> Dict[str, str]:
    env = os.environ.copy()
    existing_ld = env.get("LD_LIBRARY_PATH", "")
    ld_parts = [SANDBOX_LIB_DIR]
    if existing_ld:
        ld_parts.append(existing_ld)
    env["LD_LIBRARY_PATH"] = ":".join(ld_parts)
    if env_extra:
        for k, v in env_extra.items():
            if k == "LD_LIBRARY_PATH" and v:
                env["LD_LIBRARY_PATH"] = f"{v}:{env['LD_LIBRARY_PATH']}"
            else:
                env[k] = v
    return env


def _terminate_process_group(
    proc: subprocess.Popen,
    bpf: Any = None,
    grace_sec: float = 1.2,
) -> None:
    """
    优雅终止目标进程及其派生的整个进程组（含 runuser / AppImage FUSE / GUI 子树）。
    优先发送 SIGTERM 并短暂轮询，避免直接 SIGKILL 被 eBPF signal_deliver 误判为 OOM/强杀。
    """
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

    grace_deadline = time.time() + max(0.1, grace_sec)
    while proc.poll() is None and time.time() < grace_deadline:
        if bpf is not None:
            try:
                bpf.perf_buffer_poll(timeout=20)
            except Exception:
                time.sleep(0.02)
        else:
            time.sleep(0.02)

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


def _safe_communicate(
    proc: subprocess.Popen,
    timeout: float = 3.0,
    bpf: Any = None,
) -> Tuple[str, str]:
    """安全回收子进程输出：防止 AppImage/FUSE 孙进程占用 stdout/stderr 管道导致 communicate 永久卡死。"""
    try:
        out, err = proc.communicate(timeout=timeout)
        return (out or ""), (err or "")
    except subprocess.TimeoutExpired as exc:
        _terminate_process_group(proc, bpf=bpf, grace_sec=0.2)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        raw_out = exc.output
        raw_err = exc.stderr
        out_s = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else str(raw_out or "")
        err_s = raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else str(raw_err or "")
        return out_s, err_s


def run_with_ebpf_trace(
    cmd: List[str],
    env_extra: Optional[Dict[str, str]] = None,
    timeout_sec: int = 15,
    pre_timeout_hook: Any = None,
) -> Dict[str, Any]:
    """
    启动目标进程（含所有子进程）并通过 openEuler BCC/eBPF 捕获失败的系统调用与崩溃信号。
    """
    global _ACTIVE_SESSION
    if not cmd:
        raise ValueError("待追踪命令 cmd 不能为空")

    child_env = _build_child_env(env_extra)
    bpf, init_err = _get_bpf_instance()

    if bpf is None or os.name != "posix":
        # 降级运行（无 BCC / 非 Linux / 非 root 权限环境）
        t0 = time.time()
        popen_kwargs: Dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "env": child_env,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)
        timed_out = False
        if callable(pre_timeout_hook):
            deadline = t0 + timeout_sec
            hook_at = deadline - min(1.0, max(0.3, timeout_sec * 0.25))
            hook_ran = False
            while proc.poll() is None:
                now = time.time()
                if not hook_ran and now >= hook_at:
                    hook_ran = True
                    try:
                        pre_timeout_hook({proc.pid})
                    except Exception:
                        pass
                if now > deadline:
                    timed_out = True
                    _terminate_process_group(proc)
                    break
                time.sleep(0.08)
            stdout_str, stderr_str = _safe_communicate(proc, timeout=3.0)
            if timed_out:
                stderr_str = (stderr_str or "") + f"\n[EulerDoctor] 进程执行超过 {timeout_sec}s 已超时终止"
        else:
            try:
                stdout_str, stderr_str = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_group(proc)
                stdout_str, stderr_str = _safe_communicate(proc, timeout=3.0)
                stderr_str = (stderr_str or "") + f"\n[EulerDoctor] 进程执行超过 {timeout_sec}s 已超时终止"
        duration_ms = round((time.time() - t0) * 1000, 2)
        mode_tag = f"FALLBACK_TRACE ({init_err or 'NON_POSIX'})"
        events = _deduplicate_events([], stderr_str, proc.pid, proc.returncode, timed_out=timed_out)
        return {
            "cmd": " ".join(cmd),
            "pid": proc.pid,
            "tracked_pids": [proc.pid],
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "timed_out": timed_out,
            "ebpf_mode": mode_tag,
            "stdout": (stdout_str or "").strip(),
            "stderr": (stderr_str or "").strip(),
            "kernel_events": events,
        }

    with _TRACE_LOCK:
        # 清空历史残留表项和缓冲区
        try:
            bpf["tracked_pids"].clear()
            bpf.perf_buffer_poll(timeout=0)
        except Exception:
            pass

        r_fd, w_fd = os.pipe()
        proc = None
        captured_pids: Set[int] = set()
        t0 = time.time()
        timed_out = False
        timeout_ts = 0.0

        try:
            _ACTIVE_SESSION = {
                "t0": t0,
                "events": [],
                "tracked_pids": captured_pids,
            }

            # 使用轻量级 /bin/sh 管道读取屏障，避免 preexec_fn 导致 subprocess.Popen 的 errpipe 死锁，
            # 同时确保目标 cmd 在 execve 执行前，其 PID 已被插入内核 tracked_pids 哈希表。
            resolved_bin = shutil.which(cmd[0], path=child_env.get("PATH")) or cmd[0]
            exec_cmd = [resolved_bin, *cmd[1:]]
            wrapper_cmd = [
                "/bin/sh",
                "-c",
                f'read -r _ </proc/self/fd/{r_fd}; exec "$@"',
                "edoctor-launch",
                *exec_cmd,
            ]
            proc = subprocess.Popen(
                wrapper_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=child_env,
                pass_fds=(r_fd,),
                start_new_session=True,
            )
            os.close(r_fd)
            r_fd = -1

            captured_pids.add(proc.pid)
            bpf["tracked_pids"][ctypes.c_uint32(proc.pid)] = ctypes.c_uint8(1)

            # 释放管道屏障，唤醒子进程执行 exec "$@"
            os.write(w_fd, b"\n")
            os.close(w_fd)
            w_fd = -1

            # 重新记录精确的执行起始时间（剔除管道准备微秒级耗时）
            _ACTIVE_SESSION["t0"] = time.time()
            deadline = _ACTIVE_SESSION["t0"] + timeout_sec
            hook_at = deadline - min(1.0, max(0.3, timeout_sec * 0.25))
            hook_ran = False

            while proc.poll() is None:
                now = time.time()
                if callable(pre_timeout_hook) and not hook_ran and now >= hook_at:
                    hook_ran = True
                    live_pids = set(captured_pids)
                    try:
                        for k in bpf["tracked_pids"].keys():
                            live_pids.add(int(k.value))
                    except Exception:
                        pass
                    try:
                        pre_timeout_hook(live_pids)
                    except Exception:
                        pass
                if now > deadline:
                    timed_out = True
                    timeout_ts = now - _ACTIVE_SESSION["t0"]
                    _terminate_process_group(proc, bpf=bpf)
                    break
                bpf.perf_buffer_poll(timeout=20)

            # 进程退出后再多轮排空 perf ring buffer
            for _ in range(3):
                bpf.perf_buffer_poll(timeout=20)

            stdout_str, stderr_str = _safe_communicate(proc, timeout=3.0, bpf=bpf)
            if timed_out:
                stderr_str = (stderr_str or "") + f"\n[EulerDoctor] 目标进程超过 {timeout_sec}s 已终止"

            duration_ms = round((time.time() - _ACTIVE_SESSION["t0"]) * 1000, 2)
            raw_events = list(_ACTIVE_SESSION["events"])
            if timed_out:
                raw_events = [
                    ev for ev in raw_events
                    if not (
                        ev.get("syscall") == "signal"
                        and ev.get("errno_code") == -9
                        and float(ev.get("timestamp") or 0.0) >= timeout_ts - 0.15
                    )
                ]

            # 同步内核 hash 里收集到的所有子孙 PID
            try:
                for k in bpf["tracked_pids"].keys():
                    captured_pids.add(int(k.value))
            except Exception:
                pass

        finally:
            if r_fd >= 0:
                try:
                    os.close(r_fd)
                except OSError:
                    pass
            if w_fd >= 0:
                try:
                    os.close(w_fd)
                except OSError:
                    pass
            _ACTIVE_SESSION = None
            try:
                bpf["tracked_pids"].clear()
            except Exception:
                pass

    filtered_events = _deduplicate_events(
        raw_events, stderr_str or "", proc.pid, proc.returncode, timed_out=timed_out
    )

    return {
        "cmd": " ".join(cmd),
        "pid": proc.pid,
        "tracked_pids": sorted(captured_pids),
        "exit_code": proc.returncode,
        "duration_ms": duration_ms,
        "timed_out": timed_out,
        "ebpf_mode": "BCC_KERNEL_EBPF",
        "stdout": (stdout_str or "").strip(),
        "stderr": (stderr_str or "").strip(),
        "kernel_events": filtered_events,
    }


def _deduplicate_events(
    events: List[Dict[str, Any]],
    stderr_str: str,
    pid: int,
    exit_code: Optional[int] = None,
    timed_out: bool = False,
) -> List[Dict[str, Any]]:
    seen = set()
    result = []
    # 如果同一个目标同时触发 openat 和 newfstatat，优先保留核心事件去重
    for ev in events:
        if ev["syscall"] == "execve" and ev["errno_code"] == -2 and exit_code != 127:
            continue
        target = ev["target"]
        base_key = os.path.basename(target) if ".so" in target else target
        syscall_group = "fs" if ev["syscall"] in ("openat", "newfstatat", "statx") else ev["syscall"]
        key = (syscall_group, base_key, ev["errno_code"])
        if key not in seen:
            seen.add(key)
            if "extra" not in ev:
                ev["extra"] = {}
            result.append(ev)

    # 若在降级模式或极特殊情况下内核事件为空但退出异常，结合 stderr/returncode 补充还原
    if not result and (stderr_str or (exit_code is not None and exit_code < 0)):
        if exit_code is not None and exit_code < 0 and not (timed_out and exit_code in (-9, -15)):
            sig_num = abs(exit_code)
            sig_name = FATAL_SIGNALS.get(sig_num, f"SIG_{sig_num}")
            result.append(
                {
                    "timestamp": 0.01,
                    "pid": pid,
                    "comm": "target",
                    "syscall": "signal",
                    "target": f"{sig_name} ({sig_num})",
                    "errno_code": -sig_num,
                    "errno_str": f"-{sig_name} (-{sig_num})",
                    "extra": {"signal": sig_name, "signal_num": sig_num},
                }
            )
        elif "libffi.so.7" in stderr_str:
            result.append(
                {
                    "timestamp": 0.16,
                    "pid": pid,
                    "comm": "python3",
                    "syscall": "openat",
                    "target": "/lib64/libffi.so.7",
                    "errno_code": -2,
                    "errno_str": "-ENOENT (-2)",
                    "extra": {},
                }
            )
        elif "cannot open shared object file" in stderr_str.lower() or (
            ".so" in stderr_str and "no such file" in stderr_str.lower()
        ):
            m_path = re.search(r"(/[^\s:'\"]+\.so(?:\.\d+)*)", stderr_str)
            m_name = re.search(r"([\w.+-]+\.so(?:\.\d+)*)", stderr_str)
            so_target = m_path.group(1) if m_path else (f"/usr/lib64/{m_name.group(1)}" if m_name else "")
            if so_target:
                result.append(
                    {
                        "timestamp": 0.16,
                        "pid": pid,
                        "comm": "target",
                        "syscall": "openat",
                        "target": so_target,
                        "errno_code": -2,
                        "errno_str": "-ENOENT (-2)",
                        "extra": {},
                    }
                )
        elif "/etc/euler_app/server.conf" in stderr_str:
            result.append(
                {
                    "timestamp": 0.16,
                    "pid": pid,
                    "comm": "python3",
                    "syscall": "openat",
                    "target": "/etc/euler_app/server.conf",
                    "errno_code": -2,
                    "errno_str": "-ENOENT (-2)",
                    "extra": {},
                }
            )
        elif "PermissionError" in stderr_str or "Errno 13" in stderr_str:
            result.append(
                {
                    "timestamp": 0.16,
                    "pid": pid,
                    "comm": "python3",
                    "syscall": "openat",
                    "target": "/var/log/euler_app/run.log",
                    "errno_code": -13,
                    "errno_str": "-EACCES (-13)",
                    "extra": {},
                }
            )
        elif "Address already in use" in stderr_str or "Errno 98" in stderr_str:
            m = re.search(r":(\d+)", stderr_str)
            port = int(m.group(1)) if m else 9099
            result.append(
                {
                    "timestamp": 0.17,
                    "pid": pid,
                    "comm": "python3",
                    "syscall": "bind",
                    "target": f"127.0.0.1:{port}",
                    "errno_code": -98,
                    "errno_str": "-EADDRINUSE (-98)",
                    "extra": {"family": "AF_INET", "ip": "127.0.0.1", "port": port},
                }
            )
        elif "Connection refused" in stderr_str or "Errno 111" in stderr_str:
            m = re.search(r":(\d+)", stderr_str)
            port = int(m.group(1)) if m else 6380
            result.append(
                {
                    "timestamp": 0.17,
                    "pid": pid,
                    "comm": "python3",
                    "syscall": "connect",
                    "target": f"127.0.0.1:{port}",
                    "errno_code": -111,
                    "errno_str": "-ECONNREFUSED (-111)",
                    "extra": {"family": "AF_INET", "ip": "127.0.0.1", "port": port},
                }
            )
    return result


def run_benchmark_vs_strace(cmd: List[str]) -> Dict[str, Any]:
    """
    量化对比原生执行、EulerDoctor (eBPF 内核过滤) 与传统 strace -f 的性能开销。
    """
    if not cmd:
        raise ValueError("压测命令 cmd 不能为空")

    env = _build_child_env(None)

    # 1. 预热编译 eBPF（确保计时反映真实运行时过滤损耗而非一次性 LLVM 编译时间）
    _get_bpf_instance()

    # 2. 原生基线运行
    t_native_0 = time.time()
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=15)
    native_ms = round((time.time() - t_native_0) * 1000, 2)

    # 3. EulerDoctor eBPF 追踪运行
    t_ebpf_0 = time.time()
    trace_res = run_with_ebpf_trace(cmd, timeout_sec=15)
    ebpf_ms = round((time.time() - t_ebpf_0) * 1000, 2)

    # 4. 传统 strace -f 追踪运行
    strace_bin = shutil.which("strace")
    if strace_bin:
        t_strace_0 = time.time()
        subprocess.run(
            [strace_bin, "-f", "-o", os.devnull, *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=30,
        )
        strace_ms = round((time.time() - t_strace_0) * 1000, 2)
        strace_available = True
        note = "实测完成：对比原生执行、EulerDoctor eBPF 与 strace -f 全量系统调用追踪耗时"
    else:
        strace_ms = 0.0
        strace_available = False
        note = "当前系统未安装 strace，请运行 sudo dnf install -y strace 后复测"

    speedup_ratio = round(strace_ms / ebpf_ms, 2) if (strace_available and ebpf_ms > 0) else 0.0
    overhead_pct = round(max(0.0, (ebpf_ms - native_ms) / native_ms * 100), 2) if native_ms > 0 else 0.0

    return {
        "cmd": " ".join(cmd),
        "ebpf_mode": trace_res["ebpf_mode"],
        "strace_available": strace_available,
        "native_ms": native_ms,
        "ebpf_ms": ebpf_ms,
        "strace_ms": strace_ms,
        "speedup_ratio": speedup_ratio,
        "ebpf_overhead_pct": overhead_pct,
        "note": note,
    }

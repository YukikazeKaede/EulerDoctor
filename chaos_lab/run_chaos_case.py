#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor 故障靶场 (Chaos Lab)
提供 7 个真实的 Linux / openEuler 软件运行与迁移故障场景，供 eBPF 追踪与 AI 自愈测试。

Case 1~5：动态库缺失、配置缺失、权限拒绝、端口占用、依赖服务断连
Case 6   ：非特权用户绑定 80 特权端口，真实触发内核 -EACCES / -EPERM
Case 7   ：C 指针空解引用，真实触发内核 SIGSEGV (11) 段错误崩溃
"""
import ctypes
import errno
import os
import socket
import subprocess
import sys
import time

CHAOS_CASES = {
    1: {
        "id": 1,
        "title": "跨系统迁移：缺失旧版动态链接库 (libffi.so.7)",
        "category": "动态库缺失 (-ENOENT)",
        "description": "模拟从 Ubuntu 20.04 迁移过来的二进制程序请求加载 libffi.so.7，但 openEuler 24.03 默认仅安装了高版本 libffi.so.8 导致程序闪退。",
    },
    2: {
        "id": 2,
        "title": "服务启动失败：核心配置文件缺失 (/etc/euler_app/server.conf)",
        "category": "配置文件缺失 (-ENOENT)",
        "description": "模拟应用启动时读取 /etc/euler_app/server.conf 失败退出（常见于未初始化配置模板或路径硬编码差异）。",
    },
    3: {
        "id": 3,
        "title": "权限安全拦截：日志目录只读不可写 (/var/log/euler_app/run.log)",
        "category": "权限被拒绝 (-EACCES)",
        "description": "模拟服务进程尝试向受保护或权限配置错误的目录 /var/log/euler_app/run.log 写入运行日志时触发 -EACCES 崩溃。",
    },
    4: {
        "id": 4,
        "title": "网络端口冲突：业务端口 9099 被僵尸进程霸占",
        "category": "端口占用 (-EADDRINUSE)",
        "description": "模拟微服务启动绑定 0.0.0.0:9099 端口时，因残留僵尸进程已占用该端口导致 bind() 系统调用返回 -EADDRINUSE 闪退。",
    },
    5: {
        "id": 5,
        "title": "依赖服务断连：本地缓存服务端口 (127.0.0.1:6380) 拒绝连接",
        "category": "连接被拒绝 (-ECONNREFUSED)",
        "description": "模拟业务程序启动时连接本地依赖的缓存/数据库组件 (127.0.0.1:6380) 触发 connect() 返回 -ECONNREFUSED 异常退出。",
    },
    6: {
        "id": 6,
        "title": "特权端口拒绝：非特权用户绑定 80 端口触发 -EACCES / -EPERM",
        "category": "权限不足 (-EACCES / -EPERM)",
        "description": "模拟从 Ubuntu 迁移过来的 Web 服务以普通用户身份直接监听 80 端口，内核因该端口 < 1024 属特权端口而拒绝 bind()，返回 -EACCES (-13)。",
    },
    7: {
        "id": 7,
        "title": "内存越界崩溃：C 指针空解引用触发 SIGSEGV (11) 段错误",
        "category": "段错误 (SIGSEGV -11)",
        "description": "模拟 C 扩展或本地库因空指针解引用导致内核投递致命信号 SIGSEGV (11)，进程被信号杀死（退出码 139）。用于验证 eBPF 崩溃信号探针与 AI 的代码级根因分析能力。",
    },
}


def run_case(case_id: int):
    # 稍微等待 150ms，确保外部 eBPF 探针已挂载完成并记录目标 PID
    time.sleep(0.15)

    if case_id == 1:
        # 优先读取沙箱修复后的 LD_LIBRARY_PATH
        lib_dir = "/tmp/euler_doctor_sandbox/lib"
        custom_path = os.path.join(lib_dir, "libffi.so.7")
        print("[TargetApp] 正在初始化跨平台计算引擎，尝试加载动态库 libffi.so.7 ...")
        if os.path.exists(custom_path):
            ctypes.CDLL(custom_path)
            print("[TargetApp] ✅ 成功通过兼容层加载 libffi.so.7！引擎启动成功！")
            sys.exit(0)
        else:
            # 触发内核 openat(".../libffi.so.7", ...) -> -ENOENT
            ctypes.CDLL("libffi.so.7")

    elif case_id == 2:
        conf_path = "/etc/euler_app/server.conf"
        print(f"[TargetApp] 正在读取核心配置文件 {conf_path} ...")
        with open(conf_path, "r", encoding="utf-8") as f:
            content = f.read().strip()
        print(f"[TargetApp] ✅ 配置文件加载成功 ({content})！服务正常运行！")
        sys.exit(0)

    elif case_id == 3:
        log_dir = "/var/log/euler_app"
        log_file = os.path.join(log_dir, "run.log")
        os.makedirs(log_dir, exist_ok=True)
        # 如果还没有被 EulerDoctor 修复标记，则故意将文件设为 0400 且尝试以普通只读限制打开写入
        fix_flag = "/tmp/euler_doctor_sandbox/case3_fixed"
        if not os.path.exists(fix_flag):
            if not os.path.exists(log_file):
                with open(log_file, "w") as f:
                    f.write("init\n")
            os.chmod(log_file, 0o000)  # 移除所有读写权限，触发内核 -EACCES (-13)
        print(f"[TargetApp] 正在打开日志文件 {log_file} 写入启动流水...")
        # 注意：root 用户在 Linux 默认拥有 CAP_DAC_OVERRIDE，为真实触发内核 -EACCES，临时降权到 nobody (uid 65534)
        if os.geteuid() == 0 and not os.path.exists(fix_flag):
            os.seteuid(65534)
        with open(log_file, "a", encoding="utf-8") as f:
            f.write("Service started successfully!\n")
        print("[TargetApp] ✅ 日志写入成功！服务权限正常！")
        sys.exit(0)

    elif case_id == 4:
        port = 9099
        pid_file = "/tmp/euler_doctor_zombie_9099.pid"
        fix_flag = "/tmp/euler_doctor_sandbox/case4_fixed"

        # 清理上一次遗留但进程已死的 pid 文件，否则会误以为端口还被占着
        if os.path.exists(pid_file):
            try:
                with open(pid_file, "r") as f:
                    old_pid = int(f.read().strip())
                os.kill(old_pid, 0)
            except Exception:
                try:
                    os.remove(pid_file)
                except OSError:
                    pass

        # 如果未被修复且端口未占用，先在后台派生一个霸占 9099 端口的僵尸进程。
        #
        # 必须用 subprocess.Popen 而不是 os.fork()：
        # fork 出的子进程会继承父进程的 stdout/stderr 管道，外部 eBPF 追踪器在
        # proc.communicate() 时等不到 EOF（子进程还在睡 300 秒），
        # 表现为诊断卡住 3 秒后抛 TimeoutExpired、上层拿不到任何结果。
        # 这里把三个标准流全部重定向到 DEVNULL，并用 start_new_session 脱离会话。
        if not os.path.exists(fix_flag) and not os.path.exists(pid_file):
            blocker_code = (
                "import socket, time\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                f"s.bind(('127.0.0.1', {port}))\n"
                "s.listen(1)\n"
                "time.sleep(300)\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", blocker_code],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            with open(pid_file, "w") as f:
                f.write(str(proc.pid))

            # 等端口真正进入 LISTEN，避免父进程抢先 bind 成功导致靶场失效
            for _ in range(40):
                time.sleep(0.05)
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                probe.settimeout(0.1)
                try:
                    probe.connect(("127.0.0.1", port))
                    probe.close()
                    break
                except OSError:
                    probe.close()

        print(f"[TargetApp] 正在绑定业务监听端口 127.0.0.1:{port} ...")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", port))
        s.close()
        print(f"[TargetApp] ✅ 端口 {port} 绑定成功！Web 微服务已就绪！")
        sys.exit(0)

    elif case_id == 5:
        port = 6380
        print(f"[TargetApp] 正在连接本地依赖缓存服务 127.0.0.1:{port} ...")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # 注意：这里绝对不能 settimeout()。
        # 一旦设置超时，socket 会切成非阻塞，connect() 先返回 -EINPROGRESS(-115)，
        # 真正的 ECONNREFUSED 是 Python 事后从 getsockopt(SO_ERROR) 读出来的，
        # 内核侧从未返回过 -111，eBPF 的 sys_exit_connect 就抓不到这个故障（且 -115 会被刻意过滤）。
        # 阻塞式 connect 连 127.0.0.1 上一个没人监听的端口会立刻收到 RST，
        # 内核直接返回 -ECONNREFUSED(-111)，探针才能拿到真实端口与错误码。
        s.connect(("127.0.0.1", port))
        s.close()
        print(f"[TargetApp] ✅ 成功连接本地依赖服务 127.0.0.1:{port}！业务初始化完成！")
        sys.exit(0)

    elif case_id == 6:
        port = 80
        fix_flag = "/tmp/euler_doctor_sandbox/case6_fixed"
        print(f"[TargetApp] 正在以普通用户身份绑定 Web 监听端口 0.0.0.0:{port} ...")

        # root 拥有 CAP_NET_BIND_SERVICE，不降权照样能绑 80，因此必须真正切到 nobody 才能触发内核拒绝
        orig_euid = os.geteuid()
        dropped = False
        if orig_euid == 0 and not os.path.exists(fix_flag):
            os.seteuid(65534)  # nobody
            dropped = True
            print(f"[TargetApp] 已降权至 nobody(65534)，当前 euid={os.geteuid()}")

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # 真实调用 bind()，由内核判定特权端口并返回 -EACCES (-13)
            s.bind(("0.0.0.0", port))
            s.close()
            print(f"[TargetApp] ✅ 端口 {port} 绑定成功（当前用户具备 CAP_NET_BIND_SERVICE）")
        except PermissionError as exc:
            code = exc.errno if exc.errno else errno.EACCES
            # 直接向上抛出，让进程自然崩溃，eBPF 在 sys_exit_bind 处捕获负返回值
            print(f"[TargetApp] ❌ 内核拒绝绑定特权端口: {exc.strerror} (errno={code})")
            raise
        finally:
            if dropped:
                os.seteuid(orig_euid)
        sys.exit(0)

    elif case_id == 7:
        print("[TargetApp] 正在执行原生图像处理算子（模拟 C 扩展）...")
        print("[TargetApp] 算子入口: image_filter, 第 128 行解引用 out_buf 指针")
        # 空指针解引用：在 C 层真实访问地址 0，内核投递 SIGSEGV (11) 而非 Python 异常。
        # 该调用不会返回，进程被信号直接杀死，退出码 139（shell 语义）/ -11（Python 语义）。
        ctypes.string_at(0)
        print("[TargetApp] ❌ 正常情况下不可能执行到这里")

    else:
        print(f"[TargetApp] 未知案例编号 {case_id}，可用范围 1~7")
        sys.exit(64)


def list_cases():
    for cid in sorted(CHAOS_CASES):
        meta = CHAOS_CASES[cid]
        print(f"Case {cid}: [{meta['category']}] {meta['title']}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("-l", "--list"):
        list_cases()
        sys.exit(0)
    cid = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    run_case(cid)

# 《EulerDoctor（欧拉急诊室）》设计文档——队长负责章节（供统稿合入 `docs/DESIGN_DOC.md`）

> **编写人**：队长（成员 1）  
> **适用范围**：`edoctor/ebpf_tracer.py`、`edoctor/healer_sandbox.py`、`scripts/setup_openeuler.sh`、`packaging/euler-doctor.spec`、`tests/test_leader_modules.py`  
> **统稿说明**：本文档严格依据当前主干实际源码与实测日志撰写，供队友 3 直接合入终版 `docs/DESIGN_DOC.md` 对应章节；文档内容遵循 CC-BY-SA 4.0 协议。

---

## 1. 总体架构与四层解耦设计

EulerDoctor 采用**“四层解耦 + 四大标准 JSON 契约（契约 A/B/C/D）”**的微服务级模块化架构，确保内核态低开销采集、发行版知识检索、大模型根因推理与事务型隔离修复各司其职、可独立演进与降级容错：

1. **内核态 eBPF 取证层（`edoctor/ebpf_tracer.py`）**：基于 `BCC` 编译加载内核 Tracepoint 探针，在内核态过滤 99% 以上正常系统调用，仅将返回负值的异常事件与致命崩溃信号通过 `BPF_PERF_OUTPUT` 上报用户态，输出标准 **契约 A（`trace_result`）**。
2. **openEuler 环境探针与 RAG 检索层（`edoctor/openeuler_probe.py` + `knowledge_base.json`）**：根据契约 A 捕获的系统调用、错误码与目标路径，动态调用 `ldconfig -p`、`dnf provides`、`ss`、`getenforce` 等命令取证，并匹配 44 条跨发行版故障映射知识库，输出 **契约 B（`probe_result`）**。
3. **AI 诊断大脑与安全策略清洗层（`edoctor/ai_doctor.py`）**：将契约 A 与契约 B 拼装为结构化“病历单”，优先调用 DeepSeek API，断网或无 Key 时自动无缝降级至本地专家规则 + RAG 引擎；所有处方均经过 `_sanitize_actions()` 白名单二次清洗，对代码缺陷或高危操作强制输出 `NONE`，输出 **契约 C（`ai_diagnosis`）**。
4. **安全自愈沙箱与双端交互层（`edoctor/healer_sandbox.py` + `web_server.py` + `cli.py`）**：仅执行 6 种白名单修复原语，所有文件备份、兼容软链与状态变更写入 `tx_<tx_id>.json` 事务快照（**契约 D**），支持 `LD_LIBRARY_PATH` 隔离注入重跑验证与“事务时光机”逆序一键无损回滚。

```mermaid
flowchart TD
    Target["待诊断目标进程 / Chaos Lab 7 大靶场"]

    subgraph Kernel["1. 内核态 eBPF 零侵入取证层 (ebpf_tracer.py)"]
        Pipe["POSIX 管道屏障 (/bin/sh fd 同步)"]
        Hash["BPF_HASH(tracked_pids) + sched_process_fork"]
        TP["Tracepoint: openat / newfstatat / statx / execve / bind / connect / signal_deliver"]
        Perf["BPF_PERF_OUTPUT(events) (仅 ret < 0 与致命信号上报)"]
        Target -- "execve 前挂起等待" --> Pipe
        Pipe -- "写入父 PID 后唤醒" --> Hash
        Target -. "系统调用与信号" .-> TP
        Hash -. "is_tracked(pid)" .-> TP
        TP --> Perf
    end

    subgraph ProbeRAG["2. openEuler 环境探针与知识库层 (openeuler_probe.py)"]
        Probe["动态取证: ldconfig / dnf provides / ss / ls -ld / getenforce"]
        KB["knowledge_base.json (44 条无架构后缀映射库)"]
    end

    subgraph Brain["3. AI 诊断与防幻觉清洗层 (ai_doctor.py)"]
        LLM["DeepSeek API (在线推理) / Local RAG (离线兜底)"]
        Sanitize["_sanitize_actions() 白名单二次清洗 + NONE 阻断"]
        LLM --> Sanitize
    end

    subgraph SandboxUI["4. 事务沙箱与双端交互层"]
        Sandbox["healer_sandbox.py (6 原语 + /tmp/euler_doctor_sandbox + tx_*.json)"]
        UI["FastAPI Web 急诊大屏 (web_server.py) / Rich CLI (cli.py)"]
        Rollback["rollback_transaction() 逆序无损回滚"]
        Sandbox <--> Rollback
    end

    Perf -- "契约 A: trace_result" --> Probe
    Probe -- "契约 B: probe_result" --> LLM
    Sanitize -- "契约 C: ai_diagnosis" --> UI
    UI -- "确认执行 / 一键回滚" --> Sandbox
    Sandbox -- "契约 D + env_patch 重跑验证" --> Target
```

---

## 2. 内核态 eBPF 零竞态追踪引擎设计（`edoctor/ebpf_tracer.py`）

### 2.1 架构无关 Tracepoint 选型（x86_64 / AArch64 源码零修改）

在同时支持 `x86_64` 与 `AArch64`（ARM64）时，若采用 `kprobe` 挂载内核内部符号（如 `do_sys_open`）或硬编码系统调用号，必然会遇到内核版本演进改名或 `x86_64` 与 `arm64` 系统调用号不一致导致的移植失败。因此，EulerDoctor 的主程序 `BPF_PROGRAM_FULL` 全部采用内核稳定 ABI 的 **`TRACEPOINT_PROBE`**：

| Tracepoint 探针点 | 捕获机制与追踪字段 | 工程作用与双架构兼容性 |
| :--- | :--- | :--- |
| `sched:sched_process_fork` | 读取 `parent_tgid` 与 `args->parent_pid`，命中 `tracked_pids` 后自动将 `args->child_pid` 插入 `tracked_pids` | 解决 `sh -c`、包装脚本或服务拉起器（如靶场与业务启动脚本）的**多级子/孙进程树自动纳管**问题 |
| `syscalls:sys_enter/exit_openat`<br>`sys_enter/exit_newfstatat`<br>`sys_enter/exit_statx`<br>`sys_enter/exit_execve` | `enter` 阶段以 `u64 pid_tgid` 为键暂存 `args->filename` 用户态指针；`exit` 阶段仅当 `args->ret < 0` 时调用 `bpf_probe_read_user_str` 读取路径并提交 `events` | 精准拦截缺库/缺文件（`-ENOENT = -2`）、权限拒绝（`-EACCES = -13`）；后三组探针通过 `#ifdef ENABLE_NEWFSTATAT / ENABLE_STATX / ENABLE_EXECVE` 条件编译并支持四级回退降级编译 |
| `syscalls:sys_enter/exit_bind`<br>`sys_enter/exit_connect` | `enter` 阶段记录 `struct sock_req_t { u64 addr_ptr; u32 addrlen; }`；`exit` 阶段过滤非阻塞套接字的 `-EINPROGRESS (-115)`，其余 `ret < 0` 时读取 `struct ipv4_addr_t` | 通过 `bpf_ntohs(sa.sin_port)` 与 `sa.sin_addr` 解析真实 `AF_INET (2)` IP:Port、`AF_INET6 (10)` 端口及 `AF_UNIX (1)` 套接字路径，定位 `-EADDRINUSE (-98)`、`-ECONNREFUSED (-111)`、`-EACCES (-13)` |
| `signal:signal_deliver` | 仅当 `is_tracked(pid)` 且 `args->sig` 属于 `{4(SIGILL), 6(SIGABRT), 7(SIGBUS), 8(SIGFPE), 9(SIGKILL), 11(SIGSEGV)}` 时提交 `syscall="signal"` 事件（`ret = -sig`） | 直接在内核态抓获空指针段错误、异常中止、OOM 强杀等致命崩溃现场 |

所有事件统一封装为固定结构体 `struct event_t`（包含 `pid`、`ret`、`sa_family`、`sa_port`、`sa_addr`、`comm[TASK_COMM_LEN]`、`syscall[16]`、`filename[256]`），在用户态回调 `_shared_perf_callback()` 中转换为标准契约 A 字典。

### 2.2 POSIX 管道屏障：消除短命令“探针未挂先退”的零竞态机制

传统 eBPF 追踪短生命周期命令（如启动 50ms 即因缺库闪退的程序）存在经典启动竞态：若先启动子进程，BCC/LLVM 编译耗时往往长于子进程生命周期；若先预热 BPF 但子进程已在 `Popen` 返回瞬间完成关键系统调用，用户态尚未来得及将 `proc.pid` 写入 `tracked_pids`，核心故障事件已被漏掉。同时在多线程 Web 服务中使用 Python `subprocess.Popen(..., preexec_fn=...)` 存在 `fork` 后持锁死锁风险。

为此，`run_with_ebpf_trace()` 设计了**无 `preexec_fn` 的 POSIX 管道屏障启动协议**：

```mermaid
sequenceDiagram
    autonumber
    participant Parent as EulerDoctor 父进程 (ebpf_tracer)
    participant Kernel as Linux 内核 (tracked_pids BPF_HASH)
    participant Wrapper as 轻量级 /bin/sh 屏障进程
    participant Target as 目标程序 (execve 替换)

    Parent->>Kernel: _get_bpf_instance() 单例编译/复用 BPF 探针
    Parent->>Parent: os.pipe() 创建管道 (r_fd, w_fd)
    Parent->>Wrapper: subprocess.Popen(["/bin/sh", "-c", "read -r _ </proc/self/fd/N; exec \"$@\"", ...], pass_fds=(r_fd,))
    Note over Wrapper: 子进程在 read 处阻塞挂起<br/>此时目标程序尚未 execve，零目标系统调用发生
    Parent->>Kernel: 将 wrapper PID 插入 bpf["tracked_pids"][pid] = 1
    Parent->>Wrapper: os.write(w_fd, b"\n") 并关闭写端，更新精确计时起点 t0
    Wrapper->>Target: 解除阻塞，执行 exec "$@" 替换进程映像（PID 不变）
    Note over Target,Kernel: 目标进程的第一条系统调用起即被 100% 锁定跟踪，子进程由 sched_process_fork 继承
    Target-->>Kernel: 触发失败 openat/bind/connect 或 signal_deliver
    Kernel-->>Parent: perf_buffer_poll() 排空上报事件
```

### 2.3 跨发行版工程鲁棒性设计

1. **单次编译实例缓存（`_get_bpf_instance()`）**：通过全局互斥锁 `_BPF_LOCK` 懒加载并缓存 `_BPF_INSTANCE`，并通过 `_TRACE_LOCK` 串行化单次追踪会话，彻底消除每次诊断都要承担 `1~2 s`（x86_64）/ `~0.23 s`（ARM64 HVF）LLVM 冷编译延迟的问题，同时开启 `page_cnt=64` 的 `perf_buffer`。
2. **多发行版 BCC 模块兼容（`_import_bpf_class()`）**：openEuler 24.03 官方源包名为 `python3-bpfcc`、Python 模块名为 `bpfcc`，而部分环境为 `python3-bcc` (`bcc`)。`_import_bpf_class()` 按顺序尝试导入 `bcc` 与 `bpfcc`，并兜底扫描 `/usr/lib/python3*/site-packages` 与 `/usr/lib64/python3*/site-packages`。
3. **内核头文件小版本错位自愈（`_ensure_kernel_headers()`）**：当虚拟机运行内核与已安装的 `kernel-devel` 存在小版本差导致 `/lib/modules/<uname -r>/build` 缺失或断链时，自动扫描 `/usr/src/kernels/*` 中主次版本匹配的源码树，注入 `BCC_KERNEL_SOURCE` 环境变量并在 root 权限下补建兼容软链接。
4. **双架构降噪与去重（`NOISE_SUBSTRINGS` + `_deduplicate_events()`）**：过滤动态链接器常规探测路径（`/etc/ld.so.preload`、`tls/x86_64`、`tls/aarch64`、`haswell/`、`glibc-hwcaps`、Python 路径与 `__pycache__`、`.pyc`），并过滤屏障 `sh` 打开 `/dev/tty` 返回 `-ENXIO (-6)` 的启动噪声；对同一目标连续触发 `openat` / `newfstatat` / `statx` 合并为 `"fs"` 组去重；针对无 root 或跨平台测试场景自动退回 `FALLBACK_TRACE` 模式并基于 `stderr` / 负退出码做事件兜底还原。

---

## 3. 通用白名单安全自愈沙箱与事务时光机设计（`edoctor/healer_sandbox.py`）

针对 AI 运维工具“大模型幻觉误删系统文件/误杀关键服务/改坏无法复原”的核心风险，`healer_sandbox.py` 摒弃自由 Shell 执行模型，采用**“严格白名单原语 + 四层纵深安全拦截 + 事务快照逆序回滚”**设计。

### 3.1 六大白名单原语与四层纵深防护

`execute_repair_actions(actions, tx_id="")` 仅接收以下 6 类结构化原语及显式空动作 `NONE`：

| 原语类型 (`action_type`) | 允许参数 | 隔离与安全校验边界 | 逆序回滚动作 (`rollback_transaction`) |
| :--- | :--- | :--- | :--- |
| **`SYMLINK_LIB`** | `source_lib`, `link_name` | `VALID_FILENAME_RE` (`^[a-zA-Z0-9._+-]+$`) 严防路径穿越；软链仅创建于 `/tmp/euler_doctor_sandbox/lib/`，绝不污染 `/usr/lib64`；通过 `env_patch: {"LD_LIBRARY_PATH": ...}` 注入重跑 | 删除沙箱软链（若原已有软链则恢复原 `prev_target`） |
| **`DNF_INSTALL`** | `package_name` | `VALID_PKG_RE` 正则校验防命令注入；先 `rpm -q` 判重，以列表传参调用 `["dnf", "install", "-y", pkg]`（120s 超时） | 记录安全提示（为保护系统依赖完整不自动卸载，提示手动命令） |
| **`CHMOD_FIX`** | `path`, `mode` | `os.path.abspath` 归一化；严禁修改 `/`、`FORBIDDEN_WRITE_PATHS` 及 `/dev/`、`/proc/`、`/sys/`、`/boot/` 前缀权限 | 记录修改前八进制 `old_mode`，回滚时精确恢复原权限位 |
| **`KILL_PORT_PID`** | `port` | 拦截非法端口及 `PROTECTED_PORTS = {22}`（防 SSH 失联）；通过 `_is_protected_pid()` 跳过 `pid <= 1`、当前进程、父进程及 `PROTECTED_PROCESS_NAMES`（`systemd`/`sshd`/`dbus-daemon`/`NetworkManager`/`firewalld`/`journald`/`udevd` 等） | 清除相关修复状态标记并记录被清理的僵尸 PID |
| **`WRITE_CONF`** | `path`, `content` | 仅允许写入 `ALLOWED_WRITE_PREFIXES = ("/etc/", "/tmp/", "/opt/", "/var/", "/home/")`，且禁止写入 `FORBIDDEN_WRITE_PATHS`（`/etc/passwd`、`/etc/shadow`、`/etc/sudoers`、`/etc/fstab`、`/etc/ssh/sshd_config` 等）及 `/etc/ssh/` | 若原文件存在则从 `/tmp/euler_doctor_sandbox/backups/` 备份还原；若为新建则直接删除 |
| **`START_MOCK_SERVICE`** | `port` | 仅允许 `1024 <= port <= 65535` 非特权端口；通过独立 `_spawn_mock_tcp_service()` 以 `subprocess.Popen(..., start_new_session=True)` 拉起守护服务并记 PID 文件（避免多线程内 `os.fork` 污染 FD） | 向记录的 `pid` 发送 `SIGKILL` 并清理 `.pid` 文件 |
| **`NONE`（空动作）** | `{}` | 若所有请求动作均为 `NONE`（如 Case 6 特权端口 80、Case 7 `SIGSEGV`），直接返回 `status="SKIPPED"`、**不生成 `tx_*.json` 事务快照文件**，确保系统零修改、时光机零残留 | 无需回滚 |

### 3.2 事务快照落盘与“时光机”状态机

每次产生实质修改的自愈均在 `/tmp/euler_doctor_sandbox/tx_<tx_id>.json` 写入完整前像备份与逆序回滚步骤列表 `rollback_steps`，并通过 `list_transactions()` 向 Web 大屏「事务时光机」及 `edoctor tx` 提供历史查询：

```mermaid
stateDiagram-v2
    [*] --> Validate: "接收 repair_actions"
    Validate --> SKIPPED: "全部为 NONE / 空动作 (零落盘, 不产生 tx_*.json)"
    Validate --> ExecutePrimitives: "存在白名单可执行原语"
    ExecutePrimitives --> BackupAndMutate: "前置安全校验通过并记录 old_mode / 备份 .bak"
    ExecutePrimitives --> BlockedLog: "命中 PROTECTED_PORTS / FORBIDDEN_WRITE_PATHS 等拦截规则"
    BackupAndMutate --> HEALED: "生成 tx_<tx_id>.json + 返回 env_patch"
    HEALED --> ROLLED_BACK: "用户触发 rollback_transaction(tx_id) 逆序撤销所有步骤"
    ROLLED_BACK --> [*]
    SKIPPED --> [*]
```

---

## 4. openEuler 原生 RPM 打包与跨架构一键部署方案

1. **一键环境配置与三段自检（`scripts/setup_openeuler.sh`）**：
   - 自动识别 `x86_64` 与 `aarch64` 架构，优先精确安装 `kernel-devel-$(uname -r)` 与 `kernel-headers-$(uname -r)`（仓库无精确包时优雅回退默认版本），补齐 minimal 镜像缺失的 `tar/gzip/procps-ng/util-linux/coreutils/iproute/lsof/findutils/which` 及 `bcc/bcc-tools/python3-bpfcc/strace`；
   - Python 依赖安装集成 `--default-timeout=20 --retries 2` 与清华 PyPI 镜像自动回退；
   - 执行三段强制自检：`bcc`/`bpfcc` 模块导入 $\rightarrow$ 内核头文件构建目录校验 $\rightarrow$ 编译并加载最小化 `TRACEPOINT_PROBE(syscalls, sys_enter_getpid)` 空探针及 7 大核心模块全导入校验。
2. **标准 RPM 交付与全局命令（`packaging/euler-doctor.spec` & `pyproject.toml`）**：
   - 提供标准 `BuildArch: noarch` RPM Spec（声明 `MulanPSL-2.0` 协议及 `python3`、`bcc`、`python3-bpfcc`、`strace`、`iproute`、`lsof` 运行时依赖），通过 `packaging/build_rpm.sh` 一键产出 `euler-doctor-1.0.0-1.noarch.rpm`；
   - 安装后将代码部署至 `/opt/euler-doctor` 并在系统路径注册 `/usr/bin/edoctor` 与 `/usr/bin/edoctor-web` 两个全局入口命令，同时通过 `pyproject.toml` 支持 `pip install -e .` 开发者安装模式。

---

## 5. 模块测试与双架构性能实证总结

1. **队长核心模块专项测试（`tests/test_leader_modules.py` 6 项全过）**：
   - 已在 openEuler 24.03 LTS-SP4（`x86_64` 与 `aarch64` 双架构）实测全部通过：① 任意短命令零竞态 `-ENOENT` 捕获；② `sh -c` 父子进程树派生追踪；③ `connect` (`-ECONNREFUSED`) 与 `bind` (`-EADDRINUSE`) 真实端口解析；④ `SIGSEGV` 信号捕获；⑤ `WRITE_CONF` + `CHMOD_FIX` 组合自愈与 `rollback_transaction` 逆序清理验证；⑥ `run_benchmark_vs_strace` 压测对比。
2. **双架构性能压测实证对比（20,000 次 `os.stat('/etc/hostname')` 高系统调用密度负载）**：

| 测试节点与架构 | 原生基线 | EulerDoctor (`BCC_KERNEL_EBPF`) | 传统 `strace -f` | eBPF 相对 `strace` 加速比 |
| :--- | :---: | :---: | :---: | :---: |
| **x86_64（i7 VM，3 轮中位数）** | `64.47 ms` | `108.75 ms` | `1266.61 ms` | **`11.52×`** |
| **x86_64（i9 VM，`/api/benchmark` 复测）** | `114.51 ms` | `163.16 ms` | `2170.71 ms` | **`13.30×`** |
| **AArch64（Apple M4 QEMU+HVF，3 轮中位数）** | `32.19 ms` | `90.37 ms` | `900.27 ms` | **`9.93×`** |

> **工程结论**：在高密度系统调用场景下，`strace -f` 因 `ptrace` 触发每次系统调用两次上下文切换陷入，耗时膨胀至原生基线的 `19×~28×`；而 EulerDoctor 在内核态完成过滤、仅在错误返回或致命信号发生时上报用户态，在 x86_64 与 AArch64 双架构上均实现约 **10× ~ 13.3×** 的端到端加速比。

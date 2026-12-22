# 《EulerDoctor（欧拉急诊室）》系统设计与实现文档

> **参赛赛事**：2026 全国大学生计算机系统能力大赛 · 操作系统设计赛（OS 应用开发赛道）
> **参赛单位**：上海应用技术大学 · EulerDoctor 团队
> **文档版本**：v1.1（2026-12-21 封版统稿：适配 `c695ff5` 一键启动 / 零命令行自主急诊 / 受控高权限修复）
> **文档许可**：CC-BY-SA 4.0 ｜ **代码许可**：MulanPSL-2.0

| 章节 | 主笔 | 依据 |
| :--- | :--- | :--- |
| 三 / 四 / 七 / 十三（架构、内核引擎、沙箱、部署） | 队长（成员 1） | `ebpf_tracer.py`、`healer_sandbox.py`、`setup_openeuler.sh`、`euler-doctor.spec` 实际源码与外场实测 |
| 五 / 六 / 十二（探针、知识库、AI 引擎、竞品对比） | 队友 2（章节框架） | `openeuler_probe.py`、`ai_doctor.py`、`knowledge_base.json`、`chaos_lab/` |
| 一 / 二 / 八 / 九 / 十 / 十一 / 十五（总述、Web、CLI、双架构、测试、AI 披露、统稿） | 队友 3 | `web_server.py`、`cli.py`、`tests/test_web_and_cli.py`、AArch64 实测日志 |

> **撰写原则**：本文档所有性能数字、通过率与文件路径均来自本仓库内可追溯的实测日志（见 `docs/logs/`）或源码常量；未经实测的内容一律标注"未验证"，不以经验值填充。这与第十二节竞品对比的定性说明口径一致。

---

## 一、 文档说明与阅读指引

本文档面向三类读者：

- **评委 / 答辩**：建议按 二 → 三 → 四 → 七 → 八 → 十 → 十五 顺序阅读，可在 15 分钟内掌握系统的"做什么、怎么做、凭什么可信、AI 用了多少"。
- **复现者 / 开发者**：建议按 三（契约）→ 四（内核）→ 五（探针）→ 六（AI）→ 七（沙箱）→ 十三（部署）顺序阅读，配合 `docs/ARM64_compatibility_report.md` 的环境清单落地。
- **教学使用者**：直接看配套的 `docs/OS_TEACHING_GUIDE.md`（5 个标准实验），本文档作为原理参考。

代码规模（不含知识库 JSON 与文档）：

| 模块 | 文件 | 行数 |
| :--- | :--- | ---: |
| 内核取证层 | `edoctor/ebpf_tracer.py` | 1,023 |
| 环境探针层 | `edoctor/openeuler_probe.py` | 934 |
| AI 诊断层 | `edoctor/ai_doctor.py` | 1,744 |
| 自愈沙箱层 | `edoctor/healer_sandbox.py` | 747 |
| 零命令行自主急诊引擎 | `edoctor/auto_doctor.py` | 1,851 |
| 受控高权限修复执行器 | `edoctor/privileged_healer.py` | 1,704 |
| Web 大屏 | `edoctor/web_server.py` | 2,055 |
| 终端 CLI | `edoctor/cli.py` | 547 |
| 一键自动启动引擎 | `scripts/auto_start.py` | 1,097 |
| 一键自动启动入口 | `start.sh` | 53 |
| 故障靶场 | `chaos_lab/run_chaos_case.py` | 241 |
| **合计** | — | **11,996** |

> 行数口径：`wc -l` 统计全部有效源码行（含注释与文档字符串），不含 `knowledge_base.json`、测试与文档；统计时间 2026-12-21。

---

## 二、 选题背景与问题定义

### 2.1 三类真实痛点

**痛点一：故障现场在内核，日志却在用户态。**
应用崩溃留给人的通常只有一句 `ImportError: libffi.so.7: cannot open shared object file` 或 `Segmentation fault (core dumped)`。真正的证据是内核里那一行 `openat("/usr/lib64/libffi.so.7") = -ENOENT`、`bind(9099) = -EADDRINUSE`、`signal_deliver(SIGSEGV)` —— 它们不写进应用日志，也不出现在 `dmesg` 的常规输出里。

**痛点二：能抓到现场的工具，线上不敢开。**
`strace` 依赖 `ptrace`，每次系统调用触发两次用户态/内核态上下文切换。本队实测：20,000 次 `stat` 负载下，`strace -f` 耗时 1266.61 ms，是裸跑基线 64.47 ms 的 **19.6 倍**。这种量级的扰动决定了它只能用于离线复现，无法在准生产环境常开。

**痛点三：修得快，但收不回。**
面对"缺库"最省事的做法是 `ln -s` 到 `/usr/lib64`；面对"权限不足"是 `chmod 777`；面对"端口占用"是 `kill -9`。故障是消失了，但系统被改脏了：软链污染了系统库目录、777 权限留下安全债、误杀进程可能连带业务。事后想复原，往往已经说不清改了什么。

### 2.2 设计目标与非目标

| 类别 | 内容 |
| :--- | :--- |
| **目标 1** | 在内核态完成证据筛选，仅上报"失败的系统调用"与"致命信号"，把追踪开销压到 `strace` 的 1/10 量级 |
| **目标 2** | 把"证据 → 根因 → 处方"的推理过程结构化、可解释，且断网可用 |
| **目标 3** | 所有系统变更限制在白名单原语 + 事务沙箱内，任何一步都可逆序回滚 |
| **目标 4** | 同一套源码在 x86_64 与 AArch64 原生跑通，不做架构分支魔改 |
| **非目标 1** | 不做常态化 APM 监控大屏（指标采集不是本项目的竞争面） |
| **非目标 2** | **不自动修复代码级缺陷**（空指针、未定义行为）。这类问题改环境无法真正解决，工具必须交还给人 |
| **非目标 3** | 不替代包管理器与配置管理，不越权执行 `setcap`、不自动卸载依赖包 |

---

## 三、 系统总体架构

### 3.1 四层解耦

EulerDoctor 采用 **"四层解耦 + 四大 JSON 契约"** 的架构：每层只依赖上一层的标准契约，不直接调用其内部函数。这样做的直接收益是**并行开发可行**——三人可同时推进，任一层未就绪时上层自动降级而非崩溃（见 3.3）。

```mermaid
flowchart TD
    Target["待诊断目标进程 / Chaos Lab 7 大靶场"]

    subgraph Kernel["1. 内核态 eBPF 零侵入取证层 (ebpf_tracer.py)"]
        Pipe["POSIX 管道屏障 (/bin/sh fd 同步)"]
        Hash["BPF_HASH(tracked_pids) + sched_process_fork"]
        TP["Tracepoint: openat / newfstatat / statx / execve / bind / connect / signal_deliver"]
        Perf["BPF_PERF_OUTPUT(events) 仅上报 ret 小于 0 与致命信号"]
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
        LLM["DeepSeek API 在线推理 / Local RAG 离线兜底"]
        Sanitize["_sanitize_actions() 白名单二次清洗 + NONE 阻断"]
        LLM --> Sanitize
    end

    subgraph SandboxUI["4. 事务沙箱与双端交互层"]
        Sandbox["healer_sandbox.py 6 原语 + 沙箱目录 + tx_*.json"]
        UI["FastAPI Web 急诊大屏 / Rich 终端 CLI"]
        Rollback["rollback_transaction() 逆序无损回滚"]
        Sandbox <--> Rollback
    end

    Perf -- "契约 A: trace_result" --> Probe
    Probe -- "契约 B: probe_result" --> LLM
    Sanitize -- "契约 C: ai_diagnosis" --> UI
    UI -- "确认执行 / 一键回滚" --> Sandbox
    Sandbox -- "契约 D + env_patch 重跑验证" --> Target
```

### 3.2 四大 JSON 契约

契约定义于 `team_tasks/00_团队协作与接口总规范.md`，是全队并行开发的基准线。**任何字段变更必须同步三方**，这是本项目最重要的工程约束。

| 契约 | 生产者 → 消费者 | 核心字段 | 设计要点 |
| :--- | :--- | :--- | :--- |
| **A `trace_result`** | 内核取证层 → 探针层 | `cmd`、`pid`、`tracked_pids[]`、`exit_code`、`duration_ms`、`ebpf_mode`、`stdout`、`stderr`、`kernel_events[]` | `ebpf_mode` 必须如实反映探针真实状态（`BCC_KERNEL_EBPF` / `FALLBACK_TRACE`），**禁止在降级时伪装成内核态采集**；`kernel_events[]` 每项含 `pid`、`comm`、`syscall`、`target`、`errno_str`、`errno_code` |
| **B `probe_result`** | 探针层 → AI 层 | `os_pretty_name`、`kernel_arch`、`system_evidence[]`、`rag_matches[]` | `system_evidence` 是"给人看的取证记录"，最多 `MAX_EVIDENCE = 14` 条，单条裁剪到 `MAX_FIELD_LEN = 600` 字符，防止提示词被系统输出淹掉 |
| **C `ai_diagnosis`** | AI 层 → 交互层 | `engine`、`root_cause`、`mechanism_analysis`、`fix_plan`、`safety_note`、`repair_actions[]`、`degraded` | `repair_actions` 的 `action_type` 必须在白名单内；`degraded=True` 表示走了离线兜底，前端必须显式标识，不允许把降级包装成云端结果 |
| **D `heal_result`** | 沙箱层 → 交互层 | `status`、`tx_id`、`actions_taken[]`、`env_patch`、`timestamp` | `status` 取值 `HEALED` / `SKIPPED` / `BLOCKED` / `FAILED`；`env_patch` 必须回传给调用方用于"带补丁重跑" |

### 3.3 降级与容错矩阵

并行开发与离线演示是两个必然存在的"非理想环境"，系统的应对策略如下：

| 失效点 | 表现 | 降级策略 | 用户可见信号 |
| :--- | :--- | :--- | :--- |
| BCC / libbpf 不可用（无 root、无 `kernel-devel`） | 探针加载失败 | 退回 `FALLBACK_TRACE`：由 `stderr` 文本与负退出码还原事件 | 徽章显示 `FALLBACK_*`，Web 与 CLI 均打印"非内核原始采集"警告 |
| DeepSeek 不可达 / 无 Key | 云端推理失败 | 切本地 RAG 专家引擎（44 条知识库） | `engine` 字段与界面徽章显示"离线兜底" |
| 队长模块未升级（如尚无 `list_transactions`） | 调用抛 `AttributeError` | 适配层 `_adapter_*` / `_call_*` 捕获后返回字段齐全的占位结构 | 返回体带 `degraded: true` 与 `note`，前端照常渲染 |
| **Tailwind / ECharts CDN 不可达** | 页面无样式、图表空白 | 内联等价 CSS + 纯 CSS 柱状图 | 页头显示「🔌 离线零依赖模式」徽章（详见 8.3） |
| 目标命令正常退出（`exit_code = 0`） | 无故障 | 不生成处方动作，不落事务 | `repair_actions` 为空，界面提示"无需修复" |

> **一条硬规则**：所有降级都必须**对被观测者可见**。把降级结果伪装成正常结果，比直接报错更有害——评委与用户会基于错误前提做决策。


### 3.4 交付期增强：一键启动、零命令行自主急诊与受控高权限修复

> 本节对应队长 2026-12-18 合入的 `c695ff5`（+5,779 行），在不改动四层契约的前提下，把系统从"能诊断"推进到"评委零配置可用、桌面用户零命令行可用"。

**（1）一键自动部署启动：`start.sh` + `scripts/auto_start.py`**

入口脚本 `start.sh` 只做三件事：检查 `python3`、在需要时用 `sudo` 一次性提权并透传 `EULER_DOCTOR_HOST/PORT`、`DEEPSEEK_API_KEY` 与桌面会话环境变量（`ED_ORIG_USER`、`ED_DISPLAY`、`ED_WAYLAND_DISPLAY`、`ED_XAUTH`、`ED_XDG_RUNTIME`，保证 root 启动的 Web 服务仍能在桌面会话里拉起应用），随后交给 `scripts/auto_start.py`。引擎按固定顺序完成：

1. **环境体检与自愈**：检查 `fastapi/uvicorn/pydantic/rich`、`bcc/bpfcc`、`kernel-devel-$(uname -r)`；缺 Web 依赖时优先走清华镜像 `pip` 安装并自动追加 `--break-system-packages`（按 pip 版本探测），缺内核头文件时尝试补齐；
2. **端口冲突处理**：读取 `/tmp/euler_doctor_web.pid` 与监听进程，识别旧实例后优先停止旧服务，无法停止则顺延到可用端口；
3. **防火墙放行**：对 `firewalld` 环境开放目标端口；
4. **健康探活与地址输出**：轮询 `/api/health`，优先筛选局域网 IP 打印访问地址；桌面环境自动打开浏览器；
5. **运维子命令**：`--bg` 后台守护、`--status`、`--stop`、`--reset`（复位 7 靶场与沙箱）、`--port`、`--enable-autostart` / `--disable-autostart`（生成并启用 `euler-doctor.service`）、`--install-desktop`（写入桌面启动项）。

**（2）零命令行自主急诊：`edoctor/auto_doctor.py`**

面向"桌面用户不知道敲什么命令"的场景，主流程 `run_auto_doctor(api_key, target_path, auto_heal, auto_launch, max_rounds=5, allow_privileged=True, max_total_sec=420)`：

- **候选发现** `scan_candidate_apps()`：汇总运行中进程（含 AppImage 进程）、`~/Downloads` 等下载目录近期文件、`.desktop` 启动项与 shell 历史命令，按加权 `reasons` 去重打分并排除系统关键进程；
- **桌面上下文** `detect_desktop_context()`：识别桌面用户、`DISPLAY`/`XAUTHORITY`/Wayland 会话与家目录，供 eBPF 追踪、X11 像素探测与 `runuser` 降权拉起复用；
- **单轮闭环**：构建追踪命令（`build_traced_command`）→ 带 X11 活体画面探测的 eBPF 取证（`_trace_with_visual_probe`）→ 健康评估（`evaluate_trace_health`）→ 深度应用体检（`deep_inspect_app`）→ AI 诊断与修复 → 带 `env_patch` 重跑验证；最多 `max_rounds` 轮（Web 入口夹在 1~6 轮），并受总耗时预算约束（默认 420 s，达到预算提前收尾并如实回报"仍未通过、可回滚"）；
- **修复后拉起**：`launch_repaired_app()` 在桌面用户会话内重新启动应用，可生成持久化启动器（`build_persistent_launcher_actions`）；`stop_candidate_processes()` 仅清理同路径的旧进程；
- **进度可视化**：`get_auto_progress()` 以线程安全快照暴露当前阶段、轮次、步骤与耗时，Web 端 `/api/auto/progress` 轮询展示，`edoctor auto` 以 Rich 面板输出。

**（3）受控高权限修复与安全护栏：`edoctor/privileged_healer.py`**

基础沙箱只允许 6 个固定原语（见第七章），而真实桌面软件故障常需要 `dnf` 补装驱动/依赖、`pip` 补包、解包 AppImage 等受控高权限动作。为此新增 `execute_privileged_commands()` 作为**唯一**的高权限执行通道，所有命令在执行前必须通过 `validate_safe_command(cmd)` 的七类静态检查：

| 检查类别 | 拦截示例 |
| :--- | :--- |
| 输入形态 | 空命令、超过 2000 字符、含换行符 |
| 动态执行与投毒 | Fork 炸弹、`curl/wget … \| sh`、`eval` |
| 电源与内核状态 | `reboot/shutdown/poweroff/halt/kexec`、`init 0/6`、`/proc/sysrq-trigger`、`rmmod` / `modprobe -r`、`systemctl isolate/reboot/...` |
| 磁盘与块设备 | `mkfs*`、`fdisk`、`parted`、`wipefs`、`shred`；`dd of=/dev/...` 或 `/boot/...`；向块设备/`/boot` 重定向写入 |
| 受保护系统路径 | 对 `/etc/passwd`、`/etc/shadow`、`/etc/group`、`/etc/gshadow`、`/etc/sudoers`、`/etc/fstab`、`/etc/ssh`、`/boot`、`/proc`、`/sys`、`/dev` 的写/删/改权限/重定向（只读诊断放行）；对系统顶层目录递归 `chmod/chown -R` |
| `rm` 白名单 | 仅允许 `/tmp/euler_doctor_*` 沙箱临时目录与 `/home/<user>/.{cache,local/share,config}/<app>` 应用缓存，其余一律拦截；系统关键目录（`/`、`/usr`、`/etc`、`/home` 等）硬拦截 |
| 关键包与关键进程 | 卸载 `glibc/systemd/kernel/bash/dnf/openssh/python3/sudo/xorg…` 等核心包；强杀 `systemd/sshd/Xorg/lightdm/edoctor` 等关键进程；`kill 1/-1` 广播信号 |

放行后的命令统一经 `_normalize_privileged_cmd()` 规范化、在超时与进程组终止保护下执行（`_terminate_proc_group`），并通过 `_record_safe_cmd_tx()` 写入沙箱事务快照，保证高权限动作同样可追溯、可回滚。

**X11 活体窗口黑屏检测**（`inspect_x11_window_visual()`）：很多 GUI 软件故障并不报错，只是窗口"活着但全黑"。该函数以桌面用户身份运行内嵌 ctypes X11 探针，按 `_NET_WM_PID` 与窗口标题匹配目标进程的可见窗口（宽高 ≥ 80），在窗口内部按 12×12 网格用 `XGetImage` 采样像素，计算唯一颜色数 `unique_colors`、纯黑占比 `black_ratio` 与主色占比 `uniform_ratio`；当纯黑占比 ≥ 90%，或唯一色 ≤ 2 且主色占比 ≥ 96% 时判定 `is_blank_or_black=True`，并把窗口标题/尺寸/采样结论写回取证报告。这也是修复流程能发现"缺 `zink_dri.so` 导致 OpenGL 初始化失败、窗口全黑"这类隐性故障的依据。

**（4）AppImage / ELF 深度取证**（`deep_inspect_app()`）：解包 AppImage 根文件系统，识别 Electron / Qt / WebKit 等运行时框架，按框架选择 `_RPM_CHECK_LIST` 对应的 `rpm -q` 依赖核对，并对可疑动态库做 `ldd`/路径存在性检查，把"缺哪个库、来自哪个包"的证据交给 AI 处方，而不是让模型凭空猜测。

---

## 四、 内核态 eBPF 追踪引擎设计


### 4.1 为什么选 Tracepoint，而不是 kprobe 或 libbpf CO-RE

| 备选方案 | 跨架构 / 跨版本风险 | 结论 |
| :--- | :--- | :--- |
| `kprobe` 挂内核内部符号（如 `do_sys_open`） | 符号名随内核版本演进改名/内联，ARM64 与 x86_64 差异更大，移植必然返工 | 不采用 |
| 硬编码系统调用号 | `x86_64` 与 `arm64` 的系统调用号不同（如 `openat` 分别为 257 / 56），一套代码无法直接跑 | 不采用 |
| libbpf + CO-RE（`vmlinux.h` + BTF） | 需目标内核带 BTF，且 BCC 生态与 openEuler 现有 `python3-bpfcc` 包契合度低 | 不采用 |
| **BCC `TRACEPOINT_PROBE`** | Tracepoint 属内核**稳定 ABI**，字段结构跨架构一致 | **采用** |

结论：主程序 `BPF_PROGRAM_FULL` 全部使用 `TRACEPOINT_PROBE`，**同一份 BPF C 代码在 x86_64 与 AArch64 上零修改编译通过**，这是本项目"双架构"能够成立的技术前提。

### 4.2 探针点与追踪字段

| Tracepoint | 捕获机制 | 工程作用 |
| :--- | :--- | :--- |
| `sched:sched_process_fork` | 读 `parent_tgid` / `args->parent_pid`，命中 `tracked_pids` 后把 `args->child_pid` 插入哈希 | 解决 `sh -c`、启动脚本、服务拉起器的**多级子/孙进程纳管**——故障常发生在子进程，只跟父进程会漏 |
| `syscalls:sys_enter/exit_openat`、`newfstatat`、`statx`、`execve` | `enter` 阶段以 `u64 pid_tgid` 为键暂存 `args->filename` 用户态指针；`exit` 阶段**仅当 `args->ret < 0`** 才用 `bpf_probe_read_user_str` 读路径并上报 | 精准拦截缺库/缺文件（`-ENOENT`）、权限拒绝（`-EACCES`）。后三组探针通过 `#ifdef ENABLE_NEWFSTATAT / ENABLE_STATX / ENABLE_EXECVE` 条件编译，支持四级回退 |
| `syscalls:sys_enter/exit_bind`、`connect` | `enter` 暂存 `struct sock_req_t { u64 addr_ptr; u32 addrlen; }`；`exit` 过滤非阻塞套接字的 `-EINPROGRESS (-115)`，其余 `ret < 0` 时读 `struct ipv4_addr_t` | 用 `bpf_ntohs(sa.sin_port)` 还原 `AF_INET` IP:Port、`AF_INET6` 端口、`AF_UNIX` 路径，定位 `-EADDRINUSE`、`-ECONNREFUSED` |
| `signal:signal_deliver` | 仅当 `is_tracked(pid)` 且 `args->sig ∈ {SIGILL, SIGABRT, SIGBUS, SIGFPE, SIGKILL, SIGSEGV}` 时上报，`ret = -sig` | 在内核态直接抓获崩溃现场，不依赖用户态 core dump 是否开启 |

所有事件统一封装为 `struct event_t`（`pid`、`ret`、`sa_family`、`sa_port`、`sa_addr`、`comm[TASK_COMM_LEN]`、`syscall[16]`、`filename[256]`），在用户态 `_shared_perf_callback()` 中转换为契约 A。

> **设计取舍**：只上报 `ret < 0` 是性能的关键。20k 次 `stat` 中 99% 以上调用成功，在内核态就被过滤掉，用户态零拷贝；这正是相对 `ptrace` 方案能快一个数量级的根本原因。

### 4.3 POSIX 管道屏障：消除"探针未挂先退"的竞态

短生命周期命令（如启动 50 ms 即因缺库闪退的程序）存在经典启动竞态：

- 先启动子进程 → BCC/LLVM 编译耗时（x86_64 约 1~2 s，ARM64 HVF 约 0.23 s）远长于进程寿命，探针挂上时进程已死；
- 先预热探针 → 子进程在 `Popen` 返回瞬间已完成关键系统调用，此时用户态还没来得及把 `proc.pid` 写入 `tracked_pids`，事件被 `is_tracked()` 过滤掉；
- 用 `subprocess.Popen(preexec_fn=...)` 在多线程 Web 服务中还有 `fork` 后持锁死锁风险。

EulerDoctor 的解法是**无 `preexec_fn` 的 POSIX 管道屏障**：

```mermaid
sequenceDiagram
    autonumber
    participant Parent as EulerDoctor 父进程 (ebpf_tracer)
    participant Kernel as Linux 内核 (tracked_pids BPF_HASH)
    participant Wrapper as 轻量级 /bin/sh 屏障进程
    participant Target as 目标程序 (execve 替换)

    Parent->>Kernel: _get_bpf_instance() 单例编译/复用 BPF 探针
    Parent->>Parent: os.pipe() 创建管道 (r_fd, w_fd)
    Parent->>Wrapper: Popen(["/bin/sh","-c","read -r _ </proc/self/fd/N; exec \"$@\"", ...], pass_fds=(r_fd,))
    Note over Wrapper: 子进程阻塞在 read 处<br/>目标程序尚未 execve，零目标系统调用发生
    Parent->>Kernel: 将 wrapper PID 插入 bpf["tracked_pids"][pid] = 1
    Parent->>Wrapper: os.write(w_fd, b"\n") 并关闭写端，更新计时起点 t0
    Wrapper->>Target: 解除阻塞，exec "$@" 替换进程映像（PID 不变）
    Note over Target,Kernel: 目标进程第一条系统调用起即被 100% 锁定<br/>子进程由 sched_process_fork 自动继承
    Target-->>Kernel: 触发失败 openat/bind/connect 或 signal_deliver
    Kernel-->>Parent: perf_buffer_poll() 排空上报事件
```

关键点在于**顺序**：先挂探针 → 再起一个"只做 `read` 阻塞"的 `sh` 屏障进程 → 把它的 PID 写入 `tracked_pids` → 最后才 `write` 放行。`exec` 不改变 PID，所以放行后的目标进程从第一条系统调用起就在追踪集合内。整个过程不涉及 `preexec_fn`，可在多线程服务中安全使用。

### 4.4 工程鲁棒性设计

| 机制 | 解决的问题 | 实现 |
| :--- | :--- | :--- |
| 单例编译缓存 `_get_bpf_instance()` | 每次诊断重复承担 LLVM 冷编译延迟 | `_BPF_LOCK` 懒加载缓存 `_BPF_INSTANCE`，`_TRACE_LOCK` 串行化单次会话；`perf_buffer` 开启 `page_cnt=64` |
| 多发行版模块兼容 `_import_bpf_class()` | openEuler 包名 `python3-bpfcc` / 模块名 `bpfcc`，其他环境为 `bcc` | 依次尝试导入 `bcc`、`bpfcc`，再兜底扫描 `/usr/lib/python3*/site-packages` 与 `/usr/lib64/python3*/site-packages` |
| 内核头文件小版本错位自愈 `_ensure_kernel_headers()` | 运行内核与 `kernel-devel` 小版本不一致导致 `/lib/modules/<uname -r>/build` 缺失 | 扫描 `/usr/src/kernels/*` 找主次版本匹配的源码树，注入 `BCC_KERNEL_SOURCE` 环境变量并补建兼容软链（root 权限） |
| 双架构降噪 `NOISE_SUBSTRINGS` | 动态链接器常规探测路径与屏障进程噪声淹没真实事件 | 过滤 `/etc/ld.so.preload`、`tls/x86_64`、`tls/aarch64`、`glibc-hwcaps`、Python 路径、`__pycache__`、`.pyc`，以及屏障 `sh` 打开 `/dev/tty` 的 `-ENXIO (-6)` |
| 事件去重 `_deduplicate_events()` | 同一目标被 `openat`/`newfstatat`/`statx` 连续触发，刷屏 | 合并为 `"fs"` 组去重，保留最致命一条 |
| 降级兜底 `FALLBACK_TRACE` | 无 root / 跨平台无法加载探针 | 由 `stderr` 文本与负退出码还原事件，并如实标注模式 |

---

## 五、 openEuler 环境探针与 44 条 RAG 知识库

内核证据只回答"哪个系统调用失败了"，不回答"为什么"。第二层把"失败"翻译成 openEuler 语境下的"环境事实"。

### 5.1 探针取证矩阵

`probe_openeuler_context(trace_result)` 按事件类型分派到 7 个专项探针：

| 探针 | 触发条件 | 取证手段 | 输出价值 |
| :--- | :--- | :--- | :--- |
| `_probe_missing_lib` | `-ENOENT` 且目标为 `*.so*` | `ldconfig -p` 查同名库、比对 `SONAME` 版本、扫描 `dnf provides` | 区分"库根本没装"与"装了但 ABI 版本不对（如需要 `.so.7`、系统只有 `.so.8`）" |
| `_probe_port` | `-EADDRINUSE` / `-ECONNREFUSED` | `ss -ltnp` / `ss -tnp` 查端口归属与进程 | 明确指出"9099 端口被 PID xxx 占用"，而非笼统说端口冲突 |
| `_probe_permission` | `-EACCES` / `-EPERM` | `ls -ld` 查目标路径属主/权限位、`id` 查当前 `RUID/EUID` | 区分"文件权限不足"与"进程无 CAP 权限" |
| `_probe_privileged_port` | 端口 `< 1024` 且 `-EACCES` | `id` 查当前身份、`getpcaps <pid>` 查进程能力集 | 说明非特权用户为何不能绑 80 端口（缺 `CAP_NET_BIND_SERVICE`），并给出 openEuler 兼容建议（nginx 反代 / `systemd` `AmbientCapabilities`），**明确不建议对整个 `python3` 解释器 `setcap`** |
| `_probe_signal` | 事件为 `signal` 类型 | 由 `SIGNAL_NAMES` 映射（`-11 → SIGSEGV` 等） | 把负退出码还原为信号语义 |
| `_probe_resource` | `-ENOSPC` / `-EMFILE` / `-ENOMEM` | `df -h`、`ulimit -n`、`free -m` | 定位磁盘满、FD 耗尽、内存不足 |
| `_probe_missing_command` | `execve` 返回 `-ENOENT` 且 `stderr` 含 `command not found` | `which` / `dnf provides` | 区分"命令不存在"与"命令存在但依赖缺失" |

性能约束：`TIMEOUT_FAST = 3.0 s`（普通查询）、`TIMEOUT_DNF = 8.0 s`（`dnf provides` 较慢）；`MAX_EVIDENCE = 14` 限制取证条数，`MAX_FIELD_LEN = 600` 限制单条长度——避免探针输出把提示词预算吃光。

### 5.2 知识库结构与动作分布

`edoctor/knowledge_base.json` 共 **44 条**，字段为 `id`、`keyword`、`errno_code`、`ubuntu_pkg`、`openeuler_pkg`、`symptom`、`best_practice`、`repair_action_template`。

| `action_type` | 条数 | 说明 |
| :--- | ---: | :--- |
| `DNF_INSTALL` | 15 | 缺包类，最常见 |
| `NONE` | 9 | **明确"不该自动修"的条目**（如代码级缺陷、需人工决策） |
| `SYMLINK_LIB` | 7 | 跨发行版 ABI 断链，沙箱内建兼容软链 |
| `WRITE_CONF` | 5 | 配置缺失/错误 |
| `KILL_PORT_PID` | 4 | 端口被占 |
| `CHMOD_FIX` | 2 | 权限不足 |
| `START_MOCK_SERVICE` | 2 | 依赖服务未启动（演示用占位服务） |
| **合计** | **44** | — |

> `NONE` 占 9/44（约 20%）不是"能力不足"，而是**知识库层面的安全声明**：这些故障的共同特征是"改环境解决不了根因"，工具必须承认自己不该动手。

**跨架构一致性约束**：所有 `package_name` 不得带 `.x86_64` / `.aarch64` 硬编码后缀（由 `tests/` 断言校验），双架构差异以文案形式给出编译建议（`x86_64: -march=x86-64 -mtune=generic`；`AArch64: -march=armv8-a`），而非复制两份知识库。

### 5.3 RAG 两道门控

朴素关键词匹配会把"缺库"错配到"普通文件缺失"条目，造成错误处方。因此检索设置两道门控：

1. **错误码门控**：条目的 `errno_code` 必须与本次事件集合的交集非空；没有 `-ENOENT` 就不得命中缺失库/缺失文件条目。
2. **路径语义门控**：命中 `execve` / shebang 规则要求目标确为可执行路径，普通数据文件缺失不得走该分支。

在此之上还有 `_rule_boost(entry_id, ctx)` 做规则加权（例如"Python 内部路径"降权、"显式 SO 文件名匹配"升权），最终按 `top_k` 输出 `rag_matches`，供 AI 层作为"参考病历"。

---

## 六、 AI 诊断与防幻觉设计

### 6.1 双引擎

| 引擎 | 触发条件 | 特点 |
| :--- | :--- | :--- |
| **DeepSeek 云端**（`deepseek-chat`，`https://api.deepseek.com`） | 用户提供 API Key 且网络可达 | 表述丰富、能处理知识库未覆盖的组合故障；输出必须为 JSON |
| **本地 RAG 专家引擎** | 无 Key / 请求失败 / 解析失败 | 完全离线，基于 44 条知识库 + `_local_diagnosis()` 规则拼装，**保证演示环境断网也能出报告** |

两条路径产出同一个契约 C 结构，前端无需分支处理。

### 6.2 Prompt 结构与解析容错

`SYSTEM_PROMPT` 定义了"你是 openEuler 内核级故障诊断专家"的角色、输出 JSON 的严格字段约束，以及**三条硬性禁令**：不得建议白名单外动作、不得对代码级缺陷给出环境修复、不得编造不存在的包名。

`_parse_llm_json(content)` 的容错路径（逐层收紧，任一失败即降级）：

1. **剥离围栏**：若以 ```` ``` ```` 开头，去掉 ```json 语言标记与收尾围栏；
2. **截取对象**：取首个 `{` 到末个 `}`，剔除模型"先说一段话再给 JSON"的闲聊前缀；
3. **结构校验**：解析结果必须是 `dict`，且 `root_cause`、`mechanism_analysis`、`fix_plan`、`safety_note`、`repair_actions` 五个键**缺一即判失败**；
4. **失败即降级**：任何一步不通过都返回 `None`，整段回退本地 RAG，绝不把非 JSON 文本塞进契约字段。

> 结构校验这一步比"尽力解析"更重要：模型经常返回"字段齐全但少了 `repair_actions`"的近似 JSON，若放过，前端拿到的就是空数组，界面会显示"无需修复"——比直接报错更具误导性。

### 6.3 `_sanitize_actions()` 白名单二次清洗

大模型输出在进入执行层之前必须过一遍同沙箱口径的静态清洗（使用 `posixpath.normpath` 规避跨平台路径分隔符差异），规则包括：

- `action_type` 不在 `ALLOWED_ACTIONS`（`SYMLINK_LIB`、`DNF_INSTALL`、`CHMOD_FIX`、`KILL_PORT_PID`、`WRITE_CONF`、`START_MOCK_SERVICE`、`NONE`）中 → **丢弃**；
- 出现 `RM_RF`、`SHELL_EXEC` 一类自造动作 → 丢弃（模型偶尔会"发明"更省事的动作）；
- `SYMLINK_LIB`：`source_lib` 非绝对路径或含 `..`、`link_name` 非单段文件名或为 `.`/`..` → **丢弃**；
- `CHMOD_FIX`：`path` 为相对路径、含 `..` 穿越或命中 `/etc/passwd` 等受保护文件及 `/etc/ssh`、`/dev`、`/proc`、`/sys`、`/boot` 目录 → **丢弃**；
- `KILL_PORT_PID`：端口非法或命中受保护 SSH `22` 端口 → **丢弃**；`START_MOCK_SERVICE`：端口不在 `1024 ~ 65535`（含特权端口与越界端口）→ **丢弃**；
- `WRITE_CONF`：`path` 含 `..`、不在 `/etc/`·`/tmp/`·`/opt/`·`/var/`·`/home/` 前缀内或命中受保护文件与 `/etc/ssh` → **丢弃**；
- `DNF_INSTALL` 的包名不匹配 `VALID_PKG_RE` → **丢弃**。

清洗是**第二道**防线，第一道是 Prompt 约束，第三道是沙箱执行期的路径/端口/进程校验（见 7.2）。三道独立生效，任一道拦下都不会污染系统。

### 6.4 `NONE` 判定规则

以下情形强制 `NONE`：

| 情形 | 判据 | 理由 |
| :--- | :--- | :--- |
| 致命信号崩溃 | 事件为 `SIGSEGV` / `SIGILL` / `SIGABRT` / `SIGBUS` / `SIGFPE` | 属程序自身缺陷，改环境无法修复 |
| 特权端口 + 非特权用户 | 端口 `< 1024` 且 `EUID ≠ 0` | 自动 `setcap` 属提权行为，安全上不可接受 |
| 目标路径受保护 | 命中 `/dev`、`/proc`、`/sys`、`/boot` 或 `FORBIDDEN_WRITE_PATHS` | 改动可能破坏系统 |
| 知识库条目标记为 `NONE` | `repair_action_template.action_type == "NONE"` | 人工预先评估过"不该自动修" |

`NONE` 在整条链路上有三处兜底：AI 层输出、Web 服务端（`/api/heal/{case_id}` 与 `/api/heal_custom`）、CLI（`cmd_run` 的 `executable_actions` 过滤）。**任一处溜过去，另外两处都会拦住**。

---

## 七、 安全自愈沙箱与事务时光机

### 7.1 六大白名单原语

`execute_repair_actions(actions, tx_id="")` 只接受以下结构化原语（含显式空动作 `NONE`），**不存在"执行任意 Shell"的通道**：

| `action_type` | 参数 | 隔离与校验边界 | 逆序回滚动作 |
| :--- | :--- | :--- | :--- |
| `SYMLINK_LIB` | `source_lib`、`link_name` | `VALID_FILENAME_RE = ^[a-zA-Z0-9._+-]+$` 防路径穿越；软链**只建于 `/tmp/euler_doctor_sandbox/lib/`**，绝不写 `/usr/lib64`；通过 `env_patch.LD_LIBRARY_PATH` 注入生效 | 删除沙箱软链；若原已有软链则恢复原 `prev_target` |
| `DNF_INSTALL` | `package_name` | `VALID_PKG_RE` 防命令注入；先 `rpm -q` 判重；以列表传参 `["dnf","install","-y",pkg]`，120 s 超时 | 记录安全提示（为保护依赖完整性**不自动卸载**，给出手动命令） |
| `CHMOD_FIX` | `path`、`mode` | `os.path.abspath` 归一化；禁止改 `/`、`FORBIDDEN_WRITE_PATHS` 及 `/dev`、`/proc`、`/sys`、`/boot` 前缀 | 记录修改前八进制 `old_mode`，回滚时精确还原权限位 |
| `KILL_PORT_PID` | `port` | 拦截非法端口与 `PROTECTED_PORTS = {22}`（防 SSH 失联）；`_is_protected_pid()` 跳过 `pid <= 1`、当前进程、父进程及 `PROTECTED_PROCESS_NAMES`（`systemd`、`sshd`、`dbus-daemon`、`NetworkManager`、`firewalld`、`journald`、`udevd` 等） | 清除修复状态标记，记录被清理的 PID |
| `WRITE_CONF` | `path`、`content` | 仅允许 `ALLOWED_WRITE_PREFIXES = ("/etc/", "/tmp/", "/opt/", "/var/", "/home/")`；禁止 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers`、`/etc/fstab`、`/etc/ssh/sshd_config` 等及整个 `/etc/ssh/` | 原文件存在则从 `backups/` 还原，新建则删除 |
| `START_MOCK_SERVICE` | `port` | 仅 `1024 ≤ port ≤ 65535`；由 `_spawn_mock_tcp_service()` 以 `start_new_session=True` 拉起，写 PID 文件（避免多线程内 `os.fork` 污染 FD） | 向记录 PID 发 `SIGKILL` 并清理 `.pid` 文件 |
| `NONE` | `{}` | 全部动作为 `NONE` 时直接返回 `status="SKIPPED"`，**不生成 `tx_*.json`** | 无需回滚 |

### 7.2 四层纵深防护

1. **AI 层**：Prompt 约束 + `_sanitize_actions()` 只保留白名单动作；
2. **执行层**：逐原语的路径前缀、端口范围、PID 保护、文件名正则校验；
3. **文件系统层**：`/etc/passwd` 等敏感文件黑名单 + 禁止目录前缀；
4. **交互层**：Web 与 CLI 对 `NONE` 独立拦截，且执行前需用户显式确认。

### 7.3 事务状态机

```mermaid
stateDiagram-v2
    [*] --> Validate: 接收 repair_actions
    Validate --> SKIPPED: 全部为 NONE / 空动作，零落盘
    Validate --> ExecutePrimitives: 存在白名单可执行原语
    ExecutePrimitives --> BackupAndMutate: 安全校验通过，记录 old_mode / 备份 .bak
    ExecutePrimitives --> BlockedLog: 命中 PROTECTED_PORTS / FORBIDDEN_WRITE_PATHS
    BackupAndMutate --> HEALED: 生成 tx_<tx_id>.json + 返回 env_patch
    HEALED --> ROLLED_BACK: 触发 rollback_transaction(tx_id) 逆序撤销
    ROLLED_BACK --> [*]
    SKIPPED --> [*]
    BlockedLog --> [*]
```

每次实质性修改都写入 `/tmp/euler_doctor_sandbox/tx_<tx_id>.json`，包含前像备份与逆序步骤列表 `rollback_steps`。`list_transactions()` 把历史事务暴露给 Web 的「事务时光机」与 `edoctor tx`。

**"带补丁重跑"为什么必须存在**：软链建好 ≠ 进程能找到库。若不把 `env_patch.LD_LIBRARY_PATH` 注入重跑，目标进程仍按原 `ld.so` 搜索顺序找不到 `libffi.so.7`，验证会假阴性。因此契约 D 必须回传 `env_patch`，调用方必须带上它重跑——这一点在 `tests/test_web_and_cli.py` 中有专门断言。

---

## 八、 Web 可视化急诊大屏

### 8.1 接口矩阵

| 方法 | 路径 | 作用 | 契约 | 降级行为 |
| :--- | :--- | :--- | :--- | :--- |
| GET | `/` | 单页前端 | — | 内联 CSS 兜底（见 8.3） |
| GET | `/api/health` | 探活 + 模块就绪与探针能力位 | — | 如实汇报 `false` |
| GET | `/api/cases` | 7 靶场元数据 | — | 直接读 `CHAOS_CASES` |
| POST | `/api/diagnose/{case_id}` | 靶场诊断（含可选 `api_key`） | A/B/C | 任一环失败返回字段齐全的降级结构 |
| POST | `/api/diagnose_custom` | **任意命令**诊断（`{"cmd","api_key"}`） | A/B/C | 同上 |
| POST | `/api/heal/{case_id}` | 靶场自愈 + 重跑 | D | `NONE` → `SKIPPED`（服务端强制） |
| POST | `/api/heal_custom` | 通用原语自愈 + 重跑验证 | D | 全 `NONE` → 拒绝，零调用 |
| POST | `/api/rollback/{case_id}` | 靶场回滚（旧语义） | D | 降级返回 |
| POST | `/api/rollback_tx/{tx_id}` | 事务回滚 | D | 降级返回 |
| GET | `/api/transactions` | 事务列表 | D | 无接口时返回空列表 + `degraded` |
| POST | `/api/benchmark` | eBPF vs `strace` 压测 | A | 队长函数缺失时本地实测兜底 |
| GET | `/api/auto/scan` | 自动发现桌面会话与近期下载/运行中的软件候选 | — | 异常返回 500 + `detail` traceback；不伪造空候选 |
| POST | `/api/auto/run` | 零命令行全自动急诊（`AutoRunReq`：`api_key`、`target_path`、`auto_heal`、`auto_launch`、`max_rounds`、`allow_privileged`） | A/B/C/D | `max_rounds` 服务端夹在 1~6；异常返回 500 + `detail` |
| POST | `/api/auto/launch` | 在桌面会话重新拉起已修复应用（`target_path` / `launcher_path`、`env_patch`） | D | 两者同时为空返回 400；`env_patch` 先过 `ai_doctor.sanitize_runtime_env()` 再下发 |
| GET | `/api/auto/progress` | 查询全自动急诊实时阶段/轮次/耗时（async 路由，不阻塞 `/api/auto/run` 线程池） | — | 无任务时返回空闲快照 |

设计要点：所有 `_call_*` 适配函数都会 `inspect.signature` 探测对方函数签名（是否接受 `api_key` / `tx_id` / `env_extra`），因此队长与队友 2 的模块**升级或降级都不会让大屏 500**。

### 8.2 交互设计

页面按"诊断动线"布局，而非按功能堆叠：

1. **顶部：任意命令诊断控制台** —— 一个输入框 + 「启动内核追踪诊断」，让评委现场随便敲一条命令（`ls /no_such_file`、`python3 my_app.py`），证明系统不是"只会跑预设靶场"；右侧并列「⚡ 运行实时压测」与两个压测预设（Case 1 / 2 万次 `stat`），保证答辩时一键复现、不必手敲长命令。
2. **左列：故障靶场 + 压测对比** —— 7 个靶场卡片动态渲染（`/api/cases`），点击即"注入故障 → 追踪 → 处方"；下方是 ECharts 柱状对比图。
3. **右列：取证时间线 + 环境探针 + AI 处方 + 动作卡片 + 事务时光机** —— 按"证据 → 事实 → 根因 → 处方 → 执行 → 回滚"的因果顺序自上而下排布，让评委的视线自然沿诊断链条移动。
4. **风险标签**：每个 `repair_actions` 项显示 `LOW`（绿）/ `MEDIUM`（黄）/ `HIGH`（红），`NONE` 项额外显示"AI 判定为代码级缺陷或需人工决策，已主动拒绝自动修改系统"。
5. **Key 设置弹窗**：Key 仅存 `localStorage`，请求时随报文传入，不落盘、不入库、不进日志。

### 8.3 断网零依赖兜底（本阶段新增）

**问题的严重性**：评测机、答辩内网、只装 minimal 镜像的虚拟机经常没有外网。原实现 100% 依赖 `cdn.tailwindcss.com` 与 `cdn.jsdelivr.net` 的 ECharts，两个 CDN 一旦不可达，页面会退化成"无排版 + 空图表"的裸 HTML——这是演示环节的致命风险，而非小瑕疵。

**方案：渐进增强的三层兜底**

1. **等价工具类子集**：编写 `tools/gen_inline_css.py`，从 `web_server.py` 中自动抽取页面实际使用的类名（`class="..."` 属性 198 个 + JS 拼接追加，合计 183 条规则），逐类映射为等价 CSS，最终生成 **183 条规则**内联进 `<style>`。生成器带自校验：class 属性中的类名若有一个映射不出来就会列在审计的"未映射"清单中（`--audit` 需为 0），避免"补了 CSS 却漏了类"。覆盖内容包括 Flex/Grid、间距、字号、圆角、颜色与透明度、`cursor-pointer`/`shrink-0` 等交互工具类、`hover:`/`focus:`/`disabled:` 变体、`md`/`xl` 响应式断点、任意值写法（`max-w-[1400px]`、`text-[11px]`）。`c695ff5` 新增自主急诊面板后补齐了 `cursor-pointer`、`shrink-0`、`text-cyan-200`、`border-cyan-700`、`border-emerald-900/60` 的映射，并修正 `.hidden` 为 `display:none`。
2. **组件层兜底**：用 `:where()` 零特异性规则给卡片补圆角/描边/底色（不覆盖 `border-emerald-700` 这类状态色）；用 `#key-modal:not(.hidden){display:flex}` 保证弹窗不依赖 JS 追加的 `.flex` 类也能打开。
3. **纯 CSS 压测柱状图**：ECharts 不可用时 `renderBenchFallback()` 用 `.bench-row/.bench-track/.bench-fill` 画出横向柱状对比，带数值标签、量程刻度与"⚡ 实测加速 N×"标签，并把容器高度改为 `auto` 避免被固定 `220px` 裁切；ECharts 初始化抛异常（无 canvas/无 GPU）时同样切到此路径。

**离线探测**：脚本尾部检测 `window.tailwind` 与 `window.echarts`，任一缺失即给 `<html>` 加 `ed-offline` 类，页头显示「🔌 离线零依赖模式」徽章，`title` 里写明具体是哪个 CDN 不可达、已切换到哪种渲染方式。

**验证方法（可复现）**：用无头 Chrome 在**阻断全部外网 DNS**（`--host-resolver-rules="MAP * ~NOTFOUND"`）+ 桩掉 `/api` 响应的条件下渲染页面，分别在 1440 px 与 820 px 宽度截图检查；再以联网条件渲染一次作为对照，确认联网时仍走 ECharts canvas、离线徽章不出现、两套样式不冲突。检查项：卡片描边与分栏比例、按钮禁用态、徽章与风险标签、长路径换行、窄屏页头换行。

> **测试固化**：`tests/test_web_and_cli.py::test_offline_fallback_css_embedded` 断言 `.offline-only`、`.bench-css`、`.bench-fill`、`@media (min-width: 1280px)`、`ED_CDN.offline`、`renderBenchFallback` 均存在。将来若有人清理样式时误删兜底，测试会立刻失败。

### 8.4 服务端 `NONE` 双保险

`/api/heal/{case_id}` 的一个隐患：队长的 `apply_healing()` 对 `NONE` 只做跳过、不落盘事务，但返回的 `status` 仍带 `HEALED` 字样。若调用方绕过前端直接 `curl` 该接口，会误读为"已修复"。

因此服务端按 `actions_taken` 的实际文案二次判定：全部为"跳过/`NONE`"时显式返回 `status="SKIPPED"`、`skipped=true`、`success=false`，与 `/api/heal_custom` 的语义对齐。同理 `/api/heal_custom` 在 `actions` 全为 `NONE` 时直接短路返回，**连 `execute_repair_actions` 都不会调用**（单测 `test_heal_custom_all_none_refuses_to_touch_system` 用 `assert_not_called()` 守住这一点）。

---

## 九、 Rich 终端 CLI

### 9.1 命令矩阵

| 命令 | 作用 |
| :--- | :--- |
| `edoctor run "<cmd>"` | 追踪任意命令 → 彩色表格打印异常系统调用 → AI 处方 → 交互确认 → 沙箱修复 → 带 `env_patch` 重跑验证 |
| `edoctor run "<cmd>" --yes` | 跳过确认直接修复（答辩演示用） |
| `edoctor run "<cmd>" --force` | 即使目标命令正常退出也执行修复（对照实验用） |
| `edoctor run "<cmd>" --api-key sk-...` | 指定 DeepSeek Key |
| `edoctor run "<cmd>" --tx-id tx_xxx` | 自定义事务号，便于事后回滚 |
| `edoctor tx [--limit N]` | 列出沙箱内事务快照（时光机终端视图） |
| `edoctor rollback <tx_id>` | 逆序回滚指定事务 |
| `edoctor auto` | 零命令行自主急诊：自动发现近期出错软件 → eBPF/X11 取证 → AI 多轮修复 → 自动验证并拉起 |
| `edoctor auto --scan-only` | 仅列出扫描到的候选软件（名称/类型/路径/判定线索），不追踪不修复 |
| `edoctor auto --target <path>` | 指定目标软件，跳过候选筛选 |
| `edoctor auto --no-launch` / `--no-privileged` | 修复后不自动拉起 / 禁用高权限修复，仅用基础沙箱原语 |

### 9.2 渲染与安全

- 用 `rich.table.Table` 输出内核事件表（PID / 进程 / Syscall / 目标 / 错误码），`overflow="fold"` 保证长路径不破版；
- 用 `rich.panel.Panel` 输出根因处方与验证结果，绿/红边框直观区分成功与失败；
- **`escape()` 是必需的**：`stderr` 里常见 `[TargetApp]` 这类方括号文本，Rich 默认会把 `[...]` 当标记语法解析，未转义会直接抛 `MarkupError` 使 CLI 崩溃。`_print_trace` 与 `_print_actions` 对用户可控文本一律 `escape()`，并有专门单测覆盖。
- `NONE` 情形打印"⚠ 判定为代码级缺陷或需人工决策，已主动跳过自动修复，未修改系统"并返回 0（不是错误退出）。

---

## 十、 双架构适配与性能实证

### 10.1 架构差异清单（AArch64 侧实测踩到的点）

| 差异点 | x86_64 | AArch64 | 处理方式 |
| :--- | :--- | :--- | :--- |
| 动态库目录 | `/usr/lib64` | `/usr/lib64`（openEuler 上是 `/lib64 → /usr/lib64` 软链） | 代码不硬编码路径，统一走 `ldconfig -p` 查询结果 |
| BCC 模块名 | `bcc` 或 `bpfcc` | 同为 `bpfcc`（`python3-bpfcc` 包） | `_import_bpf_class()` 双名尝试 + site-packages 兜底扫描 |
| LLVM 冷编译耗时 | 约 1~2 s | 约 0.23 s（HVF 加速） | 单例缓存 `_get_bpf_instance()`，只付一次 |
| Tracepoint 字段结构 | 与架构无关（稳定 ABI） | 同左 | **BPF C 源码零修改**，这是双架构成立的前提 |
| `kernel-devel` 匹配 | 需精确 `$(uname -r)` | 同左，且镜像常缺 | `_ensure_kernel_headers()` 自动补软链 |
| 虚拟化环境 | VMware | QEMU + HVF（M4 宿主机无 GPU/GUI） | 以 `uname -m = aarch64` 与 7/7 全绿为准绳 |

### 10.2 实测成绩

| 测试节点 | 原生基线 | eBPF 探针 | `strace -f` | 加速比 | 探针开销 | 靶场通过率 |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| x86_64 / i7-13900HX（3 轮中位数） | 64.47 ms | 108.75 ms | 1266.61 ms | **11.52×** | +68.68% | 7/7 |
| x86_64 / i9-14900HX（`/api/benchmark` 复测） | 114.51 ms | 163.16 ms | 2170.71 ms | **13.30×** | +42.49% | 7/7 |
| **AArch64 / Apple M4（QEMU+HVF，3 轮中位数）** | **32.19 ms** | **90.37 ms** | **900.27 ms** | **9.93×** | +179.99% | **7/7（全 `BCC_KERNEL_EBPF`）** |

原始数据：`docs/logs/arm64_bench.txt`、`docs/logs/x86_64_phase2/06_benchmark.txt`、`docs/logs/arm64_cases/case1~7.log`。

### 10.3 开销归因分析（答辩必问）

1. **为什么 eBPF 仍有 +42% ~ +180% 的增量？**
   eBPF 省掉的是 `ptrace` 的两次上下文切换，但没有省掉**内核态过滤与 `perf_buffer` 上报**的固定成本（探针执行、`bpf_probe_read_user_str` 读取路径、环形缓冲区拷贝）。这个成本与"被观测的系统调用总数"线性相关，而**裸跑基线本身越小，百分比越难看**：M4 的基线只有 x86_64 的一半（32 ms vs 64 ms），同一个固定开销自然被放大成 +180%。
2. **为什么加速比反而是可信指标？**
   加速比 `strace / eBPF` 衡量的是"同一负载下两种观测手段的相对代价"，抵消了机器性能差异。三台机器给出 9.93× ~ 13.30× 的一致区间，说明"用 eBPF 替代 ptrace"这一结论可跨架构迁移。
3. **为什么不追求"零开销"？**
   任何观测都有成本。工程目标是"低到可以在准生产环境常开"，而不是"假装没有成本"。如实披露 +42% ~ +180%，比宣称"零损耗"更经得起追问。

---

## 十一、 测试与质量保障

### 11.1 无 root 单元测试矩阵

全仓共 **五套** 无 root 自动化单元测试（均仅依赖标准库 `unittest` / `unittest.mock`，无需 root / BCC / API Key；2026-12-21 实跑 `python3 -m unittest discover -s tests -p "test_*.py" -v` 合计 **180** 条，装齐 `fastapi`/`rich` 后全部通过）：

| 测试套件 | 归属 | 覆盖内容 | 用例数 |
| :--- | :--- | :--- | :---: |
| `tests/test_leader_unit.py` | 内核与沙箱（队长） | `errno_name`、`sockaddr` 解析、进程组去重、POSIX 管道屏障 `FALLBACK_TRACE`、6 原语路径/端口/PID 拦截与逆序回滚、`BLOCKED` 不落盘空事务 | 19 |
| `tests/test_ai_and_probe.py` | 探针与 AI（队友 2） | 44 条 KB 契约冻结、Case 3 `_event_target` 回归、RAG 双门控、`_sanitize_actions` 路径穿越/受保护文件/特权端口拦截、探针噪音预筛、离线与 JSON 降级、`--cmd --heal` 校验 | 76 |
| `tests/test_web_and_cli.py` | Web 与 CLI（队友 3） | 页面 DOM 锚点与离线兜底 CSS（5）、`/api/*` 契约（4）、服务端 `NONE` 双保险与压测归一（7）、Rich CLI 转义与子命令入口（5）、`/api/auto/*` 与 `edoctor auto`（12） | 32 |
| `tests/test_auto_doctor.py` | 自动急诊引擎（队长） | 候选扫描与打分、桌面上下文识别、追踪命令构建、健康评估、X11 黑屏判定、`run_auto_doctor` 多轮/预算/拉起流程、进度快照 | 32 |
| `tests/test_launcher.py` | 一键启动器（队长） | `start.sh`/`auto_start.py` 参数解析、环境检查与依赖补齐、端口冲突处理、PID/状态文件、健康探活、systemd 单元生成与桌面启动项 | 21 |
| **合计** | — | — | **180** |

另有需 openEuler + sudo 的真机模块自测 `tests/test_leader_modules.py`（不计入无 root 总数）。

缺失 `fastapi` / `rich` / `httpx` 时，对应 33 条测试自动 `skip` 而非失败（`skipUnless`），因此在干净环境也能得到可信绿灯：

```text
python3 -m unittest discover -s tests -p "test_*.py"
Ran 180 tests — OK (skipped=33)   # 无 fastapi/rich/httpx 裸环境（147 条核心单测全绿）
Ran 180 tests — OK                # 装齐依赖
```

### 11.2 七条封版命令

```bash
python3 -m py_compile edoctor/*.py chaos_lab/*.py tests/*.py        # 1 语法
python3 -c "import json;kb=json.load(open('edoctor/knowledge_base.json',encoding='utf-8'));assert len(kb)==44;print('KB OK')"  # 2 知识库
for f in scripts/*.sh chaos_lab/*.sh docs/tools/*.sh; do bash -n "$f"; done   # 3 Shell 语法
python3 -m unittest discover -s tests -p "test_*.py" -v             # 4 无 root 单测
sudo bash chaos_lab/reset_lab.sh && sudo bash chaos_lab/verify_all_cases.sh  # 5 靶场真机
python3 scripts/pre_push_check.py                                   # 6 合规扫描
python3 scripts/check_doc_links.py                                  # 7 文档断链
```

第 7 条为本阶段新增：评委按文档里的路径去找证据，若路径断链会直接扣掉"过程资料"的印象分。检查器区分**硬断链**（自己负责的文件缺失，判失败）与**在途交付物**（他人分工尚未产出，仅告警），避免把队友未交付误判成自己的错。

### 11.3 合规与安全

| 检查 | 手段 | 门禁 |
| :--- | :--- | :--- |
| API Key 泄露 | `scripts/pre_push_check.py` 正则扫 `sk-[A-Za-z0-9_-]{12,}` | 命中即拒绝提交 |
| 证件 / 报名材料 | `.gitignore` 屏蔽 `报名文件/`、`反馈/`、`*.zip`、`*.pdf` | 路径级 |
| 占位符残留 | 扫描"待填写"类占位标记（具体正则见封版命令第 7 条） | 命中即失败（避免把"待填"交上去） |
| CRLF 污染 | 递归检查 `*.sh` 是否含 `\r` | 命中即失败（Windows 换行会让脚本在 openEuler 上直接报错） |

---

## 十二、 同类工具对比分析

> **口径声明**：本节为**定性对比**，依据各项目公开文档与设计定位撰写；**未做同机同负载的横向压测**，因此不给出跨工具的性能数字。EulerDoctor 一侧的数据均为本仓库实测（见第十节）。

| 维度 | `strace` / `ldd`（传统） | openEuler EulerCopilot（AI 运维助手） | A-Ops / gala-gopher（可观测采集） | sysAK（系统分析工具集） | **EulerDoctor** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **追踪原理** | `ptrace` 逐调用拦截；`ldd` 仅静态解析依赖 | 以日志/指标/知识问答为主，不做系统调用级追踪 | eBPF 采集指标与拓扑（面向监控与告警） | 提供多类诊断工具（如 IO、任务状态检查），需人工选型与解读 | **eBPF Tracepoint 内核态过滤，只上报失败调用与致命信号** |
| **性能损耗** | 高（本队实测 19.6× 基线） | 取决于采集侧，不承担追踪开销 | 以常驻采集为目标，开销可控但无查询级取证 | 单工具短时运行，开销可接受 | **+42% ~ +180%，相对 `strace` 快 9.93× ~ 13.30×** |
| **openEuler 生态绑定** | 发行版无关 | 强绑定 openEuler 生态与云端能力 | 强绑定 openEuler A-Ops 体系 | 面向 openEuler/龙蜥体系 | **面向 openEuler 原生环境（`ldconfig`/`dnf provides`/`ss`），同时兼容 `bcc` 与 `bpfcc` 两种包生态** |
| **事务级回滚安全边界** | 无（改了就改了） | 以建议为主，落不落地由人执行 | 不负责修复 | 不负责修复 | **6 白名单原语 + 事务快照 + 逆序回滚 + `NONE` 强制拦截** |
| **是否可离线** | 是 | 依赖云端能力 | 是（采集侧） | 是 | **是：本地 RAG 兜底 + Web 断网零依赖渲染** |

**本项目的差异化定位**：不做"又一个监控大屏"，也不做"又一个 AI 问答助手"，而是把 **内核取证 → 环境取证 → 根因推理 → 可回滚修复** 串成一条**带安全边界**的闭环。上面这些工具各自覆盖其中一段，EulerDoctor 的价值在于把它们之间的语义断层补上，并保证"动手"这一步是可撤销的。

---

## 十三、 部署与交付

### 13.1 三种部署方式

| 方式 | 命令 | 适用场景 |
| :--- | :--- | :--- |
| **一键启动（推荐）** | `bash start.sh`（`--bg` / `--status` / `--stop` / `--reset` / `--port` / `--enable-autostart`） | 评委/桌面用户零配置演示：自动补依赖、处理端口冲突、放行防火墙并拉起 Web 大屏 |
| RPM 包 | `bash packaging/build_rpm.sh` → `sudo dnf install -y ./euler-doctor-1.0.0-2.noarch.rpm` | 评测环境最快，装完即有 `edoctor` / `edoctor-web` 全局命令 |
| 源码脚本 | `bash scripts/setup_openeuler.sh` | 开发与复现，脚本自带三段自检 |
| Python 包 | `pip install -e .` | 开发者模式，`pyproject.toml` 声明 `edoctor = edoctor.cli:main` |

`euler-doctor.spec` 关键项：`BuildArch: noarch`、`License: MulanPSL-2.0`、`Requires: python3 >= 3.9 / bcc / python3-bpfcc / strace / iproute / lsof`，安装至 `/opt/euler-doctor` 并注册 `/usr/bin/edoctor`、`/usr/bin/edoctor-web`。

### 13.2 目录职责

| 目录 | 职责 | 负责人 |
| :--- | :--- | :--- |
| `edoctor/` | 核心 8 模块 + 知识库：取证/探针/AI/沙箱/自动急诊（`auto_doctor.py`）/高权限执行器（`privileged_healer.py`）/Web/CLI | 队长（tracer/sandbox/auto_doctor/privileged_healer）、队友 2（probe/ai/kb）、队友 3（web/cli） |
| `chaos_lab/` | 7 大故障靶场与一键验收 | 队友 2 |
| `scripts/` | 一键自动启动引擎（`auto_start.py`）、环境部署、提交前自检、文档断链检查 | 队长 / 队友 3 |
| `start.sh` | 一键自动启动入口（一次性 `sudo` 提权并透传会话环境变量） | 队长 |
| `packaging/` | RPM Spec 与构建脚本 | 队长 |
| `tests/` | 180 条无 root 自动化单测（`test_leader_unit.py` 19 + `test_ai_and_probe.py` 76 + `test_web_and_cli.py` 32 + `test_auto_doctor.py` 32 + `test_launcher.py` 21）及真机模块自测 `test_leader_modules.py` | 按文件 |
| `docs/` | 设计文档、教学指导书、双架构报告、AI 披露、原始日志 | 队友 3 统稿 |
| `team_tasks/` | 阶段一~三任务书与接口规范（过程性资料） | 队长归档 |

---

## 十四、 已知限制与演进方向

| 限制 | 现状 | 演进方向 |
| :--- | :--- | :--- |
| 代码级缺陷不可自动修复 | `NONE` 明确拒绝（`SIGSEGV`/`SIGILL` 等） | 提供"崩溃现场结构化摘要"输出给开发者，而非自动改代码 |
| eBPF 固定开销在大基线占比明显 | 20k `stat` 下 +42% ~ +180% | 采样窗口自适应、按需只挂单类 tracepoint |
| AArch64 为 QEMU + HVF 虚拟化实测 | 无 GUI 宿主，非裸机 | 后续在鲲鹏裸机复测，补齐裸机数据 |
| 云端诊断依赖网络 | 无 Key 时降级本地 RAG（44 条） | 扩充知识库、引入本地小模型 |
| 端口类修复可能误杀 | 已用 `PROTECTED_PORTS`/`PROTECTED_PROCESS_NAMES`/父进程保护降低风险 | 引入"先 `SIGTERM` 观察再 `SIGKILL`"的渐进策略 |

---

## 十五、 人工智能（AI）辅助开发工具使用披露与交互成果摘要

> 本章为**独立章节**，依据《2026 全国大学生计算机系统能力大赛操作系统设计赛章程》第八条第 2 款"在设计文档中单独章节说明 AI 工具成果及交互记录"设置。完整版见 [`docs/AI_usage_disclosure.md`](AI_usage_disclosure.md)。

### 15.1 使用的工具与性质区分

| 编号 | 工具 | 使用形态 | 性质 |
| :--- | :--- | :--- | :--- |
| T1 | Antigravity IDE AI 助手 | 编辑器内对话式生成与 Agent 协同 | **开发期辅助** |
| T2 | DeepSeek API（`deepseek-chat`） | **产品运行期调用** | **产品功能模块**，可离线降级，不属于开发辅助 |
| T3 | DeepSeek 对话模型（网页/API 参考） | 方案梳理、命令调试、文档结构 | **开发期辅助** |
| T4 | WorkBuddy（Agent 模式） | 代码生成、重构、自测脚本、ARM64 取证脚本 | **开发期辅助** |

> **必须分列的原因**：T2 是软件自身的一个可选功能（用户填 Key 才走云端，否则走本地 RAG），把它混进"开发用了 AI"会让评委误以为"核心逻辑是在线生成的"。这是本项目 AI 披露中最容易被误读的一点，故在披露文档与本设计中均单列。

### 15.2 三人分工与 AI 参与边界

| 成员 | 模块 | AI 主要参与 | **人工负责（AI 未决策）** |
| :--- | :--- | :--- | :--- |
| 队长 | 内核取证层、沙箱层、一键启动（`start.sh`/`auto_start.py`）、零命令行自主急诊（`auto_doctor.py`/`privileged_healer.py`）、RPM、部署脚本、53 条单测 | BPF C 结构体样板、事件解析骨架、Spec 模板、启动器/自主急诊/防超时改造与单测骨架 | Tracepoint 选型、管道屏障协议设计、白名单与高权限防火墙护栏审定、双架构真机验证、封版整理 |
| 队友 2 | 环境探针、44 条知识库、AI 引擎、7 靶场、教学指南与 18 问 QA | 探针命令组合、知识库条目草稿、Prompt 结构、靶场脚本骨架、12 条防线回归用例 | 错误码语义校对、门控规则设计、`NONE` 判定边界、畸形输入边界审查、云端/离线对比实测 |
| 队友 3 | Web 大屏、CLI、双架构实测、文档统稿与 20 页答辩 PPT 整合 | 页面骨架、ECharts 配置、Rich 渲染结构、文档结构、183 规则内联 CSS 审计、12 条 `/api/auto/*` 单测与 PPT 排版/讲稿 | 删除写死的"快 10 倍"假数字、`escape()` 加固、接口字段归一、断网验证、ARM64 HVF 基线与 QEMU TCG 8 张截图复现（口径分列）、PPT 数据与脱敏核验 |

### 15.3 Prompt 设计原则（六条，来自实际返工教训）

1. **契约先行**：先写 JSON 契约，再让 AI 按契约实现，禁止 AI 自创接口；
2. **限定文件范围**：每次明确"只改 XX 文件"，防跨文件污染；
3. **要求可运行而非可读**：明确"不得引入装不上的依赖""跨人函数缺失时必须降级而非报错"；
4. **禁止编造数据**：性能数字、通过率、包名一律留占位由人工实测填入；
5. **一次一问**：复杂重构拆小步，每步跑通再进下一步；
6. **先要对照表，再要代码**：跨人接口变更时，先让 AI 输出"上游键 / 本端键 / 缺失降级分支"三列对照表，人工逐行确认后才允许改码。

> **真实返工案例（队友 3）**：直接说"适配队长新返回体"，AI 把 `native_ms` 改成 `baseline_ms` 却漏掉 `strace_available` / `ebpf_mode` 透传，导致 `strace` 未安装时图表仍按 0 ms 画柱，运行后才暴露；改为"先要对照表"后，`native_ms→baseline_ms`、`actions_taken→log_lines`、`env_patch→重跑注入` 三处映射一次对齐。

### 15.4 人工审核与安全校验

AI 产出合入前必须通过六道检查：静态编译 → 契约键名逐项对照 → 兼容性回归（队长字段变更后前端/CLI 仍正常）→ 真机运行观察 `ebpf_mode` 是否真为 `BCC_KERNEL_EBPF` → 白名单与沙箱边界核查 → 合规扫描（无 Key、无证件、无占位符）。

对 AI 生成的 `subprocess` / `os.system` / `chmod` / `kill` 调用，团队采用**反向审查**：逐条追问"能否被外部输入注入参数？路径是否可穿越？端口/PID 是否受保护？"，不通过即改。

### 15.5 明确未使用 AI 的部分

1. 选题与方案设计、三人分工与文件所有权划分；
2. 四个模块间 JSON 契约的定义与变更决策；
3. **全部实测数据采集、故障复现与结论判断**；
4. 安全白名单的最终取舍与风险评估；
5. 答辩材料中的技术判断与取舍陈述。

### 15.6 结论

AI 在本项目中的定位是**编码加速器与文档助手**，不是方案决策者，也不是数据来源。所有对外声称的功能、性能与兼容性结论均可追溯到本仓库内的实测日志；团队愿就披露中的任何条目提供原始对话记录、终端日志与提交历史以供核查。

---

## 附录 A：契约字段速查

| 契约 | 必要字段 | 可选/降级字段 |
| :--- | :--- | :--- |
| A `trace_result` | `cmd`、`pid`、`exit_code`、`duration_ms`、`ebpf_mode`、`kernel_events` | `tracked_pids`、`stdout`、`stderr` |
| B `probe_result` | `os_pretty_name`、`kernel_arch`、`system_evidence` | `rag_matches` |
| C `ai_diagnosis` | `engine`、`root_cause`、`mechanism_analysis`、`fix_plan`、`safety_note`、`repair_actions` | `degraded` |
| D `heal_result` | `status`、`tx_id`、`actions_taken` | `env_patch`、`log_lines`、`timestamp`、`has_blocked_actions` |

## 附录 B：7 大故障靶场

| # | 靶场 | 故障类别 | 期望处方 |
| :-: | :--- | :--- | :--- |
| 1 | 跨系统迁移：缺失旧版动态链接库（`libffi.so.7`） | 动态库缺失 `-ENOENT` | `SYMLINK_LIB`（沙箱内兼容软链） |
| 2 | 服务启动失败：核心配置缺失（`/etc/euler_app/server.conf`） | 配置缺失 `-ENOENT` | `WRITE_CONF` |
| 3 | 权限安全拦截：日志目录只读（`/var/log/euler_app/run.log`） | 权限被拒 `-EACCES` | `CHMOD_FIX` |
| 4 | 网络端口冲突：9099 被僵尸进程霸占 | 端口占用 `-EADDRINUSE` | `KILL_PORT_PID` |
| 5 | 依赖服务断连：`127.0.0.1:6380` 拒绝连接 | 连接被拒 `-ECONNREFUSED` | `START_MOCK_SERVICE` |
| 6 | 特权端口拒绝：非特权用户绑 80 端口 | 权限不足 `-EACCES`/`-EPERM` | **`NONE`**（不自动 `setcap`） |
| 7 | 内存越界崩溃：空指针触发 `SIGSEGV(11)` | 段错误 | **`NONE`**（代码级缺陷） |

> 靶场 6/7 的"不修"是本项目的设计主张：**能修的修到位，不能修的说清楚**。答辩时这一点比多修两个案例更能说明工程判断力。

---

*本文档遵循 CC-BY-SA 4.0；代码遵循 MulanPSL-2.0。文档中的性能数字与通过率均可在 `docs/logs/` 中逐条追溯。*

# 基于 EulerDoctor 的操作系统课程故障诊断与内核追踪实验指导书

> **适用课程**：《操作系统原理》《Linux 内核与系统编程》《系统能力实践》
> **建议学时**：10 学时（5 个实验 × 2 学时，可裁剪为 6 学时精简版）
> **面向对象**：计算机类专业本科三年级（已修完 C 语言、数据结构、计算机组成原理）
> **前置要求**：会用 SSH、会读 C 代码、了解进程/文件/内存的基本概念
> **实验平台**：openEuler 24.03 LTS-SP4（x86_64 或 AArch64），内核 6.6.0-159
> **配套工具**：EulerDoctor（eBPF 追踪 + openEuler 探针 + 本地 RAG 诊断 + 事务沙箱）
> **文档版本**：v1.0（阶段三封版）

---

## 一、为什么用"故障靶场"教操作系统

操作系统课最难讲的两件事：**内核机制看不见**，**错误码不知道为什么是这个**。

传统实验（写一个系统调用、实现一个调度器）偏"造轮子"，学生知道怎么实现，但遇到真实故障仍然只会"重启试试"。而工程现场真正吃香的能力是：拿到一个 `-EACCES`，能说出"这是 DAC 在 `inode_permission()` 里拒的，不是 SELinux"；看到 `SIGSEGV`，知道它来自缺页异常而不是"程序写错了"这么含糊。

EulerDoctor 提供 **7 个真实故障靶场**，每个靶场都会让内核**真的**返回一个负错误码或投递一个**真的**信号——不是 mock，不是 `print("error")`。学生在同一台机器上完成"制造故障 → 内核追踪 → 机制分析 → 受控修复 → 无损回滚"的闭环，把教材上的四章内容串成一条可观测的证据链：

```mermaid
flowchart LR
    A["靶场触发故障<br/>openat / bind / connect / signal"] --> B["eBPF 内核态捕获<br/>sys_exit_* tracepoint"]
    B --> C["失败事件<br/>syscall + errno + target"]
    C --> D["openEuler 探针<br/>ldconfig / ss / ls / id / dmesg"]
    D --> E["本地 RAG<br/>44 条跨发行版知识库"]
    E --> F["处方<br/>白名单原语 或 NONE"]
    F --> G["事务沙箱<br/>/tmp/euler_doctor_sandbox"]
    G --> H["重跑验证"]
    H --> I["rollback 逆序回滚"]
```

**本指导书与"演示脚本"的区别**：每个实验都要求学生在**不看答案**的前提下，先用裸命令（`strace`、`ss`、`ls -l`、`gdb`）自己定位，再用 EulerDoctor 对照。工具是"对照答案"，不是"替代思考"。

---

## 二、实验体系总览

| 实验 | 主题 | 依托靶场 | 对应教材章节 | 核心内核机制 | 学时 | 难度 |
| :---: | :--- | :--- | :--- | :--- | :---: | :---: |
| 一 | 动态链接与共享库加载 | Case 1（`libffi.so.7` 缺失） | 链接与装入、ELF 格式 | `DT_NEEDED`、`ld.so` 搜索顺序、`ld.so.cache` | 2 | ★★☆ |
| 二 | DAC 权限模型与进程身份 | Case 3（日志 `-EACCES`）、Case 6（绑定 80） | 进程与权限、保护与安全 | `RUID/EUID`、`inode_permission()`、`CAP_NET_BIND_SERVICE` | 2 | ★★★ |
| 三 | 套接字状态机与本地 IPC | Case 4（`9099` 占用）、Case 5（`6380` 拒连） | 进程间通信、网络协议栈 | `bind/listen/connect`、`TCP` 状态机、`sockaddr_in` | 2 | ★★★ |
| 四 | 虚拟内存保护与信号投递 | Case 7（`SIGSEGV`） | 虚拟内存、异常与中断 | 缺页异常、`VMA` 查找、`force_sig_fault()` | 2 | ★★★ |
| 五 | 系统调用追踪机制定量对比 | 20,000 次 `os.stat` 压测 | 性能评价、虚拟化 | `ptrace` 上下文切换 vs `tracepoint` + `perf_buffer` | 2 | ★★★★ |

**靶场与错误码对照**（教师备课速查，学生版可只给前半部分）：

| Case | 故障注入方式 | 内核返回 | 期望处方 |
| :---: | :--- | :--- | :--- |
| 1 | `ctypes.CDLL("libffi.so.7")` | `openat → -ENOENT (-2)` | `SYMLINK_LIB` |
| 2 | `open("/etc/euler_app/server.conf")` | `openat → -ENOENT (-2)` | `WRITE_CONF` |
| 3 | 文件 `chmod 000` + `seteuid(65534)` | `openat → -EACCES (-13)` | `CHMOD_FIX` |
| 4 | 后台进程占住 `127.0.0.1:9099` | `bind → -EADDRINUSE (-98)` | `KILL_PORT_PID` |
| 5 | `connect("127.0.0.1:6380")` | `connect → -ECONNREFUSED (-111)` | `START_MOCK_SERVICE` |
| 6 | `seteuid(65534)` 后 `bind("0.0.0.0", 80)` | `bind → -EACCES (-13)` | `NONE`（拒绝自愈） |
| 7 | `ctypes.string_at(0)` | `signal → SIGSEGV (11)` | `NONE`（拒绝自愈） |

---

## 三、教学环境准备

### 3.1 三种可选环境

| 方案 | 硬件/软件 | 适用场景 | 优缺点 |
| :--- | :--- | :--- | :--- |
| A. 物理机/双系统 | x86_64 或 AArch64，直接装 openEuler 24.03 LTS-SP4 | 实验室统一机房 | 性能最真实，压测数据最可信；部署成本高 |
| B. 虚拟机 | VMware Workstation / QEMU（Apple 芯片用 `qemu-system-aarch64` + HVF） | 学生个人笔记本 | 灵活；需注意嵌套虚拟化与 eBPF 支持 |
| C. 容器（仅限原理体验） | Docker + `--privileged` | 无虚机条件的线上课 | eBPF 权限受限，**不能做实验五的压测**，仅能做实验一~三 |

> **教师注意**：实验五的性能数据必须在**非容器、非嵌套虚拟化**环境下采集，否则 `ptrace` 的开销会被宿主层放大，学生算出的加速比会离散（实测见过 6×~14× 的漂移）。

### 3.2 一键安装

```bash
# 1) 上传项目并安装依赖（自动匹配 kernel-devel、探测 bcc/bpfcc 双模块名）
sudo bash scripts/setup_openeuler.sh

# 2) 验证 7 个靶场是否全部就位（需 root）
sudo bash chaos_lab/verify_all_cases.sh

# 3) 启动 Web 大屏（默认 8000 端口）
sudo python3 -m edoctor.web_server
```

> **零命令行一键启动（推荐首次开课先用这条）**：不用记 `setup` / `web_server` 两条命令，在仓库根目录直接：
>
> ```bash
> bash start.sh                    # 自动补依赖 + 探测 BCC/kernel-devel + 处理端口冲突 + 放行防火墙 + 拉起 Web 大屏
> bash start.sh --bg               # 后台守护模式启动，健康检查通过后返回
> bash start.sh --status           # 查看运行状态、PID 与浏览器访问地址
> bash start.sh --stop             # 停止服务
> bash start.sh --enable-autostart # 注册 systemd 开机自启并立即启动
> ```
>
> `start.sh` 只是轻量外壳，实际逻辑在 `scripts/auto_start.py`：首次以非 root 运行会在原地用 `sudo`
> 重新拉起自身（只需输入一次当前用户密码），启动前完成环境自检、端口占用处理（重启旧实例或自动顺延）
> 与防火墙放行，桌面环境下自动打印/打开 `http://<本机IP>:8000`。

> **若已安装 RPM（推荐给开课教师）**，三条命令的等价写法是：
>
> ```bash
> sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes   # 诊断 + 自愈 + 复跑验证
> sudo edoctor tx                                                  # 事务时光机
> sudo edoctor rollback <tx_id>                                    # 回滚指定事务
> sudo edoctor-web                                                 # Web 大屏
> ```
>
> 两者的区别只在入口：`python3 -m edoctor.ai_doctor` 是参数式（`--case N / --cmd / --heal / --rollback`），
> 适合脚本与逐项观察；`edoctor` 是子命令式（`run / tx / rollback`），是交给学生的正式形态，
> 装完在任意目录可用，不依赖源码树。**教学时建议先演示 `python3 -m`（能看到模块结构），
> 再切到 `edoctor`（体现工程化封装）。**

安装成功的判据（`verify_all_cases.sh` 输出应类似）：

```text
CASE  EXIT   EBPF_MODE         EVENTS  ACTION               RESULT
1     1      BCC_KERNEL_EBPF   12      SYMLINK_LIB          OK
2     1      BCC_KERNEL_EBPF   9       WRITE_CONF           OK
3     1      BCC_KERNEL_EBPF   11      CHMOD_FIX            OK
4     1      BCC_KERNEL_EBPF   10      KILL_PORT_PID        OK
5     1      BCC_KERNEL_EBPF   8       START_MOCK_SERVICE   OK
6     1      BCC_KERNEL_EBPF   6       NONE                 OK
7     -11    BCC_KERNEL_EBPF   5       NONE                 OK
```

只要出现 `FALLBACK_TRACE`，说明 eBPF 没挂上（缺 `kernel-devel`、内核头文件版本不匹配、或没加 `sudo`），此时**错误码仍是真实的**，但"内核态追踪"这个教学点就丢了，必须先修环境。

### 3.3 常用命令速查

源码树内（`python3 -m` 形式，便于讲清模块边界）：

```bash
# 单靶场诊断（--json 便于脚本处理，人看则去掉 --json）
sudo python3 -m edoctor.ai_doctor --case 3
sudo python3 -m edoctor.ai_doctor --case 3 --json

# 诊断 + 沙箱自愈 + 自动重跑验证
sudo python3 -m edoctor.ai_doctor --case 1 --heal

# 回滚该案例的事务
sudo python3 -m edoctor.ai_doctor --case 1 --rollback

# 任意命令诊断（现场"不挑靶场"的能力）
sudo python3 -m edoctor.ai_doctor --cmd "ls /no_such_dir"

# 靶场整体复位（清沙箱、杀僵尸进程、恢复文件权限）
sudo bash chaos_lab/reset_lab.sh

# 查看事务列表（时光机）
python3 -c "from edoctor.healer_sandbox import list_transactions; import json; print(json.dumps(list_transactions(), ensure_ascii=False, indent=2))"
```

安装 RPM 后（`edoctor` 全局命令形式，交给学生的正式入口）：

```bash
# 诊断 + 自愈 + 复跑验证（--yes 跳过交互确认）
sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes

# 任意命令诊断
sudo edoctor run "ls /no_such_dir"

# 事务时光机：列出全部事务（含"已生效/已回滚"状态与动作描述）
sudo edoctor tx

# 回滚指定事务（tx_id 从上一条命令的输出里取，注意不要连带尖括号一起敲）
sudo edoctor rollback tx_179670421275

# Web 大屏（前台常驻，另开终端或 systemd-run 托管）
sudo edoctor-web
```

零命令行自主急诊（`edoctor auto` 子命令：自动发现近期出错软件，无需指定案例号或命令）：

```bash
# 全自动：扫描桌面/下载目录近期失败的软件 → eBPF 追踪 → 修复 → 重拍画面验证 → 自动拉起
sudo edoctor auto

# 只看自动扫描出的候选软件与判定线索，不执行追踪与修复
sudo edoctor auto --scan-only

# 直接指定目标软件（跳过自动发现）
sudo edoctor auto --target /home/student/下载/ente-auth.AppImage

# 禁用高权限深度修复（只使用沙箱基础原语） / 修复成功后不自动拉起软件
sudo edoctor auto --no-privileged
sudo edoctor auto --no-launch
```

> `auto` 是 `edoctor` 的子命令（完整选项见 `edoctor auto --help`），与上面的 `--case N` 参数式入口不是同一套：
> 源码树未安装 RPM 时等价入口是 `python3 -m edoctor.cli auto`（`python3 -m edoctor.ai_doctor` 仍是 `--case / --cmd / --heal` 形式）。
> 自动模式默认允许高权限修复（`dnf install` / 启动桌面 Keyring 等），每条命令执行前必须通过 `privileged_healer.validate_safe_command` 防火墙；不确定时先跑 `--scan-only` 看它选中了哪个软件。

> **两者不是同一套参数**：`edoctor` 用子命令（`run / tx / rollback / auto`），没有 `--case`；
> `python3 -m edoctor.ai_doctor` 才有 `--case / --cmd / --heal / --rollback`。
> 教学时务必说清这一点，否则学生会把 `--case 3` 敲在 `edoctor` 后面并得到
> `invalid choice`——这是 2026-12-08 实际踩过的坑。

### 3.4 无 root 环境下的降级策略

学生的开发机可能是 Windows/macOS。EulerDoctor 的**诊断逻辑层**不依赖 root：

```bash
# 在 Windows/macOS 上可直接跑（无 eBPF，走 FALLBACK_TRACE，事件从 stderr 还原）
python3 -m unittest discover -s tests -p "test_*.py" -v
```

全仓共 **五套** 无 root 单测，覆盖不同职责，合计 **180 条**（33 条在缺 `fastapi`/`rich`/`httpx` 等依赖时自动跳过）：

| 测试文件 | 归属 | 覆盖内容 | 条数 |
| :--- | :--- | :--- | :--- |
| `tests/test_leader_unit.py` | 内核与沙箱 | tracepoint 解析、进程树、白名单原语、`BLOCKED` 判定、跨平台路径护栏 | 19 |
| `tests/test_ai_and_probe.py` | AI 诊断与探针 | 知识库契约、Case 3 回归、RAG 双门控、处方清洗（路径穿越/受保护文件/特权端口）、探针噪音过滤时机、离线兜底、云端 JSON 降级、`runtime_env`/`app_args`/`override_exec_path` 白名单清洗、Mesa DRI / FUSE 识别、事件优先级排序与云端幻觉输出过滤 | 76 |
| `tests/test_web_and_cli.py` | Web 与 CLI | 接口契约、`NONE` 双保险、CLI 子命令解析、`/api/auto/*` 与 `edoctor auto`（需 `fastapi`/`httpx`，缺则整体跳过） | 32 |
| `tests/test_auto_doctor.py` | 零命令行自主急诊 | 候选软件发现（AppImage / 错误日志线索）、健康度与黑屏判定、多轮修复闭环、X11 画面采样触发、高权限防火墙与命令级事务回滚、跨框架自愈防超时、Web `auto` 接口 | 32 |
| `tests/test_launcher.py` | 一键启动器 | `start.sh` 纯 LF 与参数校验、端口占用处理（重启旧实例/自动顺延）、健康检查（绕过代理）、局域网 IP 排序、systemd 单元渲染、环境自检（缺 BCC 仅告警） | 21 |

> 另有 `tests/test_leader_modules.py` 是需 root 的手工演示脚本（无 `unittest` 用例），不计入上表。

教学建议：**实验一~四的核心环节在虚机做，实验报告中的"机制分析"部分允许在任意机器上完成**——因为处方生成、RAG 检索、白名单清洗、自主急诊编排与启动器逻辑全是纯用户态代码，上述五套用例用构造事件与 mock 把这些行为锁死了（180 条用例全量约 3 秒跑完，不需要 root/BCC/外网；其中 `tests/test_ai_and_probe.py` 76 条约 0.12 秒）。

### 3.5 教师开课前预检清单

- [ ] `uname -r` 与 `rpm -q kernel-devel` 版本一致（不一致则 BCC 编译失败）
- [ ] `python3 -c "import bcc"` 或 `import bpfcc` 至少一个可用（openEuler 上是 `bpfcc`）
- [ ] `cat /proc/sys/vm/mmap_min_addr` ≥ 65536（否则 `string_at(0)` 的行为对 Case 7 有影响）
- [ ] `/etc/passwd` 中 `nobody` 的 UID 是 **65534**（Case 3/6 靠它降权，65535 在部分镜像上是 `nogroup`）
- [ ] 防火墙放行 8000/TCP（Web 大屏）：`firewall-cmd --add-port=8000/tcp --permanent && firewall-cmd --reload`
- [ ] 已执行一次 `sudo bash chaos_lab/reset_lab.sh`，确保没有上节课遗留的 9099 僵尸进程
- [ ] SELinux 状态已知（`getenforce`）：`Enforcing` 时权限类故障可能叠加 avc denied，需在讲解中区分

---

## 四、实验一：动态链接与共享库加载机制

### 4.1 实验目的与关联知识点

**目的**
1. 理解 ELF 动态链接的"依赖声明 → 运行期查找 → 映射装载"三段过程；
2. 掌握 `ld.so` 的库搜索顺序，能解释"同一份二进制在 Ubuntu 能跑、在 openEuler 崩"的原因；
3. 学会用符号链接 + `LD_LIBRARY_PATH` 做**隔离式**兼容，而不是污染系统库目录。

**关联知识点**：ELF 文件结构（`.dynamic` / `DT_NEEDED` / `SONAME`）、静态链接与动态链接、共享库版本管理、装入时动态链接与运行时动态链接。

### 4.2 实验原理与内核路径

动态链接库的加载分两个世界：

- **用户态**：`ld.so`（动态链接器）读 ELF 的 `DT_NEEDED` 段，按固定顺序查找候选文件；
- **内核态**：`ld.so` 每找一个候选路径就发一次 `openat()`，**内核只负责"这个路径存不存在"**，返回 `-ENOENT`。内核完全不懂"库版本"这回事——`libffi.so.7` 与 `libffi.so.8` 在内核眼里只是两个不同文件名的普通文件。

`ld.so` 查找顺序（glibc）：

```text
1. DT_RPATH（若未设 RUNPATH）
2. LD_LIBRARY_PATH          ← 沙箱注入就发生在这里
3. DT_RUNPATH
4. /etc/ld.so.cache         ← ldconfig 生成的缓存，按库名索引
5. 默认路径 /lib64, /usr/lib64
```

失败时的典型调用链：

```text
ctypes.CDLL("libffi.so.7")
  └─ dlopen()
      └─ _dl_map_object()           用户态：拼候选路径
          └─ openat("/lib64/libffi.so.7", O_RDONLY|O_CLOEXEC)
              └─ do_sys_openat2()   内核态
                  └─ vfs_open() → path_openat()
                      └─ -ENOENT      返回 -2
          └─ 所有候选都失败 → dlerror(): "libffi.so.7: cannot open shared object file"
```

> **关键认知**：`-ENOENT` 不代表"库不存在"，只代表"**这一个候选路径**下不存在"。这正是 eBPF 事件里会看到一长串 `-ENOENT` 的原因，也是后面实验三"噪音陷阱"的根源。

### 4.3 实验环境与启动命令

```bash
# 复位并制造 Case 1 故障（不修复，只跑一次）
sudo bash chaos_lab/reset_lab.sh
sudo python3 -m chaos_lab.run_chaos_case 1 ; echo "exit=$?"
```

预期：`exit=1`，输出 `OSError: libffi.so.7: cannot open shared object file`（或 `ImportError`）。

### 4.4 观察指标与操作步骤

**Step 1｜确认基线：系统里到底有没有这个库？**

```bash
ls -l /usr/lib64/libffi.so*        # 看到 libffi.so.8 / libffi.so.8.x.y，没有 .7
ldconfig -p | grep libffi          # 缓存里也只有 .8
readelf -d /usr/lib64/libffi.so.8 | grep -E "SONAME|NEEDED"
```

观察点：`SONAME` 是 `libffi.so.8`。SONAME 是"运行期我要求别人叫我这个名字"的声明，改名即视为 ABI 断代。

**Step 2｜用裸工具观察搜索顺序（不借助 EulerDoctor）**

```bash
LD_DEBUG=libs python3 -c "import ctypes; ctypes.CDLL('libffi.so.7')" 2>&1 | head -30
```

观察点：能看到 `trying file=/lib64/libffi.so.7`、`/usr/lib64/libffi.so.7` 等逐条尝试，每条之后紧跟失败。**这就是 eBPF 事件流的用户态来源**。

**Step 3｜用 eBPF 从内核侧看同一件事**

```bash
sudo python3 -m edoctor.ai_doctor --case 1 --json | python3 -m json.tool | head -40
```

观察点（记录到实验报告）：
- `initial_trace.ebpf_mode` 是否为 `BCC_KERNEL_EBPF`（不是则环境有问题）；
- `kernel_events` 里每条事件的 `syscall / target / errno_code`；
- `openeuler_probe.system_evidence` 中 `[openEuler 动态库缓存探测]` 给出的同族高版本路径；
- `ai_diagnosis.repair_actions[0]` 的 `action_type` 与 `params`。

**Step 4｜受控修复并验证**

```bash
sudo python3 -m edoctor.ai_doctor --case 1 --heal
```

观察点：
- 沙箱里出现 `ls -l /tmp/euler_doctor_sandbox/lib/libffi.so.7` 的符号链接，指向 `/usr/lib64/libffi.so.8`；
- 重跑 `exit=0`；
- `/usr/lib64` **没有被改动**（`ls -l /usr/lib64/libffi.so*` 与 Step 1 完全一致）——这是"隔离式修复"的关键证据。

**Step 5｜回滚并确认系统复原**

```bash
sudo python3 -m edoctor.ai_doctor --case 1 --rollback
sudo python3 -m chaos_lab.run_chaos_case 1 ; echo "exit=$?"    # 又变回 1
ls -l /tmp/euler_doctor_sandbox/lib/                            # 链接已消失
```

**数据记录表**（每次实验必须填，空表不算完成）

| 观测项 | 修复前 | 修复后 | 回滚后 |
| :--- | :--- | :--- | :--- |
| 目标进程退出码 | | | |
| `libffi.so.7` 是否存在（沙箱内） | | | |
| `libffi.so.8` 是否被改动 | | | |
| eBPF 首个失败事件 | | | |
| 处方动作 / 参数 | | | |

### 4.5 思考题

1. `libffi.so.7 → libffi.so.8` 的符号链接**为什么可能工作，又为什么可能炸**？请从 SONAME 与符号版本（symbol versioning）两个角度说明。
2. 为什么 EulerDoctor 选择"沙箱软链 + `LD_LIBRARY_PATH`"，而不是直接把软链建到 `/usr/lib64`？如果学生坚持要建到 `/usr/lib64`，会带来哪三类风险？
3. `LD_PRELOAD` 与 `LD_LIBRARY_PATH` 都能影响装载，二者语义差别是什么？什么场景必须用 `LD_PRELOAD`？
4. `ldd` 为什么被认为"对不可信二进制不安全"？（提示：`ldd` 本质是启动 loader）

### 4.6 参考答案与评分要点

**参考要点**

1. **可能工作**：`libffi` 在 7→8 之间如果只做了 SONAME 提升、导出符号集合兼容，那么按名字解析的函数仍能对上，程序正常跑。**可能炸**：若 .8 删除了某个旧符号或改了结构体布局，链接器会报 `undefined symbol`，或者更糟——运行时读到错位的结构体字段而**静默算错结果**。所以严格说法是"软链是**降低迁移成本的手段**，不是 ABI 兼容性证明"。
2. **三类风险**：① 污染系统库目录，影响所有依赖该库的程序，故障面从一个进程扩散到全机；② 不可回滚（`dnf` 升级时可能覆盖或被覆盖，状态不可预期）；③ 审计与合规问题——生产机上手工改动 `/usr/lib64` 通常需要变更单。沙箱方案把影响面限制在"注入了 `LD_LIBRARY_PATH` 的那个进程树"。
3. `LD_PRELOAD` 强制在**所有**库之前装载指定库（用于打桩/劫持符号），`LD_LIBRARY_PATH` 只是**扩展搜索目录**。需要"替换某个已存在函数的实现"（如 hook `malloc`）时必须用 `LD_PRELOAD`；仅仅是"提供缺失的库文件"用 `LD_LIBRARY_PATH` 更安全。
4. `ldd` 的实现是设置 `LD_TRACE_LOADED_OBJECTS` 后**直接执行**目标 ELF。对不可信二进制，这等于执行了攻击者代码（历史上多个 `ldd` 提权漏洞源于此）。安全替代：`objdump -p` / `readelf -d` 静态读，或 `ld.so --list`（同样有风险，但可控）。

**评分要点（100 分）**

| 项 | 分值 | 评分依据 |
| :--- | :---: | :--- |
| 预习 | 10 | 能说出 `DT_NEEDED` 与 `SONAME` 的区别 |
| 操作 | 40 | 5 个 Step 全部完成，`--heal` 后 `exit=0`、回滚后 `exit=1` |
| 数据 | 20 | 记录表填满，事件字段（syscall/target/errno）无抄错 |
| 分析 | 30 | 思考题 1、2 必答且能落到"影响面/可回滚"层面；能指出"软链 ≠ ABI 兼容" |

---

## 五、实验二：Linux DAC 文件权限模型与进程有效身份

### 5.1 实验目的与关联知识点

**目的**
1. 分清 `RUID / EUID / SUID` 三个身份在权限判定中的不同作用；
2. 理解 DAC 判定发生在 `inode_permission()`，能解释"为什么 root 看不到 `-EACCES`"；
3. 理解特权端口（<1024）的两条解法：`CAP_NET_BIND_SERVICE` 与 `ip_unprivileged_port_start`，并说明为什么工具**不应该**自动 `setcap`。

**关联知识点**：进程凭据（`cred` 结构）、文件权限位与属主、能力机制（capabilities）、最小权限原则。

### 5.2 实验原理与内核路径

`open()` 的权限判定不在 `open()` 本身，而在 VFS 层：

```text
openat("/var/log/euler_app/run.log", O_WRONLY|O_APPEND)
  └─ do_sys_openat2()
      └─ path_openat() → do_open()
          └─ may_open() → inode_permission(inode, MAY_WRITE)
              └─ generic_permission()
                  ├─ 属主/属组/其他 三类权限位匹配
                  ├─ 检查 CAP_DAC_OVERRIDE     ← root 在这一步被放行
                  └─ 全不通过 → -EACCES (-13)
```

`-EACCES` 与 `-EPERM` 的语义差别（学生最容易混的一点）：

| 错误码 | 内核来源 | 含义 |
| :--- | :--- | :--- |
| `-EACCES` (-13) | DAC 判定失败（`inode_permission`）、`inet_bind` 缺能力 | "你的身份不够，但改权限/换身份可能解决" |
| `-EPERM` (-1) | 能力检查失败、LSM（SELinux）拒绝、`kill` 受保护进程 | "这是策略性拒绝，改权限位通常无效" |

特权端口 → 两条路径：

```text
bind(0.0.0.0:80)
  └─ __sys_bind() → inet_bind()
      ├─ port < 1024 且 !ns_capable(CAP_NET_BIND_SERVICE) → -EACCES
      └─ 或 net.ipv4.ip_unprivileged_port_start ≤ 80 → 放行
```

> **为什么必须先 `seteuid(65534)`**：root 持有 `CAP_DAC_OVERRIDE`，`generic_permission()` 会直接放行，`chmod 000` 对 root 无效。靶场因此真实降权到 `nobody`——这也解释了"为什么学生在 root shell 里手动试 `cat` 永远复现不了故障"。

### 5.3 实验环境与启动命令

```bash
sudo bash chaos_lab/reset_lab.sh

# Case 3：权限拒绝
sudo python3 -m chaos_lab.run_chaos_case 3 ; echo "exit=$?"

# Case 6：特权端口拒绝（需 root 启动，靶场内部自行 setrlimit/seteuid）
sudo python3 -m chaos_lab.run_chaos_case 6 ; echo "exit=$?"
```

### 5.4 观察指标与操作步骤

**Step 1｜Case 3：先看清文件权限，再谈错误码**

```bash
ls -l /var/log/euler_app/run.log      # ---------- 1 root root
id                                     # uid=0(root)
sudo -u nobody sh -c 'echo x >> /var/log/euler_app/run.log' ; echo "exit=$?"
```

观察点：`exit=1` + `Permission denied`。用 `sudo -u` 复现，是为了让学生亲眼看到"**同一个文件、同一台机器，换个身份就失败**"。

**Step 2｜用 eBPF 定位"到底哪一次 open 失败"**

```bash
sudo python3 -m edoctor.ai_doctor --case 3 --json | python3 -m json.tool | head -60
```

观察点（本实验的核心陷阱，务必写进报告）：
- 事件流里**前面若干条是 `-ENOENT`**，指向 `/tmp/euler_doctor_sandbox/lib/*.so`（这是我们注入 `LD_LIBRARY_PATH` 造成的"搜索路径噪音"）；
- 真正致命的是**最后一条** `openat("/var/log/euler_app/run.log") → -EACCES`；
- 处方 `repair_actions[0].params.path` 必须是 `run.log`，**不能是任何 `.so` 路径**。

> **课堂讨论点**：如果工具"取第一个以 `/` 开头的 target"，会得到什么？为什么这个错误后果特别严重（改了沙箱里的库权限，还自认为成功）？这正是"可观测性工具自身的语义必须严谨"的活教材。

**Step 3｜手工验证 DAC 判定的边界**

```bash
sudo chmod 666 /var/log/euler_app/run.log
sudo -u nobody sh -c 'echo x >> /var/log/euler_app/run.log' ; echo "exit=$?"   # 0
sudo chmod 000 /var/log/euler_app/run.log
```

**Step 4｜Case 6：特权端口与能力**

```bash
sudo python3 -m edoctor.ai_doctor --case 6 --json | python3 -m json.tool | head -50
sysctl net.ipv4.ip_unprivileged_port_start
getcap /usr/bin/python3.11 2>/dev/null || echo "python3 无任何 file capability"
ss -tlnp | grep ':80 ' || echo "无进程监听 80"
```

观察点：
- `bind → -EACCES`，处方为 `NONE`；
- 探针证据里出现"端口 80 < 1024 属内核特权端口，绑定需 root 或 CAP_NET_BIND_SERVICE"；
- `ip_unprivileged_port_start` 通常为 1024（若被改成 0，Case 6 会绑定成功——这本身就是一个很好的讨论题）。

**Step 5｜对照两条合法解法（只做一次，勿留状态）**

```bash
# 解法 A：给可执行文件单独授权（不推荐给解释器！此处仅演示语法）
sudo setcap cap_net_bind_service=+ep /usr/bin/python3.11
getcap /usr/bin/python3.11
sudo setcap -r /usr/bin/python3.11          # 立即撤销，避免长期后门

# 解法 B：放宽非特权端口起点（系统级、影响全局）
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=1024   # 改回
```

**数据记录表**

| 观测项 | Case 3 | Case 6 |
| :--- | :--- | :--- |
| 失败 syscall + target | | |
| errno（数值与符号） | | |
| 判定发生的函数（教材名） | | |
| 事件流中是否混有 `-ENOENT` 噪音 | | |
| 处方动作 | | |
| 工具是否愿意自愈 | | |

### 5.5 思考题

1. `RUID` 与 `EUID` 在权限判定中谁说了算？`sudo` 与 `su` 分别改了哪个？为什么靶场要用 `seteuid()` 而不是 `setuid()`？
2. 为什么 `chmod 666` 不是生产环境的正确修法？正确做法应该是什么？
3. 为什么 EulerDoctor 对 Case 6 坚决返回 `NONE`，而对 Case 3 愿意 `CHMOD_FIX`？两者的安全边界差别在哪？
4. 给 `/usr/bin/python3.11` 加 `cap_net_bind_service` 有什么安全隐患？

### 5.6 参考答案与评分要点

**参考要点**

1. 判定用 `EUID`（以及 `fsuid`）。`su` 改的是真实身份（`RUID` 一并切换，需要目标用户密码），`sudo` 通过 setuid-root 程序临时提升 `EUID`（默认只提 `EUID`，可用 `sudo -u` 指定）。靶场用 `seteuid()` 是为了**可以恢复**（`finally` 里改回 root），`setuid()` 一旦降到非特权就永久失去特权，进程无法自行复原——这正好对应"事务可回滚"的设计要求。
2. `666` 让**任何用户**都能读写日志文件：日志可被篡改（审计失效）、可被填充（磁盘打满）、可能被植入软链攻击（`/tmp` 类目录）。正确做法：`chown root:appgroup run.log && chmod 0640`，把服务用户加入 `appgroup`；或用 `systemd` 的 `LogsDirectory=` + `LogsDirectoryMode=` 交给系统管理。
3. Case 3 修的是**我们自己业务文件**的权限位，影响面限于该文件，且沙箱记录了原 mode 可逆序回滚；Case 6 要改的是**进程的权限模型**（加 capability / 改全局 sysctl），属于"提权"性质，一旦自动执行就等于工具自己给自己开后门，且 `setcap` 对解释器的影响面覆盖该解释器上运行的所有脚本。**判据：修复动作是否扩大被执行对象的权限**。扩大权限 → 必须人工决策。
4. 解释器是"任意脚本的公共入口"：任何用户能写 `/tmp/x.py` 并 `python3 /tmp/x.py`，就自动获得了绑定特权端口的能力；更进一步，若加了 `cap_dac_override` 之类的危险能力，等于全机提权。正确做法是给**具体服务**（systemd 单元 `AmbientCapabilities=CAP_NET_BIND_SERVICE`）或**反向代理**（nginx 监听 80 转发到 8080）授权。

**评分要点（100 分）**

| 项 | 分值 | 评分依据 |
| :--- | :---: | :--- |
| 预习 | 10 | 能画出 `openat → inode_permission → -EACCES` 的路径 |
| 操作 | 40 | Case 3 定位到 `run.log`（未被 `.so` 噪音带偏）；Case 6 观察到 `-EACCES` |
| 数据 | 20 | 两张记录表完整，errno 数值与符号都对 |
| 分析 | 30 | 能说清 `EACCES vs EPERM`、`chmod 666` 的危害、`NONE` 的安全理由 |

---

## 六、实验三：套接字状态机与本地 IPC / 端口冲突排错

### 6.1 实验目的与关联知识点

**目的**
1. 掌握 `bind / listen / connect / accept` 在内核中的职责划分与 TCP 状态流转；
2. 区分 `-EADDRINUSE`（本地资源冲突）与 `-ECONNREFUSED`（对端无人监听）的成因；
3. 理解阻塞与非阻塞 `connect` 的差异，及其对**可观测性**的直接影响。

**关联知识点**：套接字抽象、`sockaddr_in` 结构、TCP 三次握手与 `TIME_WAIT`、`SO_REUSEADDR`、进程间通信。

### 6.2 实验原理与内核路径

```text
服务端                                  客户端
socket()  → sock_create()               socket()
bind()    → __sys_bind→inet_bind()      connect() → __sys_connect→tcp_v4_connect()
            ├─ 端口已被占用 → -EADDRINUSE(-98)             ├─ 收到 RST → -ECONNREFUSED(-111)
            └─ 端口<1024 无能力 → -EACCES(-13)             ├─ 非阻塞无响应 → -EINPROGRESS(-115)
listen()  → inet_listen()（进入 LISTEN）                  └─ 超时 → -ETIMEDOUT(-110)
accept()  → 从 accept 队列取已完成连接
```

TCP 状态流转（教学重点）：

```text
CLOSED --connect()--> SYN_SENT --收到 SYN+ACK--> ESTABLISHED
LISTEN --收到 SYN--> SYN_RECV --收到 ACK--> ESTABLISHED
ESTABLISHED --主动 close()--> FIN_WAIT_1 → FIN_WAIT_2 → TIME_WAIT --2MSL--> CLOSED
```

**为什么 `-EADDRINUSE` 与 `TIME_WAIT` 有关**：主动关闭方在 `TIME_WAIT` 期间仍占用四元组，此时重启服务再 `bind` 同一端口会失败；`SO_REUSEADDR` 允许复用处于 `TIME_WAIT` 的地址，但不允许复用"另一个进程正在 LISTEN"的端口——这是学生最容易误解的一点。

**可观测性陷阱（本实验最值钱的一条）**：若客户端给 socket 设了超时（`settimeout()`），`connect()` 会走非阻塞路径，内核立即返回 `-EINPROGRESS`，真正的 `-ECONNREFUSED` 是程序之后从 `getsockopt(SO_ERROR)` 里读出来的——**内核侧从未产生过 `-111`**，eBPF 自然抓不到。EulerDoctor 的靶场为此专门改回阻塞 `connect`，并在探针里保留"从 stdout 还原 `IP:PORT`"的兜底。

### 6.3 实验环境与启动命令

```bash
sudo bash chaos_lab/reset_lab.sh

# Case 4：端口被占（靶场会自动派生一个占用 9099 的后台进程）
sudo python3 -m chaos_lab.run_chaos_case 4 ; echo "exit=$?"

# Case 5：连接被拒
sudo python3 -m chaos_lab.run_chaos_case 5 ; echo "exit=$?"
```

### 6.4 观察指标与操作步骤

**Step 1｜用 `ss` 建立"端口视角"**

```bash
ss -tulnp | grep -E ':(9099|6380)\b' || echo "两个端口当前都空闲"
```

**Step 2｜Case 4：谁占了我的端口？**

```bash
sudo python3 -m chaos_lab.run_chaos_case 4 ; echo "exit=$?"
ss -tlnp | grep ':9099'
cat /tmp/euler_doctor_zombie_9099.pid
```

观察点：
- 失败事件 `bind(127.0.0.1:9099) → -EADDRINUSE`；
- 探针给出占用者 `PID xxx(python3)`；
- 处方 `KILL_PORT_PID {"port": 9099}`（端口取自**真实事件**，不是知识库模板）。

**进阶观察：从 `/proc/net/tcp` 手算端口**

```bash
cat /proc/net/tcp | awk 'NR>1 {print $2, $10}' | grep -i 238B
```

`238B` 就是 9099 的十六进制（`0x238B = 9099`）。让学生自己换算一次，比讲十遍"内核用大端十六进制"都管用。同理 6380 = `0x18EC`。

**Step 3｜Case 5：没人监听时报什么错？**

```bash
sudo python3 -m chaos_lab.run_chaos_case 5 ; echo "exit=$?"
sudo python3 -m edoctor.ai_doctor --case 5 --json | python3 -m json.tool | head -50
```

观察点：
- `connect(127.0.0.1:6380) → -ECONNREFUSED`（收到 RST，不是超时）；
- 探针明确"ss 输出中没有 6380/tcp 的监听记录，说明无人占用（对端服务未启动）"；
- 处方 `START_MOCK_SERVICE {"port": 6380}`——**注意这不是"修复业务代码"，而是"起一个替身让你把流程跑通"**，语义边界要在报告中写清。

**Step 4｜受控修复 + 验证 + 回滚**

```bash
sudo python3 -m edoctor.ai_doctor --case 4 --heal
sudo python3 -m edoctor.ai_doctor --case 5 --heal
sudo python3 -m edoctor.ai_doctor --case 5 --rollback
ss -tulnp | grep ':6380\b' || echo "替身服务已随回滚停止"
```

**Step 5｜对照实验：非阻塞 `connect` 为什么抓不到 `-111`**

```bash
python3 - <<'PY'
import socket
s = socket.socket()
s.settimeout(0.5)                     # 关键：设置超时后 connect 走非阻塞路径
try:
    s.connect(("127.0.0.1", 6380))
except OSError as e:
    print("Python 看到的 errno:", e.errno, e.strerror)
print("SO_ERROR:", s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR))
PY
```

让学生对比"Python 层 errno"与"eBPF 层事件"：前者是 `111`，后者可能只有 `-115`（且被追踪器按设计过滤）。结论：**可观测性工具必须理解被测程序的调用方式**。

**数据记录表**

| 观测项 | Case 4 | Case 5 |
| :--- | :--- | :--- |
| 失败 syscall | | |
| errno | | |
| `/proc/net/tcp` 十六进制端口 | | |
| 对端/本端状态（`ss` 输出） | | |
| 处方动作与参数 | | |
| 修复后退出码 | | |

### 6.5 思考题

1. `-EADDRINUSE` 与 `-EACCES` 都发生在 `bind()`，如何仅凭错误码区分"端口被占"和"没权限绑特权端口"？
2. 为什么 `SO_REUSEADDR` 能让 `TIME_WAIT` 状态的服务快速重启，却不能解决"另一个进程正在 LISTEN 同端口"？
3. `START_MOCK_SERVICE` 起一个替身服务，算"修复"还是"绕过"？在什么条件下这种操作是合理的？
4. 如果业务代码用 `asyncio`（天然非阻塞），eBPF 还能抓到 `-ECONNREFUSED` 吗？该怎么补？

### 6.6 参考答案与评分要点

**参考要点**

1. 看事件里有没有端口信息与进程归属：`-EADDRINUSE` 一定伴随"该端口已有 LISTEN 记录 + 占用 PID"（`ss -tlnp` 可证），而 `-EACCES` 的端口通常 <1024 且 `ss` 显示无人占用；再叠加身份证据（`id` / `getpcaps`）即可判别。工具侧还需一条规则：`bind + (-13/-1) + port<1024` → 特权端口，而不是"端口冲突"。
2. `SO_REUSEADDR` 放松的是"`TIME_WAIT` 残留四元组"这一约束（允许新连接复用），但"端口上已有进程处于 LISTEN"属于**资源已被真实占用**，内核不会因为 `SO_REUSEADDR` 就允许两个进程同时监听同一 `ip:port`（除非 `SO_REUSEPORT`，那是另一套语义，用于多进程负载分担）。
3. 严格说是**绕过（workaround）**：它恢复了"依赖可达"这一条件，让业务流程能继续验证，但没有解决"依赖服务为什么没起来"。合理条件：① 明确标注为临时措施；② 有事务记录可回滚；③ 不掩盖真实根因（报告里必须写出"真实根因仍需排查上游服务"）。
4. 能抓到一部分：`asyncio` 底层仍是 `connect()`，但返回 `-EINPROGRESS` 后异常由事件循环从 `SO_ERROR` 读取。补法：探针侧在"有 `connect` 事件但无端口/无负错误码"时，从程序 stdout/stderr 还原目标 `IP:PORT`，并额外采集 `ss -tan` 的 `SYN-SENT` 残留——EulerDoctor 的探针已实现前者（`[openEuler 目标端口还原]`）。

**评分要点（100 分）**

| 项 | 分值 | 评分依据 |
| :--- | :---: | :--- |
| 预习 | 10 | 能默画 TCP 状态机关键 5 个状态 |
| 操作 | 40 | 两个 Case 均定位到端口与占用者；`--heal` 后均 `exit=0` |
| 数据 | 20 | 含 `/proc/net/tcp` 十六进制换算与 `ss` 原始输出 |
| 分析 | 30 | 能讲清 `EADDRINUSE vs ECONNREFUSED`、`SO_REUSEADDR` 边界、非阻塞 `connect` 的可观测性陷阱 |

---

## 七、实验四：虚拟内存保护与内核信号投递机制

### 7.1 实验目的与关联知识点

**目的**
1. 理解"访问非法地址"如何从**缺页异常**演变为 `SIGSEGV` 信号；
2. 掌握 `VMA` 查找、`SEGV_MAPERR / SEGV_ACCERR` 的区别；
3. 理解为什么这类故障**不能**通过修改环境自愈，工具必须返回 `NONE`。

**关联知识点**：分页与页表、虚拟地址空间布局、缺页异常处理、信号产生与投递、core dump。

### 7.2 实验原理与内核路径

`ctypes.string_at(0)` 会真的读地址 `0`：

```text
读虚拟地址 0x0
  └─ CPU 页表遍历失败 → #PF 异常（Page Fault）
      └─ exc_page_fault() → do_user_addr_fault()
          ├─ find_vma(mm, 0) → 无匹配（且 0 < mmap_min_addr）
          └─ bad_area() → force_sig_fault(SIGSEGV, SEGV_MAPERR, 0)
              └─ send_signal() → signal_wake_up()
                  └─ 目标线程返回用户态时处理信号
                      └─ 默认处置：Core / Terminate → 进程死亡
```

关键点：
- **内核没有"段错误"这个概念**，它只知道"这个地址没有对应的 VMA"；
- `SIGSEGV` 是内核**投递**给进程的，进程若自己装了 `SIGSEGV` handler 且 handler 能 `siglongjmp` 出来，进程可以不死（这正是"可捕获"的含义）；
- 退出码：shell 报 `139`（128+11），Python `subprocess` 报 `-11`，两者是同一件事的两种表示。

`mmap_min_addr` 的意义（安全加固）：默认 65536，防止用户态映射低地址来利用内核空指针解引用漏洞。它也是"为什么地址 0 一定不可访问"的机制保证。

### 7.3 实验环境与启动命令

```bash
cat /proc/sys/vm/mmap_min_addr
sudo bash chaos_lab/reset_lab.sh
sudo python3 -m chaos_lab.run_chaos_case 7 ; echo "exit=$?"
# 预期：Segmentation fault，exit=139
```

### 7.4 观察指标与操作步骤

**Step 1｜确认信号确实来自内核**

```bash
sudo python3 -m edoctor.ai_doctor --case 7 --json | python3 -m json.tool | head -60
dmesg -T | tail -5
```

观察点：
- `kernel_events` 里有 `syscall: "signal"`、`extra.signal: "SIGSEGV"` 的事件（来自 `signal:signal_deliver` tracepoint）；
- `initial_trace.exit_code` 为 `-11`；
- 探针给出 `[openEuler 崩溃信号取证]` 与 `coredumpctl` 定位建议；
- 处方 **`NONE`**，`safety_note` 明确"不做任何系统修改"。

**Step 2｜抓一份 core，用 gdb 看栈**

```bash
ulimit -c unlimited
cat /proc/sys/kernel/core_pattern
sudo python3 -m chaos_lab.run_chaos_case 7 || true     # 制造一次 core
coredumpctl list | tail -3
coredumpctl gdb $(coredumpctl list --no-pager | tail -1 | awk '{print $5}') <<'GDB'
bt
info registers rip
quit
GDB
```

观察点：`bt` 栈顶落在 `ctypes`/`string_at` 附近，`rip` 指向极小地址（如 `0x0`）。这一步的目的是让学生明白"AI 说的 `SIGSEGV` 是程序缺陷"是有物理证据的，不是套模板。

**Step 3｜对比三种"死亡方式"**

```bash
# a) 可捕获：自己装 handler（进程不死）
python3 -c "
import signal, ctypes
signal.signal(signal.SIGSEGV, lambda s,f: print('捕获到', s, '但栈已损坏，仅在演示中可信'))
ctypes.string_at(0)
print('如果打印到这句，说明 handler 生效')
"

# b) 不可捕获：SIGKILL
sleep 300 & kill -9 $!

# c) 程序主动 abort：SIGABRT
python3 -c "import os; os.abort()"
```

讨论点：为什么"可捕获"不等于"可修复"（栈已损坏、状态不一致）；为什么 `SIGKILL` 连 handler 都不给机会。

**Step 4｜验证"改环境无用"**

```bash
# 试试常见"偏方"，看是否有效
sudo python3 -m edoctor.ai_doctor --case 7 --heal      # 应输出"跳过自愈"
ls /tmp/euler_doctor_sandbox/                          # 不应产生 tx_case_7.json
export PYTHONMALLOC=debug && sudo python3 -m chaos_lab.run_chaos_case 7 ; echo "exit=$?"
```

观察点：`exit` 仍是 139；沙箱无快照。这证明"工具没有假装修复"。

**数据记录表**

| 观测项 | 数值/描述 |
| :--- | :--- |
| 触发方式 | `ctypes.string_at(0)` |
| eBPF 捕获的信号事件字段 | |
| 内核返回/退出码（Python 视角） | |
| shell 视角退出码 | |
| `mmap_min_addr` | |
| `core_pattern` | |
| 处方动作 | |
| 沙箱是否产生快照 | |

### 7.5 思考题

1. 同一个地址访问失败，`SEGV_MAPERR` 与 `SEGV_ACCERR` 分别代表什么？请各举一个能触发它的 C 代码片段。
2. 为什么内核在投递 `SIGSEGV` 之前要"尽力尝试"（如 `expand_stack`、按需分页）？如果内核一发现页表缺失就杀进程，会有什么后果？
3. 从"能不能自愈"的角度，比较 `SIGSEGV`、`SIGKILL`、`SIGABRT` 三种终止方式。
4. `coredumpctl` 与直接读 `/var/lib/systemd/coredump/` 有什么区别？生产环境为什么常关掉 core dump？

### 7.6 参考答案与评分要点

**参考要点**

1. `SEGV_MAPERR` = 该地址没有映射（没有 VMA），如 `*(int*)0 = 1;` 或 `string_at(0)`；`SEGV_ACCERR` = 有映射但权限不符，如 `mmap(PROT_READ)` 后写，或往只读代码段写。前者是"没这块地"，后者是"有地但不许这么用"。
2. 需要区分"正常的按需分页"与"真正的越界"：栈自动增长（`expand_stack`）、`mmap` 后首次访问（缺页装入）、COW 写时复制，都表现为"页表缺失"，但都是合法行为。若一律杀进程，`malloc` 后首次写就会崩。所以内核先走 `handle_mm_fault()` 尝试修复，失败才 `bad_area()`。
3. `SIGSEGV`：可捕获但栈/堆状态已不可信，修复必须在代码层（ASan、gdb、重编译），系统环境改动无效；`SIGKILL`：不可捕获、不可忽略，只能从"为什么被杀"入手（OOM Killer / 人为 kill），系统层可做的是限制内存而不是"修复程序"；`SIGABRT`：程序自己 `abort()`，通常伴随断言失败或堆损坏，同属代码缺陷。**三者共同点：都不属于"环境失配"，工具必须拒绝自动修改系统。**
4. `coredumpctl` 通过 systemd-coredump 统一管理（压缩、轮转、按 PID/时间检索、可直接 `gdb` 附加），直接读目录要自己处理命名与解压。生产环境常关闭是因为 core 文件可能含敏感内存数据（密码、密钥）、体积巨大（可达数 GB）、且可能触发磁盘打满——这正好呼应实验二/Case 40 的 `ENOSPC`。

**评分要点（100 分）**

| 项 | 分值 | 评分依据 |
| :--- | :---: | :--- |
| 预习 | 10 | 能说出 `SIGSEGV` 的默认处置与退出码换算 |
| 操作 | 40 | 完成 Step 1~4，能拿到 core 并 `bt`；`--heal` 明确跳过 |
| 数据 | 20 | 记录表完整，含 `mmap_min_addr`、`core_pattern` |
| 分析 | 30 | 能论证"为什么不能自愈"，并分清三类终止方式 |

---

## 八、实验五：系统调用追踪机制定量对比（eBPF vs ptrace）

### 8.1 实验目的与关联知识点

**目的**
1. 定量测量"原生执行 / eBPF 追踪 / `strace` 追踪"三者的耗时差异；
2. 从**上下文切换次数**解释 `strace` 为何慢一个数量级；
3. 理解 eBPF 的"内核态过滤 + `perf_buffer` 上报"为什么仍有可观开销。

**关联知识点**：系统调用陷入与返回、进程上下文切换、`ptrace` 机制、eBPF 程序类型与 map、性能评价方法（中位数、预热）。

### 8.2 实验原理

`strace` 基于 `ptrace`：每个被追踪的系统调用都会让 tracee **停下来**，内核唤醒 tracer，tracer 读完参数/返回值后再让 tracee 继续。一次系统调用 ⇒ **至少两次上下文切换**。

```text
tracee:  syscall 入口 → SIGTRAP/stop → [等 tracer]  → syscall 执行 → 出口 stop → [等 tracer] → 继续
tracer:                ← 唤醒，读取 regs   → 放行                ← 唤醒，读取返回值 → 放行
```

2 万次 `stat` ⇒ 约 4 万次 stop/wakeup，每次都是完整的调度往返 + 缓存污染。这就是 `strace` 慢 10 倍以上的物理原因。

eBPF 的做法完全不同：程序**挂在内核 tracepoint 上**（`sys_exit_openat` 等），在内核态判断"返回值是否为负"，只有异常事件才通过 `perf_buffer` 异步送到用户态。用户态进程**从不被停住**。

```text
应用进程:  syscall → 内核执行 → 返回            （全程不被暂停）
内核 eBPF:           tracepoint 触发 → 过滤 → 只上报失败事件 → perf ring buffer
用户态守护:                                              ← 异步 poll 取事件
```

代价：即使"大部分事件被过滤掉"，tracepoint 的挂载本身仍给每次系统调用增加了固定开销（map 查找、上下文读取）。**本实验要求把这个开销测出来，而不是宣称"零开销"**。

### 8.3 实验环境与启动命令

```bash
# 压测脚本（学生自建 bench_stat.py）
cat > bench_stat.py <<'PY'
import os, sys
n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
for _ in range(n):
    os.stat("/etc/os-release")
PY

# 三组对照（建议在同一台空载机器上跑 3 轮，取中位数）
sudo python3 -c "
import json, sys
from edoctor.ebpf_tracer import run_benchmark_vs_strace
print(json.dumps(run_benchmark_vs_strace([sys.executable, 'bench_stat.py', '20000']), ensure_ascii=False, indent=2))
"
```

`run_benchmark_vs_strace()` 内部会先预热 eBPF（避免把一次性的 LLVM 编译时间算进去），再依次跑原生 / eBPF / `strace -f`，输出：

| 字段 | 含义 |
| :--- | :--- |
| `native_ms` | 原生执行耗时 |
| `ebpf_ms` | eBPF 追踪耗时 |
| `strace_ms` | `strace -f` 耗时 |
| `speedup_ratio` | `strace_ms / ebpf_ms`（追踪器之间比） |
| `ebpf_overhead_pct` | `(ebpf - native)/native × 100%`（追踪器相对原生的开销） |

### 8.4 观察指标与操作步骤

**Step 1｜先手工测原生基线，建立"数量级感觉"**

```bash
time python3 bench_stat.py 20000
```

**Step 2｜跑三组对照（3 轮取中位数）**

```bash
for i in 1 2 3; do sudo python3 -c "
import json,sys
from edoctor.ebpf_tracer import run_benchmark_vs_strace
r=run_benchmark_vs_strace([sys.executable,'bench_stat.py','20000'])
print(json.dumps(r, ensure_ascii=False))
"; done
```

**Step 3｜用 `strace -c` 看系统调用分布，验证"2 万次 stat 真的是 2 万次系统调用"**

```bash
strace -c -f python3 bench_stat.py 20000 2>&1 | head -15
```

观察点：`newfstatat` 调用次数 ≈ 20000 + 少量启动开销。**这是"压测脚本有效性"的自证**——如果次数差得远，说明 `python3` 的启动开销淹没了主体。

**Step 4｜填表并与参考数据对比**

本项目三方实测（每格为 3 轮中位数，20,000 次 `stat`）：

| 机器 / 架构 | 原生 | eBPF | `strace -f` | 追踪器间加速比 | eBPF 开销 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| i9-14900HX / x86_64（VMware，队长） | 114.51 ms | 163.16 ms | 2170.71 ms | **13.30×** | +42.5% |
| i7-13900HX / x86_64（VMware，队友 2） | 64.47 ms | 108.75 ms | 1266.61 ms | **11.52×** | +68.68% |
| Apple M4 / AArch64（QEMU+HVF，队友 3） | 32.19 ms | 90.37 ms | 900.27 ms | **9.93×** | +180.7% |

**真机截图为证（可直接投课堂大屏）**：

| 图片 | 内容 | 教学用途 |
| :--- | :--- | :--- |
| [`docs/images/x86_64_04_benchmark.png`](images/x86_64_04_benchmark.png) | 2026-12-08 实拍，x86_64 虚拟机（kernel 6.6.0-159）：裸跑 64.23 ms / eBPF 132.46 ms / `strace -f` 1417.16 ms，加速 **10.7×** | 证明"高系统调用密度下 eBPF 远优于 ptrace"，对应思考题 3 |
| [`docs/images/x86_64_04b_benchmark_light.png`](images/x86_64_04b_benchmark_light.png) | 同一台机器的**轻负载**对照组：1.12×，eBPF 仅增 **11.56%** 开销 | 回答"eBPF 会不会拖慢被测程序"，说明加速比是负载相关量 |

> 两张图放在一起讲效果最好：轻负载时 eBPF 只多花 11.56%，重负载时相对 `strace` 快 10 倍以上。
> 学生自己复现时数字会落在 10.7×~13.3× 区间，**不要拿某一台机器的数值当"标准答案"**。

> **数据必须分机器标注**。三台机器 CPU 主频、虚拟化层、内核配置都不同，把 `13.30×` 当成"项目加速比"是常见错误；正确说法是"在 x86_64 虚拟化环境下，eBPF 追踪比 `strace` 快 11.5~13.3 倍；AArch64 模拟环境下为 9.93 倍"。

**Step 5｜分析 AArch64 为什么更差**

观察点（写进报告）：Apple M4 上跑的是 QEMU 全系统模拟 + HVF 加速，`strace` 的 `ptrace` 往返要穿越模拟层，而 eBPF 的 tracepoint 开销主要由**指令模拟**决定，两者不是同比例放大；因此"加速比缩小"与"开销百分比升高"同时出现——这说明**加速比是环境相关量，不能跨平台直接比较**。

### 8.5 思考题

1. 为什么 eBPF 已经"内核态过滤"了，仍有 +42%~+180% 的开销？请至少列出三个开销来源。
2. 若 `perf_buffer` 满了，eBPF 会丢事件还是阻塞？丢事件对"诊断正确性"有什么影响？如何缓解？
3. 在什么场景下 `strace` 反而比 eBPF 更合适？
4. 为什么压测前必须"预热 eBPF"？如果不预热，会把什么算进耗时？

### 8.6 参考答案与评分要点

**参考要点**

1. 三个来源：① **tracepoint 命中本身**——每次系统调用都要执行 BPF 字节码（读寄存器、查 map、条件判断）；② **map 操作**——`BPF_HASH` 的 lookup/update 是带锁的哈希操作，高频调用下有缓存与锁竞争成本；③ **perf_buffer 上报**——事件拷贝到 ring buffer、唤醒用户态 poll、格式化。另有 ④ **追踪器自身**（Python 侧 `perf_buffer_poll` 的轮询与反序列化）。
2. 默认**丢事件**（`perf_buffer_output` 返回失败），不会阻塞被追踪进程——这是正确取舍：观测不能拖垮业务。丢事件会让"事件序列不完整"，可能导致根因判定偏差（例如致命事件被丢）；缓解：减小上报量（内核态过滤更严）、增大 `page_cnt`、降低采样率、必要时只统计不逐条输出。
3. `strace` 更合适：① 需要**完整、逐条、带参数展开**的调用序列（教学演示、复现某个特定调用）；② 目标进程调用量很小（开销可忽略）；③ 排查"到底调了哪些 syscall"这类**探索性**问题；④ 环境不支持 eBPF（老内核、受限容器）。eBPF 更合适：高频、生产、需要低开销长期挂载的场景。
4. 因为 BCC 首次加载要编译 BPF C 代码（LLVM），耗时可达数百毫秒到数秒。不预热就会把这笔一次性成本算进 `ebpf_ms`，导致加速比严重失真（实测见过把 11× 算成 2× 的情况）。

**评分要点（100 分）**

| 项 | 分值 | 评分依据 |
| :--- | :---: | :--- |
| 预习 | 10 | 能说明 `ptrace` 的两次上下文切换 |
| 操作 | 40 | 3 轮×3 组数据完整；`strace -c` 次数验证通过 |
| 数据 | 20 | 用中位数而非单次；标明机器与架构 |
| 分析 | 30 | 能列出 ≥3 个开销来源；能解释 AArch64 加速比差异；不把加速比当"平台无关常数" |

---

## 九、考核方案

### 9.1 总成绩构成

| 项 | 权重 | 说明 |
| :--- | :---: | :--- |
| 5 次实验报告 | 60% | 每次 12 分，按各实验评分要点折算 |
| 课堂操作考核 | 20% | 现场抽 1 个靶场，8 分钟内完成"定位错误码 + 说明机制 + 决定是否自愈" |
| 综合设计（选做 1 项） | 20% | 见第十一节扩展课题 |

### 9.2 实验报告模板（统一格式）

```markdown
# 实验N：<主题>  姓名/学号/日期

## 1. 环境
uname -a / cat /etc/os-release / python3 -V / 是否 root

## 2. 现象
命令、退出码、关键 stderr（≤10 行）

## 3. 内核证据
eBPF 事件表（syscall / target / errno / 说明是否为噪音）

## 4. 机制分析
画出调用链（从 syscall 到内核函数到返回码），标注教材对应章节

## 5. 处理决策
处方动作 + 为什么（允许 NONE，但必须写理由）+ 影响面 + 可回滚性

## 6. 验证与回滚
修复后退出码、回滚后退出码、系统状态是否复原（三条证据）

## 7. 思考题
逐题作答，答案要引证据，不要复述教材
```

**扣分红线**：报告里出现"重启后正常""大概是权限问题"这类无证据结论，每次扣 5 分；伪造 `ebpf_mode` 为 `BCC_KERNEL_EBPF`（实际是 `FALLBACK_TRACE`）按学术不端处理。

---

## 十、教学实施建议

### 10.1 课时安排（2 学时/实验）

| 时段 | 内容 | 教师动作 |
| :--- | :--- | :--- |
| 0~15 min | 原理串讲（只讲本实验涉及的内核路径） | 板书调用链，强调"错误码从哪来" |
| 15~35 min | 学生用**裸工具**定位（不给 EulerDoctor） | 巡场，只提示方向不给命令 |
| 35~55 min | 用 EulerDoctor 对照，填数据表 | 抽查 2 组数据，纠正"取第一个事件"的错误 |
| 55~75 min | 修复 / 回滚 / 验证 | 强调"先看影响面，再决定是否修" |
| 75~90 min | 思考题讨论 + 总结 | 用 1 个反例收尾（如"软链不等于 ABI 兼容"） |

### 10.2 分组与角色

3 人一组，轮换角色：**操作员**（敲命令）、**记录员**（填表、抄原始输出）、**质疑员**（专门问"你怎么知道是这个原因"）。质疑员的提问质量计入课堂表现分——这是训练"证据意识"最有效的方式。

### 10.3 常见问题与处置

| 现象 | 原因 | 处置 |
| :--- | :--- | :--- |
| `verify_all_cases.sh` 全是 `FALLBACK_TRACE` | 没加 `sudo` / `kernel-devel` 版本不匹配 / 模块名是 `bpfcc` | 重跑 `sudo bash scripts/setup_openeuler.sh`；确认 `uname -r` 与已装 `kernel-devel` 一致 |
| Case 3 复现不出 `-EACCES` | 用 root 直接跑，`CAP_DAC_OVERRIDE` 放行 | 靶场已内置 `seteuid(65534)`；手工验证要用 `sudo -u nobody` |
| Case 4 第二次运行 bind 成功 | 上次的占用进程已退出，pid 文件残留但进程已死 | `sudo bash chaos_lab/reset_lab.sh` 清理 |
| Case 6 绑定 80 成功 | `ip_unprivileged_port_start` 被改成 0，或进程仍带 `CAP_NET_BIND_SERVICE` | `sysctl -w net.ipv4.ip_unprivileged_port_start=1024`；`getcap` 检查 |
| Web 大屏打不开 | 防火墙未放行 8000 | `firewall-cmd --add-port=8000/tcp --permanent && firewall-cmd --reload` |
| 压测数据抖动大 | 机器负载高 / 未预热 / 只跑 1 轮 | 空载、预热、3 轮取中位数 |

### 10.4 与课程思政/工程伦理的结合点

- **最小权限**：Case 6 拒绝自动 `setcap` —— 工具不能替人做"提权"决定。
- **可回滚性**：所有修复写入事务快照，`rollback` 逆序撤销 —— 生产变更的基本纪律。
- **诚实披露**：诊断报告区分"实测证据"与"推断"，`fallback=true` 时明确告知未用云端模型 —— 与 AI 使用披露同一套价值观。

---

## 十一、扩展课题（综合设计，选做）

| 课题 | 要求 | 难度 | 对应能力 |
| :--- | :--- | :---: | :--- |
| A. 新增一条知识库条目 | 在 `knowledge_base.json` 增补一个真实跨发行版故障（含验证方式），并通过 `tests/test_ai_and_probe.py` 契约测试 | ★★☆ | 数据契约、RAG 设计 |
| B. 设计第 8 个靶场 | 自选一种内核故障（如 `EMFILE` 句柄耗尽、`EINTR` 信号打断、`ENOMEM`），要求真实触发、可自动验收、可回滚 | ★★★ | 系统编程、故障注入 |
| C. 扩展探针取证 | 为 `openeuler_probe.py` 增加一类取证（如 `dmesg` OOM 关联、`audit.log` avc 分析） | ★★★ | 可观测性工程 |
| D. 做一次"错误的可观测性"复盘 | 人为构造"噪音抢先"场景，证明旧逻辑会取错目标，并给出修复与回归用例 | ★★★★ | 批判性思维、测试设计 |

**课题 B 的验收标准**（教师可直接复用）：① `verify_all_cases.sh` 增加一行且全绿；② 无 root 单测覆盖其处方生成；③ 报告里说明"为什么这个故障该修 / 不该修"。

---

## 十二、学术诚信与 AI 工具使用规范

本课程**允许**使用 AI 编程助手，但必须遵守三条：

1. **披露**：实验报告中单列一节说明"哪些代码/文案由 AI 生成、哪些是你自己改的"。EulerDoctor 项目本身的 `docs/AI_usage_disclosure.md` 就是范例。
2. **验证**：AI 给出的任何命令、错误码解释，必须在本机跑出证据才算数。**"AI 说是权限问题"不是证据，"`-EACCES` + `ls -l` 显示 `----------` + `id` 显示 `euid=65534`"才是证据。**
3. **不隐瞒失败**：AI 首版方案在真机上失败是常态（本项目的 Case 4 `fork`、Case 5 非阻塞 `connect` 都是这么暴露的）。把"AI 方案失败 → 如何定位 → 如何改"写进报告，比写"一次成功"得分更高。

---

## 附录 A：靶场速查卡（可裁下贴桌面）

**A-1 源码树内（`python3 -m` 形式，备课/调试用）**

```bash
sudo bash chaos_lab/reset_lab.sh                 # 复位全部
sudo python3 -m chaos_lab.run_chaos_case N       # 只跑靶场 N（1~7）
sudo python3 -m edoctor.ai_doctor --case N       # 诊断
sudo python3 -m edoctor.ai_doctor --case N --heal      # 诊断+自愈+重跑
sudo python3 -m edoctor.ai_doctor --case N --rollback  # 回滚
sudo python3 -m edoctor.ai_doctor --cmd "CMD"    # 任意命令诊断
sudo bash chaos_lab/verify_all_cases.sh          # 7/7 全量验收
```

**A-2 已安装 RPM 时（`edoctor` 全局命令，任意目录可用，学生拿到的是这一套）**

```bash
sudo edoctor run "python3 -m chaos_lab.run_chaos_case N" --yes   # 诊断+自愈+复跑（N=1~7）
sudo edoctor run "ls /no_such_dir"                               # 任意命令诊断
sudo edoctor tx                                                  # 事务时光机：看状态、取 tx_id
sudo edoctor rollback <tx_id>                                    # 回滚指定事务（去掉尖括号）
sudo edoctor-web                                                 # Web 大屏 :8000

# 靶场脚本随包安装到 /opt/euler-doctor，复位与验收要用绝对路径
sudo bash /opt/euler-doctor/chaos_lab/reset_lab.sh
sudo bash /opt/euler-doctor/chaos_lab/verify_all_cases.sh
```

> 两个易错点（学生第一天必踩）：
> 1. `edoctor` **没有** `--case`，`--case/--cmd/--heal` 只属于 `python3 -m edoctor.ai_doctor`；
> 2. `reset_lab.sh` 用相对路径，在 `/` 目录下执行会静默跳过、靶场停在"已修复"态，
>    随后诊断显示"退出码 0、无需修复"，看起来像系统失灵。**统一走上面的绝对路径。**

## 附录 B：术语对照

| 术语 | 一句话解释 |
| :--- | :--- |
| SONAME | 共享库的"运行期名字"，写在 ELF `.dynamic` 段里；改名即视为 ABI 断代 |
| `ld.so.cache` | `ldconfig` 生成的库路径索引，`ld.so` 按库名 O(1) 查找 |
| `CAP_DAC_OVERRIDE` | 绕过文件读写权限检查的能力，root 默认持有 → 所以 root 看不到 `-EACCES` |
| `CAP_NET_BIND_SERVICE` | 绑定 <1024 特权端口的能力 |
| `VMA` | 虚拟内存区域，`mm` 结构中描述"哪段地址可读/可写/可执行" |
| `SEGV_MAPERR` | 访问的地址没有对应 VMA（"没这块地"） |
| `perf_buffer` | eBPF 向用户态异步上报事件的环形缓冲区 |
| `tracepoint` | 内核预置的静态探针点，eBPF 可挂载，开销远低于 `ptrace` |
| CQE / ABI | 二进制接口；"能链接上"不等于"语义兼容" |

## 附录 C：与《系统设计与实现文档》的对应关系

> 章号以仓库内 [`docs/DESIGN_DOC.md`](DESIGN_DOC.md) 当前版本为准（共十四章）。
> 备课时建议"实验讲义 + 对应设计章节"成对下发：讲义负责动手，设计文档负责讲清"为什么这么做"。

| 本指导书章节 | 对应设计文档章节 | 衔接要点 |
| :--- | :--- | :--- |
| 实验一 · 动态链接与共享库加载 | **第四章 4.2**（探针点与追踪字段：`openat`/`execve` 的路径解析）、**第五章 5.1**（探针取证矩阵：`ldconfig -p` 定位同族高版本库）、**第七章 7.1**（`SYMLINK_LIB` 原语） | 学生看到 `-ENOENT` 只是现象；"为什么是 SONAME 不兼容"要回到 4.2 的事件字段与 5.1 的探针证据 |
| 实验二 · DAC 权限模型与进程有效身份 | **第五章 5.1**（`id` / `ls -ld` / `getenforce` 取证）、**第六章 6.4**（`NONE` 判定规则）、**第七章 7.1**（`CHMOD_FIX` 原语与受保护路径） | 讲清"能改权限"与"该不该改"是两件事：`/etc/passwd` 一类属于后者 |
| 实验三 · 套接字状态机与端口冲突 | **第四章 4.2**（`bind`/`connect` 的 `sockaddr` 解析）、**第五章 5.1**（`ss -lntp` 探针）、**第七章 7.1**（`KILL_PORT_PID` 与 22 端口保护） | 端口冲突的根因在"谁占着"，不在"绑定失败"本身 |
| 实验四 · 虚拟内存、信号与核心转储 | **第四章 4.2**（`signal:signal_deliver` 探针）、**第六章 6.4**（代码级缺陷一律 `NONE`）、**第七章 7.3**（事务状态机与回滚语义） | `SIGSEGV` 是结果不是原因；"为什么拒绝自愈"是本实验的核心讨论题 |
| 实验五 · 系统调用追踪机制定量对比 | **第四章 4.1**（Tracepoint / kprobe / CO-RE 选型）、**第四章 4.3**（POSIX 管道屏障消除竞态）、**第十章 10.2~10.3**（双架构实测成绩与开销归因） | 加速比为什么随负载变化，答案在 10.3 的开销归因：`ptrace` 线性增长，`tracepoint` 是固定成本 |
| 教师预检清单（3.5） | **第三章 3.3**（降级与容错矩阵） | 环境不满足时系统会降级到 `FALLBACK_TRACE`，先看这张矩阵再排查 |

> 另：本指导书的"评分要点"与设计文档 **第十一章 测试与质量保障** 中的五套无 root 单测一一对应，
> 学生若质疑某条判分标准，可直接指向 `tests/test_ai_and_probe.py` 里对应的用例。

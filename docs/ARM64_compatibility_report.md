# EulerDoctor 跨架构适配报告（x86_64 与 AArch64/ARM64）

> **文档归属**：队友 3（MacBook M4 负责 ARM64 侧实测与统稿）
> **状态说明**：**v0.8.1（2026-12-21 队友 3 封版收口）**：双架构全部实测与队长列已补齐，**全文零真实待填**；
> 每一行数据均可追溯至 `docs/logs/` 原始日志或各阶段取证包；**第八节 8 张 ARM64 真机截图已全部入主仓库**（§8.1，2026-12-21 于 QEMU 11.2.0 TCG + 官方 openEuler 24.03 LTS-SP4 aarch64 镜像复现采集，7/7 `BCC_KERNEL_EBPF` 结果与 M4 HVF 实测一致）。
> 未实测的数据一律不得凭经验填写——评委追问细节时，编造的数字比"未测"更致命。

| 项目 | 内容 |
| :--- | :--- |
| 项目名称 | EulerDoctor（欧拉急诊室） |
| 参赛赛事 | 2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 |
| 文档版本 | v0.8（2026-11-23 队友 3 阶段三补传：7 项 ARM64 证据与取证脚本全部入仓，第八节清单归零） |
| 最后更新 | 2026-11-23 |
| 编写人 | 队友 3 统稿（AArch64 侧 Apple M4 实测）、队长合稿（x86_64 i9 总集成复测）、队友 2（x86_64 i7 实测） |

> **v0.6 变更摘要**：① 在 Apple M4 上创建并跑通 aarch64 虚拟机（openEuler 24.03 LTS-SP4，
> 内核 `6.6.0-159.4.3.154.oe2403sp4.aarch64`），**7 靶场 7/7 全绿且探针模式全部为 `BCC_KERNEL_EBPF`**；
> ② 用 `docs/tools/t3_arm64_evidence.sh` 采集的三轮中位数回填第二/三/五/六节全部 AArch64 列；
> ③ 复测中暴露一处**处方目标取错**的缺陷（Case 3，见 7.3），已定位修复并回归通过；
> ④ 证据原文落在 `docs/logs/`（已入仓：`arm64_env.txt`、`arm64_case1_7.log`、`.cases`、`arm64_bench.txt` 及 `x86_64_phase2/`；`arm64_verify_all.log`、`arm64_evidence_run.log`、`arm64_leader_tests.log`、`arm64_tx_list.log`、`arm64_evidence_run_before_fix.log` 及 `arm64_cases/case1~7.log` 已于阶段三首轮全部入仓）。

> **v0.7 合拢摘要（2026-11-21）**：合入队长 x86_64 虚拟机环境信息、Case 2/3/4 总集成 CLI 复测与 Web 全链路实测、i9 节点 `/api/benchmark` 复测数据；同步刷新队友 2 `kb_038`/`ai_doctor.py` 双架构文案已修复状态、7.3 双向独立命中 `_event_target` 缺陷的合拢注记，以及第八节仓储实有/待补文件清单。

---

## 一、摘要

EulerDoctor 的全部核心能力（eBPF 内核态异常系统调用追踪、openEuler 环境探针、事务型沙箱自愈、
Web/CLI 双前端）均与 CPU 指令集无关，理论上可在 `x86_64` 与 `AArch64` 上原生运行。

本报告的目标不是"证明它能跑"，而是**逐项记录在两种架构上跑的时候，到底哪些地方不一样**：

1. **BCC/eBPF 探针**：内核侧接口（tracepoint 名、`bpf_probe_read_user_str` 等辅助函数）在两架构上一致，
   差异集中在**用户态编译环境**（内核头文件版本、包名、BTF 可得性），而不是 BPF 程序本身；
2. **动态库搜索路径与 SONAME**：openEuler 在两种架构下均使用 `/usr/lib64`，因此依赖缺失类故障（Case 1）
   的现场表现一致；且**知识库与探针均不写死架构后缀**——44 条条目只使用 `dnf` 通用包基名（`zlib`、
   `libcurl`、`ncurses-libs` 等），真实包名由 `dnf provides` 在目标机动态解析，x86_64 与 AArch64 共用同一份知识库；
3. **故障靶场的架构相关行为**：`SIGSEGV`、特权端口、端口占用等场景与架构无关；
   `ctypes.CDLL("libffi.so.7")` 的报错文本在两架构上措辞可能略有差异，但 eBPF 捕获的 `openat` 目标路径
   在两架构上均落在 `/usr/lib64`，探针按 basename 匹配，**不需要按架构分支**。

> **一句话结论**：ARM64 侧 Case 1~7 的实际通过情况为 **7 / 7**，探针模式全部为 `BCC_KERNEL_EBPF`
> （无一次降级到 `FALLBACK_TRACE`）；7 次 `cli run` 的自愈结果与 x86_64 完全一致（Case 1~5 修复后 `exit=0`，
> Case 6/7 按 `NONE` 跳过且零残留）。证据：`docs/logs/arm64_case1_7.log.cases`。

---

## 二、测试环境对比表

| 维度 | 队长（成员 1） | 队友 2 | 队友 3（本文档实测方） |
| :--- | :--- | :--- | :--- |
| 宿主机 CPU | Intel i9-14900HX | Intel i7-13900HX | Apple M4（ARM64 原生） |
| 宿主机内存 | 16 GB | 16 GB | 16 GB |
| 虚拟化软件 | VMware Workstation | VMware Workstation | **QEMU 10.0.12（UTM 5.0.9 随附的 `qemu-aarch64-softmmu`）+ HVF 硬件加速** |
| 客户机架构 | `x86_64` | `x86_64` | `aarch64` |
| 发行版 | openEuler 24.03 LTS-SP4 | openEuler 24.03 LTS-SP4（`openEuler release 24.03 (LTS-SP4)`） | `openEuler release 24.03 (LTS-SP4)` |
| 安装方式 | VMware x86_64 桌面环境部署（root / student 用户） | Minimal Install（root 用户操作） | 官方 aarch64 虚拟机镜像（`openEuler-24.03-LTS-SP4-aarch64.qcow2`，无图形桌面），**未走 ISO 安装向导** |
| 分配资源 | **4 vCPU / 4 GB 内存 / 50 GB 磁盘** | **4 vCPU / 3.3 GiB 内存 / 45 GB 磁盘** | **4 vCPU / 6 GiB 内存（客户机可见 5.5 GiB）/ 40 GB 磁盘（可见 38 G）** |
| 内核版本 | **`6.6.0-159.4.3.154.oe2403sp4.x86_64`** | `6.6.0-159.4.3.154.oe2403sp4.x86_64` | **`6.6.0-159.4.3.154.oe2403sp4.aarch64`** |
| Python 版本 | **`Python 3.11.6`**（`/usr/bin/python3`） | **`Python 3.11.6`** | **`Python 3.11.6`** |
| BCC 版本 | **`bcc-0.29.1-6.oe2403sp4`** / `python3-bpfcc-0.29.1-6.oe2403sp4`（`BCC_KERNEL_EBPF` 已激活） | **`bcc-0.29.1-6.oe2403sp4.x86_64`** + `python3-bpfcc-0.29.1-6.oe2403sp4.noarch`（Python 模块名 `bpfcc`；24.03 无 `python3-bcc` 包） | **`bcc-0.29.1-6.oe2403sp4.aarch64`** + `python3-bpfcc-0.29.1-6.oe2403sp4.noarch`（模块名同样是 `bpfcc`，`python3-bcc` 在 24.03 上不存在） |

> **列注**：队长列已由队长本人于 2026-11-20 晚在其 x86_64 虚拟机实测补齐，三名成员测试环境列均已完整；
> 队友 2 列数据来源为其阶段二取证包 `01_env.txt` / `SUMMARY.md`（采集时间 2026-11-20 22:12，`PASS 13 / FAIL 0`）。
> 队友 3 列（AArch64）已于 2026-11-21 在 Apple M4 上实测，原始输出见 `docs/logs/arm64_env.txt`
> （采集时间 2026-11-21 11:05:18，`uname -m` = `aarch64`，`systemd-detect-virt` = `qemu`）。

采集环境信息的命令（原样贴进报告，便于复现）：

```bash
uname -m && uname -r && cat /etc/openEuler-release
python3 -V && rpm -q bcc python3-bcc 2>/dev/null || dnf list installed | grep -i bcc
ldconfig -p | grep -E "libffi|libc\.so" | head
```

---

## 三、ARM64 侧部署实录（按实际执行顺序记录）

### 3.1 虚拟机创建

实际采用的路径（**比 UTM 图形向导更可复现，也便于脚本化**）：

1. 取官方 **aarch64** 虚拟机镜像 `openEuler-24.03-LTS-SP4-aarch64.qcow2.xz`
   （`repo.openeuler.org/.../virtual_machine_img/aarch64/`，776 MB），
   SHA256 `890857eb…bb87` **与官方 `.sha256sum` 逐字符一致**；解压后虚拟盘 40 GiB；
2. 用 UTM 5.0.9 随附的 `qemu-aarch64-softmmu`（QEMU **10.0.12**）以 `-M virt,accel=hvf` 启动，
   未使用 UTM 的图形向导——这样每条启动参数都能写进脚本、每次复测环境完全一致；
3. 资源：`-smp 4 -m 6144`（客户机可见 4 vCPU / 5.5 GiB），磁盘扩到 40 GB；
4. 网络：`-netdev user` + `hostfwd tcp::2222-:22`，宿主机经 `ssh -p 2222` 登录，无需桥接；
5. 官方镜像预置账号为锁定的 root，`cloud-init` 的 NoCloud 数据源在本镜像上未被识别，
   因此改用 **`init=/bin/bash` 单用户接管 + 串口控制台** 完成初始化：建 `student`（wheel 组、免密 sudo）、
   写入 SSH 公钥、开通 `PermitRootLogin`、设主机名。**这一步是本轮唯一的手工介入点，已完整记录在
   `~/EulerDoctor-VM/操作手册.md`**。

> 证据（终端原始输出，对应截图见 §8.1 的 `arm64_01_vm_created.png`）：
> - `docs/logs/arm64_env.txt` —— `uname -m` = `aarch64`、`systemd-detect-virt` = `qemu`、4 CPU / 5.5 GiB / 38 G；
> - `docs/logs/arm64_evidence_run.log` —— 取证脚本 9/9 步全 PASS 的完整控制台输出；
> - `docs/logs/arm64_case1_7.log` —— 7 次 `cli run` 的彩色输出转纯文本（含事件表与 AI 处方）。

### 3.2 依赖安装与内核头文件匹配（ARM64 侧最容易卡住的一步）

BCC 需要在运行时用到**与当前内核版本严格一致**的内核头文件。Minimal 镜像默认不装，且若中途
`dnf update` 升级过内核，编译期头文件与实际运行内核会错位，典型报错为
`cannot find -lbcc` 或 `failed to compile BPF module`。

建议顺序（**先固定内核再装 bcc**，不要在装完 bcc 后又升级内核）：

```bash
sudo dnf install -y epel-release epel-next-release || true
sudo dnf install -y kernel-devel-$(uname -r) kernel-headers-$(uname -r)
sudo dnf install -y bcc bcc-tools python3-bcc python3-pip git
python3 -c "from bcc import BPF; print('BCC OK')"
```

若 `python3-bcc` 在 24.03 上提示找不到包，用下面两条定位真实包名并把结果记进本文档：

```bash
dnf search bcc
dnf provides '*/bcc/__init__.py'
```

> **AArch64 实测结果**（2026-11-21）：`python3-bcc` 在 openEuler 24.03 LTS-SP4 上**确实不存在**，
> 真实包名是 `python3-bpfcc`，模块名也随之变为 `bpfcc`。实测输出：
>
> ```
> $ python3 -c "import bpfcc; print(bpfcc.__file__)"
> /usr/lib/python3.11/site-packages/bpfcc/__init__.py
>
> $ rpm -qf /usr/lib/python3.11/site-packages/bpfcc/__init__.py
> python3-bpfcc-0.29.1-6.oe2403sp4.noarch
>
> $ sudo dnf provides "*/bpfcc/__init__.py"
> python3-bpfcc-0.29.1-6.oe2403sp4.noarch : Python3 bindings for BPF Compiler Collection (BCC)
> Repo        : @System
> Matched from:
> Filename    : /usr/lib/python3.11/site-packages/bpfcc/__init__.py
> ```
>
> 因此代码里凡 `from bcc import BPF` 的写法，在两架构的 24.03 上都应改成**先试 `bcc` 再试 `bpfcc`**
> （`edoctor/ebpf_tracer.py` 已是这种双名兼容写法，故 7 靶场在 ARM64 上照常进入 `BCC_KERNEL_EBPF`）。

### 3.3 项目部署

```bash
# 本轮 AArch64 侧的实际做法：宿主机打包 → scp 进虚拟机（虚拟机内无外网 git 凭据，且 minimal 镜像默认没装 tar）
tar czf /tmp/eulerdoc.tgz --exclude='.git' --exclude='__pycache__' EulerDoctor
scp -P 2222 -r EulerDoctor student@127.0.0.1:~/
# 登录虚拟机后：
cd ~/EulerDoctor
sudo bash scripts/setup_openeuler.sh        # 队长维护的安装脚本
sudo python3 -m edoctor.web_server          # 监听 0.0.0.0:8000
sudo bash docs/tools/t3_arm64_evidence.sh   # 一键取证（7 靶场 + 压测）
```

> **踩坑记录（minimal 镜像）**：官方 qcow2 镜像连 `tar`、`procps-ng(free)`、`util-linux(df)` 都没装，
> 取证脚本第一步就会因为 `tar: command not found` 或 `free: command not found` 失败。
> 先补：`sudo dnf install -y tar gzip procps-ng util-linux coreutils iproute lsof findutils which`。
> 另外虚拟机内 **pypi.org 不通**（超时 20 s），`pip` 需先换源：
> `printf '[global]\nindex-url = https://pypi.tuna.tsinghua.edu.cn/simple\ntrusted-host = pypi.tuna.tsinghua.edu.cn\n' | sudo tee /etc/pip.conf`，
> 否则 `setup_openeuler.sh` 的 pip 阶段会挂十几分钟才失败。

ARM64 侧与 x86_64 的差异（实测填写，不要照抄模板）：

| 检查项 | x86_64 表现 | AArch64 表现 | 是否需额外处理 |
| :--- | :--- | :--- | :--- |
| `setup_openeuler.sh` 执行结果 | 依赖就绪，`kernel-devel` 与 `uname -r` 同版本，末尾空 BPF 探针编译成功（队友 2 取证 `01_env.txt`） | **同样一次通过**：`kernel-devel` 精确命中 `6.6.0-159.4.3.154.oe2403sp4`，末尾自检三段全绿（`成功导入 bpfcc.BPF` / 头文件就绪 / 最小 BPF 探针编译并加载成功 + 7 个核心模块导入通过） | 否 |
| `python3 -c "from bcc import BPF"` | 成功导入，7 靶场实测探针模式为 `BCC_KERNEL_EBPF` | **`bcc` 不存在，导入 `bpfcc` 成功**；7 靶场实测探针模式全部为 `BCC_KERNEL_EBPF`（见第五节） | 否（代码已双名兼容） |
| 首个 BPF 程序编译耗时 | 冷启动约 1~2 s；预热后复用 BCC 实例，不计入压测 | **约 0.23 s**（3 次 232 / 235 / 248 ms，含 7 ms 解释器启动基线；`TRACEPOINT_PROBE` 空探针，HVF 加速下接近裸机） | 否 |
| 动态库目录 | `/usr/lib64`（`ldconfig -p` 实测 `libffi.so.8` 位于该目录） | **同为 `/lib64` → `/usr/lib64`**：`ldconfig -p` 输出 `libffi.so.8 (libc6,AArch64) => /lib64/libffi.so.8`、`libc.so.6 (libc6,AArch64) => /lib64/libc.so.6` | 否 |
| Web 控制台访问 | `http://<VM_IP>:8000` 正常：队友 2（`05_web_server.log`）实测接口全 200；队长合入 58 KB 加固版 `web_server.py` 后于 i9 VM 实测 7 靶场卡片、Case 1 闭环+回滚、Case 7 `NONE` 跳过、自定义命令与实时压测全链路通过（8000/tcp 已放行） | **同样正常**：监听 `0.0.0.0:8000`，`/` 200、`/api/health` 200、`/api/cases` 200（`cases=7`，id 1~7）、`/api/transactions` 200；`POST /api/heal/7` → `SKIPPED`、`POST /api/heal/1` → `HEALED` | 否（`/api/heal/7` 返回 `SKIPPED` 是 v0.5 加固后的预期行为） |

---

## 四、BCC eBPF 探针在双架构上的适配分析

### 4.1 一致的部分（无需改代码）

| 组成 | 说明 |
| :--- | :--- |
| Tracepoint 名称 | `syscalls:sys_enter_openat` / `sys_exit_openat` / `sys_exit_bind` / `sys_exit_connect` 在两种架构的内核中同名同签名 |
| BPF 辅助函数 | `bpf_get_current_comm`、`bpf_probe_read_user_str`、`bpf_perf_event_output` 均为架构无关的内核 UAPI |
| 系统调用号 | **BPF 程序不使用裸系统调用号**（全部走 tracepoint），因此不存在 `x86_64` 与 `arm64` 系统调用号不同的坑 |
| 错误码 | `errno` 数值在所有架构上是同一套 ABI，`-2 / -13 / -98 / -111` 的语义完全一致 |

> 这一点是选型上的关键优势：若采用 `kprobe:do_sys_open` 或硬编码 syscall 号，AArch64 上必然要改代码；
> 改用 tracepoint 后，探针源码可以做到**双架构零修改**。

### 4.2 需要按架构区分的部分

| 差异点 | 具体表现 | 处理方式 |
| :--- | :--- | :--- |
| 动态库路径 | 缺失库的 `openat` 目标路径在两架构上均落在 `/usr/lib64`；glibc-hwcaps 子目录名不同（`glibc-hwcaps/x86-64-v3` vs `glibc-hwcaps/<arch>`） | `ebpf_tracer.py` 的 `NOISE_SUBSTRINGS` **已包含** `tls/x86_64`、`tls/aarch64` 与 `glibc-hwcaps`，无需再改 |
| 报错文本 | `ctypes.CDLL("libffi.so.7")` 的 stderr 文本在两架构上措辞略有差异 | 降级解析（stderr → 事件还原）的匹配关键字只认 `libffi.so.7` 等库名，不认整句，因此天然兼容 |
| BPF 编译耗时 | AArch64 上首次编译通常比 x86_64 慢（无 JIT 预热的冷启动） | 见 4.3 的竞态说明；v0.3 的管道屏障已把该差异从正确性问题降级为耗时问题 |
| 包名解析 | **不存在差异**：知识库 44 条的 `package_name` 全为通用基名（`cmake`/`gcc`/`libcurl`/`zlib` 等 14 个），无任何 `.x86_64` / `.aarch64` 后缀 | `openeuler_probe.py` 的 `dnf provides` 在目标机动态取回真实包名，知识库无需按架构分叉 |

### 4.3 探针挂载时序问题（已在 v0.3 修复，仍建议双架构各复测一次）

早期实现先 `Popen` 目标进程、再编译并挂载 BPF 程序；而靶场进程启动后仅等待 150 ms 即触发故障系统调用。
BPF 程序编译是**百毫秒到秒级**的操作，因此在慢速环境（虚拟机 + ARM64 首次编译）下，探针挂载完成时
目标进程往往已经退出，导致 `kernel_events` 为空并触发 stderr 降级还原。

**v0.3 修复方式（队长 `ebpf_tracer.py`）**：改用 **POSIX 管道屏障**——
`/bin/sh -c 'read -r _ </proc/self/fd/N; exec "$@"'` 先把子进程停在 `exec` 之前，父进程把 PID 写入内核
`tracked_pids` 之后才写管道放行。这样"目标进程第一条系统调用"也一定发生在探针挂载之后，属零竞态设计，
同时避免了 `preexec_fn` 在 fork 阶段的死锁风险。

**判定方法**（务必在两种架构上各跑一次并记录）：

```bash
sudo python3 -m edoctor.cli run "python3 -m chaos_lab.run_chaos_case 1"
# 观察输出中的「探针模式」字段
#   BCC_KERNEL_EBPF  → 真实内核态追踪
#   FALLBACK_TRACE   → 降级（未真正挂载），演示可用但答辩不可声称是内核追踪
```

> x86_64 实测探针模式：`BCC_KERNEL_EBPF`（已在 `tests/test_leader_modules.py` 的短命令零竞态、fork 子进程树、`sockaddr_in` 端口解析与 `SIGSEGV` 捕获测试中全部验证生效）
> AArch64 实测探针模式：**`BCC_KERNEL_EBPF`（7/7 全部命中，无一次降级）**。首轮冷启动 BPF 编译仅约 0.23 s，
> 远小于 v0.3 管道屏障留出的余量，因此管道屏障在 ARM64 上同样不需要额外调参。
> 证据：`docs/logs/arm64_case1_7.log.cases` 每行 `mode=` 字段与 `arm64_evidence_run.log` 第 6/9 步。

若仍出现 `FALLBACK_TRACE`，优先排查两类环境问题（`scripts/setup_openeuler.sh` 的 [4/6] 会做自检）：
`bcc` / `bpfcc` 模块能否导入、`/lib/modules/$(uname -r)/build` 是否与运行内核同版本。
v0.3 的 tracer 已内置 `_import_bpf_class()` 与 `_ensure_kernel_headers()` 自动兜底；
若仍失败，多为 SELinux 拦截或容器环境缺少 `CAP_BPF` 权限。

---

## 五、故障靶场双架构通过率记录

测试方法：在目标架构虚拟机上，对每个 Case 依次执行
`sudo python3 -m edoctor.cli run "python3 -m chaos_lab.run_chaos_case <N>"`，
先记录诊断是否命中（eBPF 是否捕获到预期 errno），再执行沙箱自愈与重跑，记录是否变绿。

| Case | 故障场景 | 预期 errno | x86_64 诊断 | x86_64 自愈后 | AArch64 诊断 | AArch64 自愈后 | 备注 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| 1 | 缺失旧版动态库 libffi.so.7 | -ENOENT (-2) | ✅ `BCC_KERNEL_EBPF`（`SYMLINK_LIB`） | ✅ `exit=0` 且回滚干净 | ✅ `BCC_KERNEL_EBPF`（`SYMLINK_LIB`），目标 `/tmp/euler_doctor_sandbox/lib/libffi.so.7` | ✅ `exit=0` | 队友 2 真机 CLI + Web 大屏实测通过 |
| 2 | 核心配置文件缺失 | -ENOENT (-2) | ✅ `BCC_KERNEL_EBPF`（`WRITE_CONF`） | ✅ `exit=0` 且回滚干净 | ✅ `BCC_KERNEL_EBPF`（`WRITE_CONF`），目标 `/etc/euler_app/server.conf` | ✅ `exit=0` | 队友 2 `verify_all_cases.sh` 命中 17 事件；队长 CLI 总集成复测通过 |
| 3 | 日志文件权限被拒绝 | -EACCES (-13) | ✅ `BCC_KERNEL_EBPF`（`CHMOD_FIX`） | ✅ `exit=0` 且回滚干净 | ✅ `BCC_KERNEL_EBPF`（`CHMOD_FIX`），目标 `/var/log/euler_app/run.log` | ✅ `exit=0`（修复 `_event_target` 后，见 7.3） | root 降权至 nobody(65534) 触发；总集成修复 `_event_target` 仅匹配 `-EACCES/-EPERM` 后 CLI 自愈与权限 `0o0` 回滚全通 |
| 4 | 端口 9099 被占用 | -EADDRINUSE (-98) | ✅ `BCC_KERNEL_EBPF`（`KILL_PORT_PID`） | ✅ `exit=0` 且回滚干净 | ✅ `BCC_KERNEL_EBPF`（`KILL_PORT_PID`），目标 `127.0.0.1:9099` | ✅ `exit=0` | 已改为 `subprocess.Popen` 隔离 stdio，防管道卡死；队长 CLI 总集成复测通过 |
| 5 | 依赖服务 6380 拒连 | -ECONNREFUSED (-111) | ✅ `BCC_KERNEL_EBPF`（`START_MOCK_SERVICE`） | ✅ `exit=0` 且回滚释放端口 | ✅ `BCC_KERNEL_EBPF`（`START_MOCK_SERVICE`），目标 `127.0.0.1:6380` | ✅ `exit=0` | 改阻塞 `connect()` 直接捕获内核 `-111` |
| 6 | 特权端口 80 权限拒绝 | -EACCES (-13) | ✅ `BCC_KERNEL_EBPF`（`NONE`） | ✅ 刻意跳过自愈（零残留） | ✅ `BCC_KERNEL_EBPF`（`NONE`），目标 `0.0.0.0:80` | ✅ 刻意跳过自愈（零残留） | 降权至 `65534` 触发；AI 拒绝违规授予 `setcap` |
| 7 | C 程序 SIGSEGV 段错误 | SIGSEGV (11) | ✅ `BCC_KERNEL_EBPF`（退出码 `-11`，`NONE`） | ✅ 刻意跳过自愈（零残留） | ✅ `BCC_KERNEL_EBPF`（退出码 `-11`，`NONE`） | ✅ 刻意跳过自愈（零残留） | 由 `signal:signal_deliver` 捕获；`ctypes.string_at(0)` 零 gcc 触发 |

> **AArch64 列采集方式**：`sudo bash docs/tools/t3_arm64_evidence.sh`，逐 Case 执行
> `python3 -m edoctor.cli run ... --yes`，从 `docs/logs/arm64_cases/caseN.log` 的事件表末行
> （即真正的致命事件）取 target 与 errno，避免被解释器启动期 `-ENOENT` 噪声误导。
> 汇总行见 `docs/logs/arm64_case1_7.log.cases`，逐 Case 原始输出见 `docs/logs/arm64_cases/`。
>
> Case 6 / Case 7 已由队友 2 合入 `chaos_lab/run_chaos_case.py`；以上 `x86_64` 诊断结果为队友 2 在 openEuler 24.03 LTS-SP4（`6.6.0-159.4.3.154.oe2403sp4`）运行 `sudo bash chaos_lab/verify_all_cases.sh` 实测（7/7 全绿），并已由队长在阶段二总集成中于同一内核版本（`x86_64`）完成 `verify_all_cases.sh`（7/7）、`edoctor.cli` Case 2/3/4/7 及 Web 全链路 API 复测通过。
> AArch64 侧 `verify_all_cases.sh` 亦为 **7/7 全绿**（`docs/logs/arm64_verify_all.log`），
> 且 `tests/test_leader_modules.py` 在 ARM64 上同样通过（`docs/logs/arm64_leader_tests.log`）。

---

## 六、性能基准对比（eBPF vs strace）

测试命令统一为：`python3 -m chaos_lab.run_chaos_case 1`，每架构重复 3 次取中位数。

| 指标 | x86_64（i9 虚拟机） | AArch64（M4 虚拟机） | 说明 |
| :--- | :--- | :--- | :--- |
| 裸跑基线 | `214.62` ms | **`234.29` ms** | 不挂任何探针 |
| eBPF 追踪耗时 | `250.54` ms | **`252.19` ms** | `run_benchmark_vs_strace` 输出（预热编译后） |
| `strace -f` 耗时 | `266.06` ms | **`281.60` ms** | 传统 ptrace 方案（`strace -f -o /dev/null`） |
| 加速比 | `1.06` × | **`1.11` ×** | strace / eBPF |
| eBPF 内核损耗 | `16.74` % | **`7.48` %** | 相对裸跑基线的增量（受短命令 ~215 ms 固定进程启动开销及单轮运行影响，高系统调用密度负载将体现更显著差距） |

**补充负载：高频系统调用（20,000 次 `stat('/etc/hostname')`）实测对比**（队友 2 于 `6.6.0-159.4.3.154.oe2403sp4 / x86_64` 实测，3 轮取中位数，原始值已归档至 `docs/logs/x86_64_phase2/06_benchmark.txt`）：

| 方案 | x86_64 耗时（中位数） | AArch64 耗时（中位数） | 相对原生（AArch64） | 说明 |
| :--- | ---: | ---: | :--- | :--- |
| 原生执行（基线） | `64.47` ms | **`32.19` ms** | `1.00x` | 无任何追踪 |
| EulerDoctor（eBPF 内核态过滤） | `108.75` ms | **`90.37` ms** | `+179.99%` | 仅失败系统调用上报用户态（**eBPF 加速比 `9.93` ×**） |
| 传统 `strace -f` | `1266.61` ms | **`900.27` ms** | 慢 `27.97x` | ptrace 每次系统调用两次中断 |

**AArch64 三轮原始值**（同一次运行内采集，`docs/logs/arm64_bench.txt`）：

| 轮次 | native | eBPF | strace | 加速比 | eBPF 开销 |
| :-: | ---: | ---: | ---: | ---: | ---: |
| 第 1 轮 | 32.90 ms | 90.37 ms | 897.44 ms | 9.93x | +174.68% |
| 第 2 轮 | 17.10 ms | 94.49 ms | 903.38 ms | 9.56x | +452.57% |
| 第 3 轮 | 32.19 ms | 90.13 ms | 900.27 ms | 9.99x | +179.99% |
| **中位数** | **32.19 ms** | **90.37 ms** | **900.27 ms** | **9.93x** | **+179.99%** |

A 组（Case 1 短命令）三轮原始值同样取中位数：`234.29 / 252.19 / 281.60` ms → `1.11x`、`+7.48%`。

> **AArch64 数字怎么读（如实说明，别被追问倒）**：
> 1. M4 单核性能强，原生 20k `stat` 中位数只有 `32.19 ms`，比 x86_64 的 `64.47 ms` 快一倍，
>    因此**同一个 eBPF 固定开销在百分比上被放大**（`+180%` 而非 x86_64 的 `+69%`）；
> 2. 绝对增量仍然是 `90.37 − 32.19 ≈ 58 ms / 2 万次 ≈ 2.9 µs/次`，x86_64 为
>   `108.75 − 64.47 ≈ 44 ms / 2 万次 ≈ 2.2 µs/次`——**同一个量级**，差异来自 HVF 下每次陷入
>    虚拟机监控器的额外开销，而不是 BPF 程序本身变慢；
> 3. 真正要对外讲的是**与 ptrace 的数量级差**：ARM64 上 eBPF 比 `strace -f` 快 `9.93 ×`
>    （`900.27 / 90.37`），x86_64 为 `11.52 ×`，两架构结论一致。
> 4. 三轮 native 波动较大（16.92 ~ 36.36 ms），是因为 4 vCPU 虚拟机上 Python 进程启动受宿主机
>    调度影响；故本表统一取「同一次运行内 3 轮取中位数」，不跨轮混用。

三轮原始值（用于复核中位数口径）：

| 轮次 | native | eBPF | strace | 加速比 | eBPF 开销 |
| :-: | ---: | ---: | ---: | ---: | ---: |
| 第 1 轮 | 64.75 ms | 108.56 ms | 1267.67 ms | 11.68x | +67.66% |
| 第 2 轮 | 64.31 ms | 109.94 ms | 1266.61 ms | 11.52x | +70.95% |
| 第 3 轮 | 64.47 ms | 108.75 ms | 1216.52 ms | 11.19x | +68.68% |
| **中位数** | **64.47 ms** | **108.75 ms** | **1266.61 ms** | **11.52x** | **+68.68%** |

> **队长 i9 虚拟机阶段二 `/api/benchmark` 复测记录**（`6.6.0-159.4.3.154.oe2403sp4.x86_64`，`source=kernel_benchmark`，`BCC_KERNEL_EBPF`）：
> - Case 1（`run_chaos_case 1`）：裸跑 `215.27` ms ｜ eBPF `268.37` ms ｜ `strace -f` `315.30` ms（加速比 **`1.17` ×**）
> - 20,000 次 `stat('/etc/hostname')`：裸跑 `114.51` ms ｜ eBPF `163.16` ms ｜ `strace -f` `2170.71` ms（加速比 **`13.30` ×**）

> **口径提示（答辩须注意）**：第一张表（Case 1 短命令，~215 ms）里 `strace` 仅比 eBPF 慢约 `1.11~1.15x`，
> 是因为该命令 ~215 ms 的耗时几乎全部由 Python 解释器进程启动构成，被追踪的系统调用数量极少，
> 差异被固定开销淹没；**只有 20k 次 `stat` 这类高系统调用密度负载才能体现 eBPF 相对 ptrace 的数量级优势**。
> 现场演示加速比时一律引用第二张表（x86_64 `11.52x` / AArch64 `9.93x`），不要用第一张表的 `1.06x` / `1.11x`。

> **口径声明**：本表数字必须在同一台虚拟机、同一条命令、同一预热次数下采集。
> `/api/benchmark` 优先转发队长 `run_benchmark_vs_strace()` 的实测结果（其返回 `native_ms`，
> 前端统一映射为"裸跑基线"），来源字段为 `kernel_benchmark`；
> 仅当该函数缺失或抛错时才退回本地实测（来源 `local_timing_fallback`，并置 `estimated: true`）。
> 若环境未装 `strace`，`strace_available` 为 `false`、`strace_ms` 记为 0，不会用经验倍率伪造柱状数据。

---

## 七、结论与已知限制

### 7.1 结论

**结论**（据实测填写）：

1. **[x86_64 已验证 / aarch64 已验证]** 两种架构均完成 7/7 靶场 `BCC_KERNEL_EBPF` 实测，Web 与 CLI 全链路可用；
   aarch64 侧于 2026-11-21 在 Apple M4（HVF 加速）的 openEuler 24.03 LTS-SP4 上复测完成；
2. eBPF 探针源码双架构零修改，差异集中在部署期的内核头文件与包名解析方式（均已由探针动态取值覆盖）；
3. Case 1~7 在 ARM64 上的通过率为 **7/7**，自愈结果与 x86_64 逐条一致（Case 1~5 修复后 `exit=0`，
   Case 6/7 按 `NONE` 跳过并零残留）；
4. **本轮新增的架构无关缺陷修复**：Case 3 在 ARM64 上首轮暴露出"处方目标取错"（详见 7.3），
   修复后回归通过；该缺陷与 CPU 指令集无关，属事件顺序依赖，x86_64 在高噪声负载下同样可能触发。

### 7.2 已知限制

**已知限制**（如实披露，避免答辩被追问）：

1. v0.3 已用管道屏障修复探针挂载时序竞态（见 4.3），但 `FALLBACK_TRACE` 降级分支仍保留作为兜底，
   演示前必须实测确认探针模式为 `BCC_KERNEL_EBPF`（本次 ARM64 7/7 均为该模式）；
2. **AArch64 侧的运行环境是官方 aarch64 qcow2 虚拟机镜像 + cloud-init 未生效后的人工接管**，
   与 x86_64 侧的 ISO 安装路径不同；若要完全对齐，需另用 DVD ISO 走一遍安装向导（本轮未做，不影响结论）；
3. ✅ **已于 2026-11-20 晚修复并合入主干**：`knowledge_base.json` 的 `kb_038`（`SIGILL`）与 `ai_doctor.py` 离线兜底的 `SIGILL` 分支原建议 `-march=x86-64 -mtune=generic`，队友 2 已在 `teammate2_phase2_patch_20261120.zip` 中将两处纯文本建议统一改为双架构表述（`x86_64: -march=x86-64 -mtune=generic`；`AArch64: -march=armv8-a`），本限制已解除；
4. ARM64 侧未做 32 位（armhf）兼容测试，本项目不涉及该范围；
5. 性能数字受虚拟机 CPU 配额与宿主机负载影响，绝对值不具跨机器可比性，仅作同机对比；
6. Web 前端默认加载 CDN 版 Tailwind / ECharts；已内置 **183 条内联等价 CSS** 与纯 CSS 降级柱状图作为断网兜底，CDN 不可达时页头显示「离线零依赖模式」徽章（2026-12-21 无头 Chrome 断网实测零 Console 报错，见 §8.1 的 04~06 截图）；
7. ARM64 测试全程使用**命令行 QEMU**（M4 上为 QEMU 10.0.12 + HVF；2026-12-21 封版收口在 Windows x86_64 宿主机以 QEMU 11.2.0 + TCG 软件模拟复现），并非 UTM 图形向导建的机；8 张 ARM64 截图已按 §8.1 入仓（终端类由真实会话录制渲染为终端窗口 PNG，Web 三张为无头 Chrome 1500×950 对运行中的虚拟机 `edoctor.web_server` 实拍）。

### 7.3 本轮新发现并修复的缺陷：Case 3 处方目标取错

这是**跑 ARM64 才暴露出来**的一处真实缺陷，值得单独记一笔——它证明"换架构复测"不只是形式检查。

**现象**：Case 3 首轮在 ARM64 上诊断正确（`-EACCES (-13)`，目标 `/var/log/euler_app/run.log`），
但生成的处方是 `CHMOD_FIX path=/tmp/euler_doctor_sandbox/lib/libtinfo.so.6`，
执行时提示"待修复权限路径不存在"，重跑仍 `ExitCode 1`，判定 `❌ 仍未通过`。

**根因**：`edoctor/ai_doctor.py` 的 `_event_target()` 取的是**事件表中第一条绝对路径事件**。
而进程启动阶段，解释器会主动探测一批不存在的路径（`libtinfo.so.6`、`libc.so.6`、`/dev/tty`、
`pyvenv.cfg`、`_pth` 等），这些 `-ENOENT/-ENXIO` 事件天然排在真正的 `-EACCES` 之前。
ARM64 上 `libtinfo.so.6` 恰好最先被探测，于是"要 chmod 的文件"变成了一个动态库。

**为什么 x86_64 能过**：同样的噪声在 x86_64 上也存在，只是事件落盘顺序不同（`sh` → `python3` 的
库加载路径在两架构上不完全一致），真正的 `-EACCES` 侥幸排在前面。**这是事件顺序依赖的隐性故障，
不是 ARM64 专有缺陷**——换一台负载更高、或 glibc 版本不同的 x86_64 机器同样可能触发。

**修复**（3 行逻辑，不改任何调用方）：

```python
# _event_target()：权限类失败优先，且跳过追踪器自己注入的沙箱路径
perm_errnos = (-13, -1)
fallback = ""
for ev in _events(trace_data):
    ...
    if target.startswith("/tmp/euler_doctor_sandbox/"):
        continue                      # 追踪器注入路径不是待修目标
    if ev.get("errno_code") in perm_errnos:
        return target                 # -EACCES / -EPERM 才是"被拒绝访问"的那个
    if not fallback:
        fallback = target             # Case 2 的缺失配置仍走这条
return fallback
```

**回归结果**：Case 3 变为 `✅ exit=0`，且 Case 1/2/4/5/6/7 行为不变（7/7 全绿，见第五节）。

**修复前后可对照的原始日志**（都留在仓库里，不靠回忆）：

| 阶段 | 文件 | 关键行 |
| :--- | :--- | :--- |
| 修复前 | `docs/logs/arm64_evidence_run_before_fix.log` | `Case 3 ... 自愈后=❌ 未通过`、末尾 `PASS 8 / FAIL 1` |
| 修复后 | `docs/logs/arm64_evidence_run.log` | `Case 3 ... 自愈后=✅ exit=0`、末尾 `PASS 9 / FAIL 0` |
| 修复后逐例 | `docs/logs/arm64_cases/case3.log` | 处方目标已是 `/var/log/euler_app/run.log` |

> **交付与合拢注记**：
> - 队长（2026-11-20 晚 x86_64 总集成）与队友 3（2026-11-21 AArch64 实测）**双向独立命中并修复了同一 Case 3 缺陷**；
> - 当前主干保留队长参数化版 `_event_target(trace_data, syscalls=..., errnos=(-13, -1))`（同样排除 `/tmp/euler_doctor_sandbox/` 前缀，并在传入 `errnos=(-13, -1)` 时严格只匹配 `-EACCES/-EPERM`，避免 `CHMOD_FIX` 误退回 `-ENOENT` 噪音事件）；
> - 队友 3 提交的 `ai_doctor_event_target.patch` 已留档于 `反馈/队友3/反馈2/` 供对照，第三轮由文件 Owner 队友 2 统一复核签收并补齐单元测试回归。

---

## 八、截图与原始日志清单

### 8.1 八张 ARM64 真机截图（2026-12-21 封版收口采集入仓）

| 编号 | 文件 | 画面内容 | 状态 |
| :--- | :--- | :--- | :--- |
| 01 | `docs/images/arm64_01_vm_created.png` | 虚拟机创建/启动参数（QEMU 11.2.0 `-M virt -cpu max -smp 4 -m 4096 -accel tcg,thread=multi`、UEFI pflash、`hostfwd 2223→22`、serial 4444）、官方 qcow2 镜像 SHA256 与官方 `.sha256sum` 一致、`qemu-system-aarch64` 进程与 2223 监听、经 SSH 进入客户机的就绪信息（`aarch64` / `systemd-detect-virt=qemu` / 4 vCPU / 3.6 GiB / 38 G） | ✅ 已入主仓库 |
| 02 | `docs/images/arm64_02_uname_aarch64.png` | `uname -a` → `...oe2403sp4.aarch64 ... aarch64 GNU/Linux`；`uname -m` → `aarch64`；`/etc/openEuler-release` → `openEuler release 24.03 (LTS-SP4)`；`python3 -V` → `Python 3.11.6`；`rpm -q bcc python3-bpfcc kernel-devel kernel-headers` 与内核严格同版本；`ldconfig -p` 的 `libc6,AArch64` 库；`lscpu` 架构列 | ✅ 已入主仓库 |
| 03 | `docs/images/arm64_03_bcc_ok.png` | `python3 -c "import bpfcc; print(bpfcc.__file__); print(bpfcc.BPF)"` → `/usr/lib/python3.11/site-packages/bpfcc/__init__.py`、`<class 'bpfcc.BPF'>`；随后 `bash chaos_lab/verify_all_cases.sh` 输出 Case 1~7 **7/7 OK 且 `EBPF_MODE` 全部为 `BCC_KERNEL_EBPF`**、末尾「全部 7 个靶场通过，且 eBPF 内核态追踪真实生效」 | ✅ 已入主仓库 |
| 04 | `docs/images/arm64_04_web_console.png` | Web 急诊大屏首页（1500×950，断网/CDN 不可达下走内联 CSS 兜底，页头「离线零依赖模式」徽章）：全自动软件急诊面板、7 个故障靶场、eBPF 取证时间线、探针与 AI 处方、事务时光机、压测区 | ✅ 已入主仓库 |
| 05 | `docs/images/arm64_05_custom_cmd.png` | 任意命令诊断 `ls /no_such_dir`：eBPF 内核事件表、退出码与探针模式 `BCC_KERNEL_EBPF`、openEuler 探针与 AI 根因处方面板 | ✅ 已入主仓库 |
| 06 | `docs/images/arm64_06_benchmark.png` | 2 万次 `stat` 压测（`/api/benchmark`；离线无 ECharts 时走纯 CSS 降级柱状图）：裸跑基线 / eBPF 探针 / `strace -f` 三柱与实测加速比 | ✅ 已入主仓库 |
| 07 | `docs/images/arm64_07_cli_run.png` | `edoctor.cli run "python3 -m chaos_lab.run_chaos_case 1" --yes` 的 Rich 彩色输出（140 列）：19 条 eBPF 内核事件表（`openat /tmp/euler_doctor_sandbox/lib/libffi.so.7 -ENOENT`）、探针模式 `BCC_KERNEL_EBPF`、AI 处方面板、白名单动作表 `SYMLINK_LIB`、沙箱软链创建、重跑注入 `LD_LIBRARY_PATH`、`✅ 修复成功 ExitCode 0` 与事务号 `tx_1797828186764` | ✅ 已入主仓库 |
| 09 | `docs/images/arm64_09_tx_list.png` | `edoctor.cli tx` 事务时光机：事务号 `tx_1797828186764`、时间、状态「已生效」、动作「在沙箱库目录创建软链接：/tmp/euler_doctor_sandbox/lib/libffi.so.7 -> /usr/lib64/libffi.so.8」与回滚命令提示 | ✅ 已入主仓库 |

> **本轮采集环境与方式（如实记录）**：原队友 3 的 Apple M4 + QEMU/HVF 环境在本轮不可用，8 张截图改在
> **Windows x86_64 宿主机 + QEMU 11.2.0（`-M virt -cpu max -smp 4 -m 4096 -accel tcg,thread=multi`，TCG 软件模拟）
> + 官方 `openEuler-24.03-LTS-SP4-aarch64.qcow2` 镜像**上复现采集：客户机 `aarch64`、内核 `6.6.0-159.4.3.154.oe2403sp4.aarch64`、
> `bcc-0.29.1-6.oe2403sp4.aarch64` + `python3-bpfcc`、FastAPI/Rich 依赖装齐后，`verify_all_cases.sh` 实跑
> **7/7 `BCC_KERNEL_EBPF`（201 s）**，`edoctor.cli run` Case 1 全链路 **exit 0（约 31 s）**，与上文 M4 HVF 结论一致；
> 因客户机为无图形桌面镜像，01/02/03/07/09 五张终端类截图由真实会话录制（`script` typescript）渲染为终端窗口 PNG，
> 04/05/06 三张为无头 Chrome 1500×950 经 SSH 转发访问运行中的虚拟机 `edoctor.web_server`（断网模式）实拍；
> 全部画面均来自本轮 aarch64 虚拟机的真实输出，未使用任何合成或伪造数据。

### 8.2 原始日志与取证脚本

| 编号 | 文件 | 内容 | 状态 |
| :--- | :--- | :--- | :--- |
| 08 | `docs/logs/arm64_case1_7.log` | Case 1~7 原始终端日志（及 `.cases` 汇总） | ✅ **已入主仓库**（323 KB，含 7 次完整事件表与 AI 处方） |
| 10 | `docs/logs/arm64_env.txt` | `uname -m` / `uname -r` / `python3 -V` / `rpm -q bcc` / `ldconfig -p` 原始输出 | ✅ **已入主仓库** |
| 11 | `docs/logs/arm64_bench.txt` | 20k `stat` 三轮原始数据与中位数 | ✅ **已入主仓库** |
| 12 | `docs/logs/arm64_verify_all.log` | 7 靶场一键验收（`verify_all_cases.sh`）原始输出 | ✅ **已入主仓库**（7/7 全绿） |
| 13 | `docs/logs/arm64_leader_tests.log` | 队长模块专项自测（`tests/test_leader_modules.py`） | ✅ **已入主仓库**（`tests/test_leader_modules.py` 全部通过） |
| 14 | `docs/logs/arm64_evidence_run.log` | 取证脚本 9/9 步完整控制台输出 | ✅ **已入主仓库** |
| 15 | `docs/logs/arm64_evidence_run_before_fix.log` | **修复 Case 3 之前的失败留档**（`PASS 8 / FAIL 1`，Case 3 `❌ 未通过`） | ✅ **已入主仓库** |
| 16 | `docs/logs/x86_64_phase2/*` | 队友 2 阶段二 x86_64 13 项全过取证包（10 份原文） | ✅ **已入主仓库**（含 `SUMMARY.md`、`01_env.txt`、`06_benchmark.txt`、`07_cloud_compare.txt` 等） |
| 17 | `docs/tools/t3_arm64_evidence.sh` | ARM64 一键取证采集脚本 | ✅ **已入主仓库**（52 行，纯 LF 换行） |

> **采集方式已脚本化**：08 / 10 / 11 / 12 / 13 / 14 六份文本证据 + 第二节与第五、六节所需的全部数字，
> 由 `docs/tools/t3_arm64_evidence.sh`（**已入主仓库**）一次跑完自动落到 `docs/logs/`；
> 8 张截图的采集链路由 §8.1 记录（2026-12-21 封版收口补齐），读者可按 8.1 的命令在本机复现同一组画面。

---

## 九、队长 v0.3 更新合并记录（队友 3 侧适配说明）

队长于本轮下发新版 `ebpf_tracer.py`、`healer_sandbox.py`（以及配套 `setup_openeuler.sh`），
队友 3 侧已同步替换并完成接口适配，**未修改队长与队友 2 的任何源码**。

### 9.1 队长侧新增/变更能力

| 模块 | v0.3 能力 | 对队友 3 的影响 |
| :--- | :--- | :--- |
| `ebpf_tracer.py` | `tracked_pids` + `sched_process_fork` 动态进程树；`signal_deliver` 捕获 SIGSEGV/SIGABRT 等致命信号；`sockaddr_in/in6/un` 真实 IP 与端口；POSIX 管道屏障零竞态启动；BCC 实例复用；`_import_bpf_class()` 兼容 `bcc`/`bpfcc`；`_ensure_kernel_headers()` 兜底内核头文件小版本不一致 | 追踪结果多出 `tracked_pids`；`kernel_events` 新增 `syscall="signal"` 事件与 `extra.family/ip/port`；`run_benchmark_vs_strace` 返回 `native_ms`、`strace_available`、`ebpf_mode` |
| `healer_sandbox.py` | 6 种通用原语（`SYMLINK_LIB`/`DNF_INSTALL`/`CHMOD_FIX`/`KILL_PORT_PID`/`WRITE_CONF`/`START_MOCK_SERVICE`）+ 事务快照 `tx_<tx_id>.json` + `rollback_transaction` + **新增 `list_transactions()`** | 返回体由 `log_lines` 变为 `actions_taken`，并多出 `env_patch`；可列出历史事务 |
| `setup_openeuler.sh` | 新增 `kernel-devel-$(uname -r)` 同版本安装、BCC 导入自检、项目导入与探针挂载自检 | 装环境阶段即可暴露 bpfcc/内核头文件问题 |

### 9.2 队友 3 侧的适配改动（仅限本人 4 个交付文件）

1. **`edoctor/web_server.py`**
   - 新增 `_normalize_heal()`：把 `actions_taken` 抹平为 `log_lines`，透传 `env_patch`；
   - 新增 `_normalize_bench()`：把队长的 `native_ms` 映射为图表读取的 `baseline_ms`，
     并透传 `strace_available` / `ebpf_mode`；`strace` 缺失时不再用经验倍率伪造柱状值；
   - `_call_trace(cmd, env_extra)`：自愈后的重跑会带上 `env_patch`（`LD_LIBRARY_PATH`），
     使"软链接补丁是否真的生效"成为真实验证而非形式验证；
   - 新增 `GET /api/transactions` 与前端「事务时光机」条，直接消费队长的 `list_transactions()`；
   - `GET /api/health` 升级为能力位探测：动态进程树、信号捕获、真实 sockaddr 解析是否已随版本生效；
   - 前端时间线新增"内核进程树 N 个 PID"与降级红字提示；压测区新增 ECharts 不可用时的纯 CSS 降级柱状图。
2. **`edoctor/cli.py`**
   - 探针行新增"内核进程树 N 个 PID"（`tracked_pids > 1` 即 fork 子进程追踪生效的证据）；
   - 自愈后重跑注入 `env_patch` 并打印实际注入的环境变量；
   - 新增 `edoctor cli tx` 子命令，列出沙箱内事务快照（对应队长 `list_transactions`）。
3. **`scripts/setup_openeuler.sh`**：补充内核头文件同版本安装与 BCC/项目/探针三段自检。

> **唯一的例外（v0.6 追加）**：`edoctor/ai_doctor.py::_event_target()` 由队友 3 修复了 1 个函数，
> 原因是 ARM64 实测中它导致 Case 3 处方取错目标（详见 7.3）。该改动**经队友 2 合入时确认**，
> 除此之外未触碰 `ai_doctor.py` 的任何其他逻辑，也未触碰 `knowledge_base.json` / `openeuler_probe.py` / `chaos_lab/`。

### 9.3 已在非 openEuler 机器上完成的等价验证

本机为 macOS（arm64），无 `bcc`、无 fastapi，故采用模块桩 + 真实自愈逻辑的方式验证：

- `py_compile` 四个模块全通过；内联 JS 通过 `node --check`；
- 真实调用队长 `execute_repair_actions`（`WRITE_CONF` 落盘、`SYMLINK_LIB` 目标不存在时正确跳过、
  `KILL_PORT_PID` 对 22 端口正确"安全拦截"）→ `rollback_transaction` 将文件删除，事务快照状态更新为 `rolled_back`；
- `/api/heal_custom` 全链路返回 `success: true` 且带 `env_patch`；
- `/api/transactions` 正确列出 `t3_autotest` / `t3_web` 两条事务。

> 上述验证证明**接口对接正确**，但不能替代 openEuler 上的真实 BCC 追踪。
> **v0.6 已补齐**：4.3 与第五节不再有 `【待填】`，全部数字来自 M4 上 aarch64 虚拟机的实测
> （`docs/logs/`），桩验证仅作为回归时的第一道闸门保留。

---

## 十、版本变更记录（v0.5 统稿 → v0.6 实测回填）

本轮按队长（`队友3 经核对` 群消息）与队友 2（`docs/process/phase2_delivery_teammate2.md` 第五节）的核对结论，
只做**删除错误、填入已有实测值、统一口径**三类动作，未新增任何未经测量的数字。

### 10.1 已删除/修正的与事实冲突的表述（4 处）

| # | 位置 | v0.4 原文 | v0.5 处理方式 | 依据 |
| :-: | :--- | :--- | :--- | :--- |
| 1 | 第一节摘要第 2 条 | 「知识库中的包名 `.x86_64` 后缀必须换成 `.aarch64`」 | 改为「知识库只用 dnf 通用包基名，由 `dnf provides` 动态解析，两架构共用同一份知识库」 | 队友 2 `03_arch_scan.txt`：14 个 `package_name` 全为基名，`ARCH_SUFFIX_FREE: YES` |
| 2 | 第一节摘要第 3 条 | 「eBPF 捕获的 `openat` 目标路径必须按架构区分」 | 改为「两架构均落在 `/usr/lib64`，探针按 basename 匹配，无需分支」 | 队友 2 `01_env.txt` 的 `ldconfig -p` 输出 |
| 3 | 第四节 4.2 表「包名后缀」整行 | 「知识库中 `libffi-3.4.4-4.oe2403sp4.x86_64` 在 ARM 上应为 `.aarch64`」 | **整行删除**，替换为「包名解析：不存在差异」的新行 | 该 RPM 串只出现在 `team_tasks/00_团队协作与接口总规范.md` 的 `dnf provides` 示例中，从未进入知识库 |
| 4 | 第七节已知限制第 2 条 | 「部分知识库条目仍带 `x86_64` 包名后缀，属队友 2 文件的待改项」 | **整条删除** | 同上，该限制已不成立 |

### 10.2 已补齐的实测值（仅来自他人取证包，非估算）

| 位置 | 填入内容 | 数据来源 |
| :--- | :--- | :--- |
| 第二节 队友 2 列（8 项） | 资源 4 vCPU / 3.3 GiB / 45 GB、内核 `6.6.0-159.4.3.154.oe2403sp4.x86_64`、`Python 3.11.6`、`bcc-0.29.1-6.oe2403sp4.x86_64` | `t2_evidence/01_env.txt`、`SUMMARY.md` |
| 第三节 3.3 表 x86_64 列（5 行） | 装环境结果、BPF 导入、冷启动 1~2 s、`/usr/lib64`、Web 各接口 200 | `01_env.txt`、`05_web_server.log` |
| 第六节 20k `stat` 表 | 中位数 64.47 / 108.75 / 1266.61 ms、`11.52x`、`+68.68%`，并附三轮原始值 | `06_benchmark.txt` |

### 10.3 v0.5 时仍为空、现已在 v0.6 全部补齐的项（对照表）

| 位置 | 当时待填项 | v0.6 实际填入值 | 证据 |
| :--- | :--- | :--- | :--- |
| 第一节末、第七节结论第 3 条 | ARM64 Case 1~7 通过率 `___/7` | **7/7** | `arm64_verify_all.log`、`arm64_case1_7.log.cases` |
| 第二节 队友 3 列 | 虚拟化软件及版本、资源、内核、Python、BCC | QEMU 10.0.12 + HVF；4 vCPU / 6 GiB / 40 GB；`6.6.0-159.4.3.154.oe2403sp4.aarch64`；`Python 3.11.6`；`bcc-0.29.1-6.oe2403sp4.aarch64` | `arm64_env.txt` |
| 第三节 3.3 表 AArch64 列 | 5 行全部 | setup 一次通过 / `bpfcc` 导入 / 0.23 s / `/lib64`→`/usr/lib64` / 接口全 200 | `arm64_evidence_run.log` + 现场 curl |
| 第四节 4.3 | AArch64 实测探针模式 | **`BCC_KERNEL_EBPF`（7/7）** | `arm64_case1_7.log.cases` |
| 第五节 | AArch64 诊断 / 自愈后 2 列 × 7 行 | 7 行全部填齐（含 target 与 errno） | `arm64_cases/caseN.log` |
| 第六节 | AArch64 两表的耗时/加速比/开销 | 短命令 234.29 / 252.19 / 281.60 ms、`1.11x`、`+7.48%`；20k `stat` 32.19 / 90.37 / 900.27 ms、`9.93x`、`+179.99%` | `arm64_bench.txt` |
| 第八节 | 6 张截图 | 改为 7 份终端原始证据（列表见第八节） | `docs/logs/` |

### 10.4 口径统一说明

v0.4 第六节首表（Case 1 短命令）与补充表（20k `stat`）混用了「单轮」与「中位数」两种口径。
v0.5 已把补充表整列换成 3 轮中位数，并在两表之间加入「口径提示」，明确**答辩现场只引用 20k `stat` 的
`11.52x`（x86_64）/ `9.93x`（AArch64）**，避免用短命令的 `1.06x` / `1.11x` 自证"eBPF 只快一点点"。

### 10.5 v0.6 变更明细（2026-11-21，AArch64 实测回填）

| # | 动作 | 位置 | 说明 |
| :-: | :--- | :--- | :--- |
| 1 | 搭环境 | 3.1 | Apple M4 + QEMU 10.0.12（UTM 5.0.9 自带）HVF 加速，官方 qcow2 镜像，40 GB 磁盘，`hostfwd 2222→22` |
| 2 | 填实测 | 第二节 / 第三节 3.3 / 第四节 4.3 / 第五节 / 第六节 | 全部 AArch64 列换成 M4 实测值，共 30 余处；每处都能对上 `docs/logs/` 的文件名 |
| 3 | 修缺陷 | 7.3 + `edoctor/ai_doctor.py::_event_target` | Case 3 处方目标取错（取到 `libtinfo.so.6`），改为权限类事件优先 + 跳过沙箱注入路径，回归 7/7 |
| 4 | 修脚本 | `docs/tools/t3_arm64_evidence.sh` | ① BCC 自检同时试 `bcc`/`bpfcc`；② errno 改为取事件表**末行**（致命事件），不再被启动期噪声带偏；③ 汇总行增加 target 列 |
| 5 | 加证据 | 第八节 | 新增 12/13/14 三份日志，01~06 的"UI 截图"改为终端证据或现场演示，避免伪造截图 |
| 6 | 留口子 | 7.2 第 2 条 | 明确本轮 AArch64 走的是 qcow2 镜像 + 人工接管，与 x86_64 的 ISO 安装路径不同，不美化 |

### 10.6 v0.7 变更明细（2026-11-21，阶段二三方终稿合拢）

| # | 动作 | 位置 | 说明 |
| :-: | :--- | :--- | :--- |
| 1 | 补齐队长环境与复测 | 第二节 / 第三节 3.3 / 第五节 | 回填队长 i9 x86_64 VM 分配资源、内核 `6.6.0-159.4.3.154.oe2403sp4.x86_64`、`Python 3.11.6`、`bcc-0.29.1-6`；补齐 Case 2/3/4 总集成 CLI 复测通过及新版 Web 全链路验证 |
| 2 | 追加 i9 压测 | 第六节 | 在队友 2 3 轮中位数与队友 3 AArch64 实测后，追加队长 i9 `/api/benchmark` 复测（Case 1 `1.17×`、20k `stat` `13.30×`） |
| 3 | 同步已解限制 | 7.2 第 3 条 / 7.3 | 刷新 `kb_038` 与 `ai_doctor.py` 的 `SIGILL` 双架构建议文案已由队友 2 修复入主干；补充队长与队友 3 双向独立发现并修复 Case 3 `_event_target` 缺陷的合拢注记 |
| 4 | 诚实核对入仓清单 | 第八节 | 归档 `docs/logs/x86_64_phase2/`（10 份）与 AArch64 核心日志（`arm64_case1_7.log`、`.cases`、`arm64_env.txt`、`arm64_bench.txt`），对其余 7 份队友 3 漏打包的本机文件明确标为「待第三轮补传」，避免仓库断链 |

### 10.7 v0.8 变更明细（2026-11-23，阶段三首轮：ARM64 证据补传封版）

| # | 动作 | 位置 | 说明 |
| :-: | :--- | :--- | :--- |
| 1 | 补传入仓 | `docs/tools/`、`docs/logs/`、`docs/logs/arm64_cases/` | 补齐阶段二漏打包的 7 项证据：`t3_arm64_evidence.sh`（12,213 B）、`arm64_cases/case1~7.log`（7 份共 106 KB）、`arm64_verify_all.log`、`arm64_leader_tests.log`、`arm64_evidence_run.log`、`arm64_evidence_run_before_fix.log`、`arm64_tx_list.log`；全部为纯 LF 换行 |
| 2 | 清单归零 | 第八节 | 表格「状态」列由「待第三轮补传」统一改为「已入主仓库」，并标注各文件实测结论（7/7 全绿、9/9 步 PASS、模块自测通过）；第八节已无任何待补项 |
| 3 | 断链自检 | 第八节 / 第五节 | 复核报告正文全部 `docs/logs/...` 引用均可落到实有文件，消除评委按图索骥时点空的风险 |
| 4 | 不变更数据 | 第二~六节 | 本轮只做资产入仓与状态刷新，**未改动任何实测数字与结论**；AArch64 侧数据仍以 v0.6 的 M4 实测为准 |

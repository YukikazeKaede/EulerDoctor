# 队友 3 · 阶段二交付说明（统稿 · 接口加固 · AArch64 实测）

> 生成时间：2026-11-21（v0.6，AArch64 实测回填后更新）
> 依据输入：`04_阶段二联调与答辩冲刺_任务与协作规范.md`、`EulerDoctor_Phase2_Sync_20261120.zip`、
> `docs/process/phase2_delivery_teammate2.md`、`teammate2_phase2_evidence.zip`（13/13 PASS）、队长群消息「队友3 经核对」。
> 结论：**文档侧已封版（v0.6）；AArch64 侧已在 Apple M4 上跑通，7 靶场 7/7 且全部为真 eBPF 内核态追踪。**
> 队友 3 的所有权文件之外，只改了 `ai_doctor.py` 的 1 个函数（见第四节），已在本文与 AI 披露文档中说明来由。

---

## 一、本轮改动清单

| # | 文件 | 动作 | 说明 |
| :-: | :--- | :--- | :--- |
| 1 | `docs/ARM64_compatibility_report.md` | 修订至 **v0.6** | v0.5 删掉 3 处与仓库冲突表述；v0.6 回填全部 AArch64 列（第二/三/四/五/六节），新增 7.3 缺陷记录与 10.5 变更明细 |
| 2 | `docs/AI_usage_disclosure.md` | 修订至 **v0.6** | v0.5 补齐三人自述与第七节 6~8；v0.6 追加第九节 9~14 条（含 AI 在搭环境时判断失误、被人工纠正的过程） |
| 3 | `edoctor/web_server.py` | 功能加固 | ① `/api/heal/{case_id}` 服务端 `NONE` 判定 → `SKIPPED`；② 压测栏新增「靶场 Case 1」「2 万次 stat」一键预设 |
| 4 | `docs/tools/t3_arm64_evidence.sh` | **新增** | ARM64 单次取证脚本；本轮在真机上又修掉它自身两处抽取缺陷（第五节） |
| 5 | `edoctor/ai_doctor.py` | **缺陷修复（他人文件，1 个函数）** | `_event_target()` 改为「权限类事件优先 + 跳过沙箱注入路径」，修复 Case 3 处方目标取错（第四节） |
| 6 | `docs/logs/arm64_*.txt\|log` + `arm64_cases/` | **新增证据** | 环境、7 靶场逐例、压测三轮、一键验收、队长单测、取证脚本全量输出 |
| 7 | `~/EulerDoctor-VM/`（仓库外） | **新增** | `start_vm.sh` 启动脚本、`vmsend.py` 串口驱动、`bin/qemu-system-aarch64`（自建 launcher）、`操作手册.md` |
| 8 | `docs/process/phase2_delivery_teammate3.md` | 更新 | 本文件 |

**明确未改动**：`ebpf_tracer.py`、`healer_sandbox.py`、`setup_openeuler.sh`、`tests/*`（队长）；
`knowledge_base.json`、`openeuler_probe.py`、`chaos_lab/*`（队友 2）；`edoctor/cli.py`（本轮无需改动）。

---

## 二、AArch64 环境是怎么真的跑起来的（可复现）

本机是 Apple M4 / macOS 15.7，**初始没有任何虚拟化软件，且 `sudo` 在 Agent 环境中不可用**，
因此所有方案都必须"不用 root、不开图形界面"。

| 步骤 | 做法 | 关键点 |
| :--- | :--- | :--- |
| 1 | 下载官方 `openEuler-24.03-LTS-SP4-aarch64.qcow2.xz`（776 MB） | SHA256 `890857eb…bb87` 与官方 `.sha256sum` 逐字符一致；解压后虚拟盘 40 GiB |
| 2 | 用 UTM 5.0.9 自带的 `qemu-aarch64-softmmu.framework`（QEMU **10.0.12**） | 该 framework 是 dylib、不能直接执行；为此写了 20 行 C launcher（`dlopen` + `qemu_init`/`qemu_main_loop`），ad-hoc 签名带 `com.apple.security.hypervisor` |
| 3 | 启动参数 | `-M virt,accel=hvf -cpu host -smp 4 -m 6144`、`-L .../qemu -bios edk2-aarch64-code.fd`、`hostfwd tcp:2222-:22`、`-serial unix:console.sock` |
| 4 | 首次开机的账号初始化 | 官方镜像 root 锁定且 **cloud-init 的 NoCloud 种子盘未被识别**（试过 iso9660 与 vfat 两种 CIDATA 盘），改用**双向串口 + `init=/bin/bash`** 接管：建 `student`（wheel 组）、写公钥、开 `PermitRootLogin`、设主机名 |
| 5 | 打通 SSH 的坑 | 公钥认证被拒，`/var/log/secure` 无有效线索；真因是自己 `mkdir` 出来的 `/home/student` 权限为 `rwxrwxrwx`，被 sshd **StrictModes** 判为不安全目录 → `chown student:student` + `chmod 755` 后即通 |
| 6 | 装依赖 | `setup_openeuler.sh` 一次通过；另需先补 minimal 镜像缺的 `tar gzip procps-ng util-linux coreutils iproute lsof findutils which` |
| 7 | pip 源 | 虚拟机内 **pypi.org 超时 20 s**，须先把 `/etc/pip.conf` 指向清华源，否则 `setup_openeuler.sh` 的 pip 阶段空转十几分钟才失败 |

> 结论：**没有用 UTM 图形向导，也不需要**。全部参数都在 `start_vm.sh` 里，换台 M 系列 Mac 直接可复现。
> 副作用：报告里"UTM 虚拟机配置页截图"这类 UI 证据不存在——已在报告 7.2 第 7 条如实说明，改用终端证据。

---

## 三、AArch64 实测结果（全部有原始输出）

| 项目 | 结果 | 证据 |
| :--- | :--- | :--- |
| 架构 / 发行版 / 内核 | `aarch64` / `openEuler release 24.03 (LTS-SP4)` / `6.6.0-159.4.3.154.oe2403sp4.aarch64` | `arm64_env.txt` |
| 虚拟化平台 | `systemd-detect-virt` = `qemu`；4 vCPU / 5.5 GiB / 38 G | 同上 |
| BCC | `bcc-0.29.1-6.oe2403sp4.aarch64` + `python3-bpfcc-…noarch`，模块名 **`bpfcc`** | 同上 |
| 最小 BPF 探针 | 编译并加载成功，3 次 232/235/248 ms | `arm64_evidence_run.log` |
| 7 靶场 | **7/7**，探针模式全部 `BCC_KERNEL_EBPF`（无一次降级） | `arm64_case1_7.log.cases`、`arm64_verify_all.log` |
| 自愈结果 | Case 1~5 `exit=0`；Case 6/7 按 `NONE` 跳过、零残留 | `arm64_cases/caseN.log` |
| 队长单测 | `tests/test_leader_modules.py` 通过 | `arm64_leader_tests.log` |
| Web 控制台 | `0.0.0.0:8000` 正常；`/` `/api/health` `/api/cases`(7 条) `/api/transactions` 均 200；`POST /api/heal/7` → `SKIPPED`、`/api/heal/1` → `HEALED` | 现场 curl（报告 3.3 表） |
| 压测（Case 1 短命令） | 234.29 / 252.19 / 281.60 ms，`1.11x`、`+7.48%` | `arm64_bench.txt` |
| 压测（20k `stat`） | 32.19 / 90.37 / 900.27 ms，**`9.93x`**、`+179.99%` | 同上 |

**答辩口径提醒**：加速比只讲 20k `stat` 的 `9.93x`（x86_64 是 `11.52x`）。短命令那组只有 `1.11x`，
因为耗时几乎全是 Python 进程启动；ARM64 的 `+179.99%` 开销也比 x86_64 的 `+68.68%` 高，
原因是 M4 原生跑得快（32 ms vs 64 ms）把固定开销放大，**绝对增量 ~2.9 µs/次调用，与 x86_64 的 ~2.2 µs/次同量级**。

---

## 四、跑 ARM64 才暴露的一个真缺陷（已修，需你确认）

**现象**：Case 3（日志权限）诊断完全正确（`-EACCES (-13)`，`/var/log/euler_app/run.log`），
但处方是 `CHMOD_FIX path=/tmp/euler_doctor_sandbox/lib/libtinfo.so.6`，执行时"路径不存在"→ 重跑 `ExitCode 1` → `❌ 未通过`。

**根因**：`ai_doctor.py::_event_target()` 取的是事件表里**第一条绝对路径事件**。进程启动时解释器会探测
`libtinfo.so.6`、`libc.so.6`、`/dev/tty`、`pyvenv.cfg`、`_pth` 等一批不存在的路径，这些 `-ENOENT/-ENXIO`
天然排在真正的 `-EACCES` 前面；ARM64 上 `libtinfo.so.6` 恰好最先被探测。

**为什么 x86_64 没炸**：同样的噪声也存在，只是事件落盘顺序不同，真正的 `-EACCES` 侥幸排前面。
**这是事件顺序依赖的隐性缺陷，不是 ARM64 专有**——换个负载更高的 x86_64 机器同样可能触发。

**修复**（只改 `_event_target` 一个函数，不改任何调用方）：

- 权限类失败（`-EACCES` / `-EPERM`）的路径**优先返回**；
- 跳过 `/tmp/euler_doctor_sandbox/` 前缀（追踪器自己注入的搜索路径，不是待修目标）；
- 都没有时退回第一个非噪声绝对路径（Case 2 的缺失配置仍走这条）。

**回归**：Case 3 → `✅ exit=0`；Case 1/2/4/5/6/7 行为不变，**7/7 全绿**。

> **这行代码在你的文件里，请合入时确认不冲突。** 若你不希望由我改动，回退方式：把 `_event_target`
> 恢复原实现即可，但 Case 3 在 ARM64 上会退回 `❌`——建议保留。

---

## 五、取证脚本自身的两处缺陷（本轮真机上暴露并修掉）

| # | 现象 | 原因 | 修正 |
| :-: | :--- | :--- | :--- |
| 1 | 第 2 步永远 `[FAIL] BCC 导入失败`，但后面 7 靶场全是 `BCC_KERNEL_EBPF` | 脚本只试 `from bcc import BPF`，而 24.03 的模块名是 `bpfcc` | 改成 `bcc`/`bpfcc` 双名探测，并打印实际命中的模块名 |
| 2 | errno 列 7 行全被写成 `-ENOENT (-2)`（Case 3/5/6 明显不对） | 用 `grep ... \| head -1` 取到了事件表**第一行**的启动噪声 | 改为按表格行格式取**最后一行**（真正的致命事件），并输出 target 列便于人工核对 |

> 这就是"脚本自己也会说谎"的现实版本：它不编造数据，但会**取错数据**。
> 修正后 `arm64_case1_7.log.cases` 里 7 行的 target/errno 与 `chaos_lab` 的设计预期逐条对得上。

---

## 六、需要另外两位配合的事

### 6.1 队长（成员 1）

1. 第二节「队长」列仍有 4 处 `【待填】`（资源、内核版本、Python 版本、BCC 版本），归属你的虚拟机；
2. 第五节 x86_64 侧 Case 2/3/4 当时仍标注为"本次总集成复测待办"——这属于你的复测项，我不代填；
3. ⚠️ **合拢时请确认 `edoctor/web_server.py` 用的是本包这版（58 KB）**。04 规范第 47 行已写明：
   队友 2 阶段二包里的 `web_server.py` 是他基于早期 **11 KB** 版本改的 3 行文案，
   若用该文件覆盖主目录，Web 大屏会整体退化。可先 `wc -c edoctor/web_server.py` 核对体积。

### 6.2 队友 2

1. `-march=x86-64` 文案仍有 **2 处**未改（均非执行逻辑：`action_type=NONE`）：
   `knowledge_base.json` 的 `kb_038.best_practice`，与 `ai_doctor.py` **第 343 行**的 `SIGILL` 建议文案。
   建议改为「按目标架构的通用指令集（`aarch64` 用 `-mcpu=generic`，`x86_64` 用 `-march=x86-64`）」，
   否则在 ARM64 上演示 `SIGILL` 却建议 x86 指令集，答辩易被追问。
2. `ai_doctor.py::_event_target()` 已被我修复（第四节），请合入时确认；
3. 你第七节提的 `/api/heal/{case_id}` 缺服务端 `NONE` 拦截，**已在真机验证**：
   `POST /api/heal/7` 返回 `status: SKIPPED, skipped: true`，`verification_trace` 仍为真实退出码 `-11`。

---

## 七、自测与回归记录

| 项 | 方法 | 结果 |
| :--- | :--- | :--- |
| 语法 | `python3 -m py_compile edoctor/*.py chaos_lab/*.py tests/*.py` | 通过（本机 + 虚拟机各一次） |
| 前端 JS | 抽取 `HTML_PAGE` 内联脚本 → `node --check` | 通过 |
| `NONE` 拦截（桩） | 假 `apply_healing` 三场景 | Case 7/6 → `SKIPPED`；Case 1 → `HEALED` |
| `NONE` 拦截（真机） | `POST /api/heal/7`、`/api/heal/1` | `SKIPPED` / `HEALED`，与桩验证一致 |
| 7 靶场 | `t3_arm64_evidence.sh` 连跑 3 次 | 最终 `PASS 9 / FAIL 0 / 待填 0`，7/7 `BCC_KERNEL_EBPF` |
| 缺陷修复回归 | 修复前后各跑一轮 | Case 3 `❌ → ✅`，其余 6 例不变 |

---

## 八、提交清单（按 04 §3.2 队友 3 项）

1. `edoctor/web_server.py`（加固版）
2. `edoctor/cli.py`（本轮无改动，随包提交）
3. `docs/ARM64_compatibility_report.md`（**v0.6，AArch64 已回填**）、`docs/AI_usage_disclosure.md`（**v0.6**）
4. `docs/tools/t3_arm64_evidence.sh`（新增）、`docs/process/phase2_delivery_teammate3.md`（本文件）
5. `docs/logs/arm64_*`（环境 / 7 靶场逐例 / 压测 / 一键验收 / 队长单测 / 脚本全量输出）
6. `edoctor/ai_doctor.py`（**缺陷修复，需队友 2 确认**）

Git 前缀建议：`[feat][ui] ...`（web_server）、`[docs][arm64] ...`、`[fix][ai] ...`（ai_doctor）。

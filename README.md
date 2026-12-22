# EulerDoctor（欧拉急诊室）

> **给 openEuler 装一套「内核级 CT + AI 主治医师 + 可回滚手术台」**：用 eBPF 在内核态抓取失败的系统调用与致命信号，用 AI 定位根因，再在事务沙箱里做**可一键撤销**的修复。

**2026 全国大学生计算机系统能力大赛 · 操作系统设计赛（OS 应用开发赛道）参赛作品**
上海应用技术大学 · EulerDoctor 团队

| 项目属性 | 说明 |
| :--- | :--- |
| 支持系统 | openEuler 24.03 LTS / LTS-SP4（内核 `6.6.0-159.4.3.154.oe2403sp4`） |
| 支持架构 | **x86_64 与 AArch64（ARM64）双架构原生适配**，探针源码零修改 |
| 技术栈 | Python 3.9+ / BCC-eBPF / FastAPI / Rich / DeepSeek API |
| 代码许可 | MulanPSL-2.0（见 [`LICENSE`](LICENSE)） |
| 文档许可 | CC-BY-SA 4.0 |
| 交付形态 | 源码脚本一键部署 + openEuler 原生 RPM 包 |

---

## 一、 为什么要做它：三类真实痛点

运维与开发在 openEuler 上排障时，长期被三件事反复消耗：

1. **看得见现象，看不见内核。** 应用只留一句 `ImportError` 或 `Segmentation fault`，真正的现场是 `openat()` 返回 `-ENOENT`、`bind()` 返回 `-EADDRINUSE`、`signal_deliver` 投递 `SIGSEGV` —— 这些都在内核态，传统日志抓不到。
2. **抓得住现场，猜不准病因。** 人工 `strace` 输出动辄上万行，且 `ptrace` 会让目标进程慢一个数量级，线上根本不敢开。
3. **修得了当下，收不回后果。** 缺库就 `ln -s` 进 `/usr/lib64`、权限不够就 `chmod 777`、端口冲突就 `kill -9` —— 故障排掉了，系统也被改脏了，出问题无法回退。

EulerDoctor 把这三件事串成一条闭环：**内核取证 → 环境取证 → AI 根因 → 事务沙箱修复 → 自动重跑验证 → 一键回滚**。

### 与常见方案的差异

| 维度 | 传统 `strace` / `ldd` 手工排查 | 监控大屏类工具 | EulerDoctor |
| :--- | :--- | :--- | :--- |
| 追踪机制 | `ptrace` 每次系统调用两次上下文切换 | 多指标采集，无系统调用语义 | **eBPF Tracepoint 内核态过滤，仅上报失败事件** |
| 20k `stat` 耗时 | 1266.61 ms（x86_64） | — | **108.75 ms，加速 11.52×** |
| 是否改系统 | 需要人工 `ln -s` / `chmod` 改真实系统目录 | 不改也不修 | **只在 `/tmp/euler_doctor_sandbox` 事务沙箱内改，可回滚** |
| 诊断能力 | 无根因，靠人读 | 只报"挂了" | **44 条跨发行版 RAG + DeepSeek 双引擎，输出结构化处方** |
| 安全边界 | 无 | 无 | **6 原语白名单 + `NONE` 强制拦截，代码缺陷绝不自动"修"** |

---

## 二、 核心创新点

| # | 创新点 | 落点 | 价值 |
| :-: | :--- | :--- | :--- |
| 1 | **POSIX 管道屏障零竞态启动** | `ebpf_tracer.py` | 解决短命令"探针没挂上进程就退了"的经典竞态：先挂探针、再以 `/bin/sh` 同步管道拉起目标进程，保证 `execve` 起手式即被捕获 |
| 2 | **动态进程树纳管** | `sched:sched_process_fork` | `sh -c`、启动脚本拉起的子/孙进程自动纳入追踪集合，不再漏掉真正的故障进程 |
| 3 | **真实网络四元组解析** | `sock_req_t` + `ipv4_addr_t` | 在 `bind`/`connect` 退出点还原 `AF_INET` 的 IP:Port、`AF_INET6` 端口、`AF_UNIX` 路径，把 `-EADDRINUSE` 定位到"是哪个端口被谁占了" |
| 4 | **致命信号内核态捕获** | `signal:signal_deliver` | 直接抓到 `SIGSEGV/SIGILL/SIGABRT/SIGBUS/SIGFPE` 现场，而非事后从退出码倒推 |
| 5 | **事务时光机** | `healer_sandbox.py` | 每个修复动作先落 `tx_<id>.json` 快照，支持逐动作逆序回滚；`LD_LIBRARY_PATH` 沙箱隔离注入重跑，保证"验证的是补丁不是环境残留" |
| 6 | **`NONE` 强制拦截（防 AI 幻觉毁系统）** | `ai_doctor.py` + `web_server.py` + `cli.py` | 大模型输出必须过 `_sanitize_actions()` 白名单二次清洗；对代码级缺陷（如空指针 `SIGSEGV`）强制返回 `NONE`，**服务端与 CLI 双重兜底拒绝执行**，绝不自动改系统 |

> 补充工程亮点：**Web 大屏断网可用**。评委内网或拔网线时，Tailwind/ECharts CDN 均不可达，页面自动切换到内联等价 CSS 与纯 CSS 压测柱状图，排版与图表零降级（页头会亮出「🔌 离线零依赖模式」徽章）。

---

## 三、 全链路架构

四层解耦 + 四大标准 JSON 契约，任一层缺失均可降级而不瘫：

```mermaid
flowchart TD
    Target["待诊断目标进程 / Chaos Lab 7 大靶场"]

    subgraph Kernel["1. 内核态 eBPF 零侵入取证层 (ebpf_tracer.py)"]
        Pipe["POSIX 管道屏障 (/bin/sh fd 同步)"]
        Hash["BPF_HASH(tracked_pids) + sched_process_fork"]
        TP["Tracepoint: openat / newfstatat / statx / execve / bind / connect / signal_deliver"]
        Perf["BPF_PERF_OUTPUT(events) (仅 ret &lt; 0 与致命信号上报)"]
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

| 契约 | 生产者 → 消费者 | 关键字段 |
| :--- | :--- | :--- |
| A `trace_result` | 内核取证层 → 探针层 | `pid`、`tracked_pids`、`exit_code`、`kernel_events[]`、`ebpf_mode` |
| B `probe_result` | 探针层 → AI 层 | `os_pretty_name`、`kernel_arch`、`system_evidence[]`、`rag_matches[]` |
| C `ai_diagnosis` | AI 层 → 交互层 | `root_cause`、`mechanism_analysis`、`fix_plan`、`repair_actions[]` |
| D `heal_result` | 沙箱层 → 交互层 | `status`、`tx_id`、`actions_taken[]`、`env_patch` |

---

## 四、 双架构实测成绩

同一套源码，三种机器、两种架构、全部内核态 eBPF（`BCC_KERNEL_EBPF`，无降级）：

| 验证项 | x86_64 / i7-13900HX | x86_64 / i9-14900HX | **AArch64 / Apple M4** |
| :--- | :--- | :--- | :--- |
| openEuler 版本 | 24.03 LTS-SP4 | 24.03 LTS-SP4 | **24.03 LTS-SP4 (QEMU + HVF)** |
| 7 大靶场通过率 | 7 / 7 | 7 / 7 | **7 / 7（全部 `BCC_KERNEL_EBPF`）** |
| 20k `stat` 裸跑基线 | 64.47 ms | 114.51 ms | **32.19 ms** |
| 20k `stat` eBPF 探针 | 108.75 ms | 163.16 ms | **90.37 ms** |
| 20k `stat` `strace -f` | 1266.61 ms | 2170.71 ms | **900.27 ms** |
| **相对 `strace` 加速比** | **11.52 ×** | **13.30 ×** | **9.93 ×** |
| 探针固定开销 | +68.68% | +42.49% | +179.99% |
| 取证脚本 | PASS 13 / FAIL 0 | 全链路 API 通过 | **PASS 9 / FAIL 0** |

**怎么读这张表**：eBPF 的绝对开销随内核事件数增长，而 M4 的裸跑基线本身只有 x86_64 的一半左右（32 ms vs 64 ms），同一个固定开销在百分比上被放大成 +180%。**但两架构对 `strace` 的加速比结论一致（9.93× ~ 13.30×）**，这才是"用 eBPF 替代 ptrace"的可迁移证据。原始日志见 [`docs/logs/`](docs/logs)，分析见 [`docs/ARM64_compatibility_report.md`](docs/ARM64_compatibility_report.md)。

> 下列数字的真机画面证据（终端截图、Web 大屏、事务回滚、RPM 安装）见 [十五、实证截图](#十五-实证截图2026-12-08-真机--x86_64)。

---

## 五、 快速开始

### 最简方式：一键自动启动（推荐，只需输入一次密码）

在 openEuler 虚拟机下载或解压 EulerDoctor 后，直接执行根目录的 [`start.sh`](start.sh)（内部由 [`scripts/auto_start.py`](scripts/auto_start.py) 驱动）：

```bash
bash start.sh
```

按提示输入一次 `sudo` 密码后，程序会自动完成：**环境依赖检查与补齐 → 内核头文件与 BCC 探针检测 → 端口冲突自动处理（重启旧实例或自动顺延） → 防火墙放行 → 拉起 Web 急诊大屏并输出浏览器访问地址**。

常用启动选项：

| 命令 | 说明 |
| :--- | :--- |
| `bash start.sh` | 前台一键启动（按 `Ctrl+C` 退出；桌面环境自动打开浏览器） |
| `bash start.sh --bg` | 后台守护模式启动，健康检查通过后立即返回 |
| `bash start.sh --status` | 查看当前服务运行状态、PID 与浏览器访问地址 |
| `bash start.sh --stop` | 停止运行中的 EulerDoctor Web 服务 |
| `bash start.sh --reset` | 启动前先复位 7 大故障靶场与沙箱快照 |
| `bash start.sh --port 8080` | 指定优先监听端口（默认 8000） |
| `bash start.sh --enable-autostart` | 注册为 `systemd` 开机自启服务并立即启动 |
| `bash start.sh --disable-autostart` | 关闭并移除 `systemd` 开机自启服务 |

### 方式一：openEuler 原生 RPM（评委环境免源码目录）

```bash
# 1) 构建（需 rpm-build）
bash packaging/build_rpm.sh
# 2) 安装（产物：euler-doctor-1.0.0-2.noarch.rpm）
sudo dnf install -y ./euler-doctor-1.0.0-2.noarch.rpm
# 3) 补齐 Python 依赖（支持清华镜像）
sudo pip3 install -r /opt/euler-doctor/requirements.txt \
  -i https://pypi.tuna.tsinghua.edu.cn/simple
# 4) 任意目录下验证全局命令
edoctor --help
sudo edoctor-web
```

安装后可直接使用 `/usr/bin/edoctor`（CLI）与 `/usr/bin/edoctor-web`（Web 大屏），无需进入源码目录。

### 方式二：源码一键部署

```bash
git clone <本仓库地址> && cd EulerDoctor
bash scripts/setup_openeuler.sh     # dnf 依赖 + pip 依赖（含国内镜像回退）
```

脚本对 minimal 镜像做了缺包补齐（`tar/gzip/procps-ng/util-linux/coreutils/iproute/lsof/findutils/which`），并对 `pypi` 不可达场景自动切换清华源，避免慢网挂死。

### 方式三：以 Python 包安装（开发态）

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # 声明 edoctor = edoctor.cli:main
edoctor --help
```

### 启动 Web 急诊大屏

```bash
sudo edoctor-web                        # 或：sudo python3 -m edoctor.web_server
# 浏览器访问 http://<虚拟机IP>:8000
```

大屏包含：任意命令诊断控制台、7 大故障靶场、内核取证时间线、openEuler 环境探针、AI 处方与修复动作卡片、事务时光机、eBPF vs `strace` 压测对比图。

### 命令行诊断

```bash
# 追踪任意命令 → 彩色表格打印异常系统调用 → AI 处方 → 交互式确认修复
sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1"

# 免交互直接修复（答辩演示用）
sudo edoctor run "ls /no_such_file" --yes

# 查看 / 回滚沙箱内的事务快照
sudo edoctor tx
sudo edoctor rollback <tx_id>

# 零命令行自主检测与受控高权限自愈（详见 docs/OS_TEACHING_GUIDE.md §3.3）
sudo edoctor auto
```

---

## 六、 3 分钟现场演示剧本

| 步骤 | 动作 | 评委看到什么 |
| :-: | :--- | :--- |
| 1 | 点击靶场 **Case 1**（`libffi.so.7` 缺失） | eBPF 时间线列出 `openat(/usr/lib64/libffi.so.7) = -ENOENT`，进程树显示 3 个 PID |
| 2 | 点「一键沙箱自愈并重跑验证」 | 沙箱内建立 `libffi.so.7 → .so.8` 软链，注入 `LD_LIBRARY_PATH` 重跑，**ExitCode 0 变绿**，返回可回滚 `tx_id` |
| 3 | 点「回滚该事务」 | 软链被撤销，事务条标记「已回滚」，系统回到修复前状态 |
| 4 | 点击靶场 **Case 7**（`SIGSEGV`） | 处方为 `NONE`，服务端明确回报 `SKIPPED`，**拒绝自动改系统** |
| 5 | 顶部输入 `ls /no_such_file` → 启动诊断 | 任意命令也能即时抓错并出通用处方（不是写死的靶场） |
| 6 | 点「② 2 万次 stat」压测预设 | 柱状图给出 108.75 ms vs 1266.61 ms，**加速 11.52×** |
| 7 | 拔掉网线刷新页面 | 页头亮出「🔌 离线零依赖模式」，排版与图表照常渲染 |

---

## 七、 演示视频

- 🔗 **在线观看（B 站免登录可播）**：[https://www.bilibili.com/video/BV1s1UrzYEMc/](https://www.bilibili.com/video/BV1s1UrzYEMc/)
- 📦 **原片下载备份（百度网盘）**：[https://pan.baidu.com/s/18ba2E6CyWSPIRzBderEaEA?pwd=4bnd](https://pan.baidu.com/s/18ba2E6CyWSPIRzBderEaEA?pwd=4bnd)（提取码：`4bnd`）

> 视频中的 AArch64 实证段落（约 45 s）由队友 3 在 Apple M4 的 openEuler aarch64 虚拟机上录制后交由队长剪入；录制脚本见 [`docs/tools/arm64_demo_oneliner.sh`](docs/tools/arm64_demo_oneliner.sh)，录制口径见 [`docs/process/phase3_delivery_teammate3.md`](docs/process/phase3_delivery_teammate3.md) §5.3。

视频结构：痛点与架构 30s → Web 大屏 Case 1 自愈+回滚、Case 7 `NONE` 拦截、任意命令诊断 90s → 20k `stat` 压测柱状图 45s → **M4 ARM64 7/7 与 9.93× 实证片段 45s** → CLI 与 RPM 一键安装 30s。

---

## 八、 核心文档矩阵

| 文档 | 内容 | 读者 |
| :--- | :--- | :--- |
| [`docs/DESIGN_DOC.md`](docs/DESIGN_DOC.md) | 《系统设计与实现文档》：总体架构、内核引擎、探针与 RAG、AI 防幻觉、事务沙箱、Web/CLI、双架构、竞品对比、**AI 辅助披露独立章节** | 评委 / 答辩 |
| [`docs/OS_TEACHING_GUIDE.md`](docs/OS_TEACHING_GUIDE.md) | 《基于 EulerDoctor 的操作系统课程故障诊断实验指导书》：5 个标准实验（动态链接、DAC 权限、套接字状态机、虚拟内存与信号、eBPF vs ptrace） | 教师 / 学生 |
| [`docs/ARM64_compatibility_report.md`](docs/ARM64_compatibility_report.md) | 《跨架构适配报告》：x86_64 与 AArch64 实测对比、BCC 适配分析、7 靶场通过率、证据清单 | 评委 / 复现者 |
| [`docs/AI_usage_disclosure.md`](docs/AI_usage_disclosure.md) | 《AI 辅助开发工具使用披露说明》：工具清单、模块分工、Prompt 原则、人工审核与沙箱白名单校验机制 | 合规审查 |
| [`docs/presentation/EulerDoctor_Defense/EulerDoctor_Defense.pptx`](docs/presentation/EulerDoctor_Defense/EulerDoctor_Defense.pptx) | 答辩 PPT 终版（20 页 `.pptx`，含 Apple M4 AArch64 实拍图文与实录视频、AI 披露独立页） | 答辩 |
| [`docs/images/INDEX.md`](docs/images/INDEX.md) | x86_64（10 张）与 AArch64（8 张）双架构实证截图索引、答辩讲解词与演示视频入口 | 评委 / 答辩 |
| [`docs/VM_VERIFY_RUNBOOK.md`](docs/VM_VERIFY_RUNBOOK.md) | 虚拟机封版验收手册：传输、版本自检、7 靶场判定、RPM 验收、故障排查 | 复现者 |
| [`packaging/README.md`](packaging/README.md) | RPM 打包、安装与八条验收步骤，含 2026-12-08 前缀缺陷的修复记录 | 复现者 |

---

## 九、 目录结构

```text
EulerDoctor/
├── edoctor/                    # 核心源码
│   ├── ebpf_tracer.py          # [内核取证层] BCC/eBPF Tracepoint 追踪（零竞态 + 进程树 + 信号）
│   ├── openeuler_probe.py      # [环境探针层] ldconfig / dnf provides / ss / getenforce 取证
│   ├── knowledge_base.json     # 44 条跨发行版故障映射知识库（无架构后缀）
│   ├── ai_doctor.py            # [AI 诊断层] DeepSeek + 本地 RAG 双引擎与防幻觉清洗
│   ├── healer_sandbox.py       # [自愈沙箱层] 6 白名单原语 + 事务快照 + 回滚
│   ├── auto_doctor.py          # [自主急诊层] 零命令行故障发现 + eBPF/X11 取证 + 多轮修复 + 自动拉起
│   ├── privileged_healer.py    # [受控提权层] 高权限修复命令防火墙（validate_safe_command）+ X11 黑屏检测 + AppImage/ELF 取证
│   ├── web_server.py           # [可视化层] FastAPI 急诊大屏（含自主急诊面板 + 183 规则内联 CSS 断网兜底）
│   └── cli.py                  # [交互层] Rich 彩色终端 CLI（run / tx / rollback / auto）
├── chaos_lab/                  # 7 大故障靶场（缺库/依赖冲突/权限/端口占用/服务未起/特权端口/段错误）
├── scripts/
│   ├── auto_start.py           # 一键自动启动引擎（环境检查/端口冲突/防火墙/systemd）
│   ├── setup_openeuler.sh      # 一键环境部署（最小镜像缺包 + 国内镜像回退）
│   ├── pre_push_check.py       # 提交前跨平台合规自检
│   ├── precommit_check.sh      # 8 项封版验收（py_compile/KB/LF/单测/合规/断链）
│   ├── leader_phase3_verify.sh # openEuler x86_64 阶段三一键全量验收（含 RPM 实装）
│   └── check_doc_links.py      # 文档引用完整性检查（防评委点到空链接）
├── packaging/                  # euler-doctor.spec + build_rpm.sh + edoctor(-web) 外壳
├── tests/                      # 全仓 180 条无 root 单元测试（本机约 3 秒跑完）
│   ├── test_leader_unit.py     # 内核追踪 / 沙箱边界 / 回滚单测（19 条）
│   ├── test_ai_and_probe.py    # 知识库契约 / RAG 门控 / 清洗对抗 / 探针（76 条）
│   ├── test_web_and_cli.py     # Web/CLI 契约 / NONE 拦截 / /api/auto/* 与 edoctor auto（32 条）
│   ├── test_auto_doctor.py     # 零命令行自主急诊：候选发现 / 健康评估 / 多轮修复 / 进度（32 条）
│   ├── test_launcher.py        # start.sh 一键启动器：环境检查 / 端口冲突 / 健康探活 / systemd（21 条）
│   └── test_leader_modules.py  # 队长模块专项自测（需 openEuler + sudo，不计入无 root 总数）
├── docs/                       # 设计文档、教学指导书、双架构报告、AI 披露、证据日志
├── team_tasks/                 # 阶段一~三任务书与接口总规范（过程性资料）
├── start.sh                    # 一键自动启动入口（输入一次 sudo 密码即自动就绪）
└── openEuler_AI_project_plan.md# 立项计划书
```

---

## 十、 测试与自检

```bash
# 无 root、无 BCC、无 DeepSeek Key，任何平台数秒内跑完
python3 -m unittest discover -s tests -p "test_*.py" -v

# 提交前合规自检（密钥、证件、占位符、敏感目录）
python3 scripts/pre_push_check.py

# 文档引用完整性（防断链）
python3 scripts/check_doc_links.py

# 靶场真机验收（需 openEuler + sudo）
sudo bash chaos_lab/reset_lab.sh && sudo bash chaos_lab/verify_all_cases.sh
```

全仓共 **180 条**无 root 自动化单测（5 套：`test_leader_unit.py` 19 + `test_ai_and_probe.py` 76 + `test_web_and_cli.py` 32 + `test_auto_doctor.py` 32 + `test_launcher.py` 21）；未安装 `fastapi` / `rich` / `httpx` 时，对应 33 条测试自动 `skip` 而非失败，其余 147 条全绿（装齐依赖后 180 条全绿）。另有需 openEuler + sudo 的真机模块自测 `tests/test_leader_modules.py`，不计入上述总数。

---

## 十一、 开源合规声明

- **源代码**：遵循 [MulanPSL-2.0](LICENSE)（木兰宽松许可证第 2 版）。
- **文档**：遵循 **CC-BY-SA 4.0**。
- **第三方依赖与许可**：

| 依赖 | 用途 | 许可 |
| :--- | :--- | :--- |
| BCC / bpfcc | 内核 eBPF 探针编译与加载 | Apache-2.0 |
| FastAPI / Uvicorn | Web 后端与 ASGI 服务 | MIT / BSD-3-Clause |
| Pydantic | 请求体模型校验 | MIT |
| Rich | 终端彩色表格与面板 | MIT |
| TailwindCSS / ECharts | Web 前端样式与图表（**已内置断网兜底**） | MIT / Apache-2.0 |
| DeepSeek API | 可选云端根因推理 | 服务条款约束 |

> 本项目**不在仓库内保存任何 API Key、个人证件或报名材料**；前端 Key 仅存浏览器 `localStorage`，随请求传入后端，不落盘。

---

## 十二、 AI 辅助开发工具披露（摘要）

依据《2026 全国大学生计算机系统能力大赛操作系统设计赛章程》第八条，本项目对 AI 使用情况**如实、完整**披露，不做隐瞒亦不虚增：

- **开发期辅助工具**：Antigravity IDE AI 助手、WorkBuddy（Agent 模式）、DeepSeek 对话参考（用于代码骨架起草、测试与取证脚本生成、文档结构梳理）。
- **产品运行期模块**：DeepSeek API（`deepseek-chat` / `deepseek-reasoner`，用户自备 Key 可选调用，可无 Key 降级至本地 44 条 RAG 引擎，**不属于开发期 AI 辅助**）。
- **边界**：AI 参与探针模板起草、前端界面、文档结构与措辞；**核心里程碑决策、双架构真机实测、缺陷定位与安全边界判定均由队员完成并复核**。
- **防幻觉三重校验**：`_sanitize_actions()` 白名单清洗 → 沙箱内执行 → 重跑验证；任一环节不通过即拒绝落盘。
- 完整分工表、Prompt 设计原则与人工审核记录见 [`docs/AI_usage_disclosure.md`](docs/AI_usage_disclosure.md)，并在 [`docs/DESIGN_DOC.md`](docs/DESIGN_DOC.md) 设有独立章节。

---

## 十三、 已知限制（如实说明）

1. **`NONE` 是刻意设计的"不修"**：空指针 `SIGSEGV`、`SIGILL` 等属程序自身缺陷，改环境无法真正修复，工具必须交还给人。这不是能力不足，是安全边界。
2. **探针开销随系统调用密度上升**：20k `stat` 下 eBPF 仍有 +42% ~ +180% 增量（远低于 `strace` 的 20 倍级），高密度场景建议缩短采样窗口。
3. **AArch64 侧为 QEMU + HVF 虚拟化实测**（M4 宿主机无 GUI），非裸机；结论以"跑通且 7/7 全绿"为准，绝对性能数字按虚拟化环境理解。
4. **云端诊断依赖网络与 Key**：无 Key 时自动降级为本地 RAG 专家引擎，处方覆盖 44 条知识库，但表述丰富度低于云端模型。

---

## 十四、 团队

| 角色 | 负责模块 |
| :--- | :--- |
| 队长（成员 1） | 内核 eBPF 零竞态追踪、白名单自愈沙箱与事务时光机、RPM 打包、部署脚本、系统设计文档架构章节 |
| 队友 2 | openEuler 环境探针、44 条 RAG 知识库、DeepSeek 智能体与防幻觉清洗、7 大靶场、OS 教学实验指导书 |
| 队友 3 | Web 可视化急诊大屏（含断网兜底）、Rich CLI、AArch64 双架构实测与跨架构报告、**ARM64 终端实证短片**、AI 披露与答辩 PPT、文档统稿 |

> 本文件与 `docs/` 下全部文档遵循 CC-BY-SA 4.0；代码遵循 MulanPSL-2.0。

---

## 十五、 实证截图（2026-12-08 真机 · x86_64）

> 环境：openEuler 24.03 LTS-SP4 / kernel 6.6.0-159 / `euler-doctor-1.0.0-2.noarch`
> 全部图片为同一台虚拟机实拍，未做拼接；每张图「证明了什么」与讲解词见 [`docs/images/INDEX.md`](docs/images/INDEX.md)。

**① Web 急诊大屏** —— 7 个故障靶场 + 内核取证时间线 + AI 处方 + 事务时光机 + 压测对比

![Web 急诊大屏](docs/images/x86_64_01_web_home.png)

**② Case 1 诊断（缺 `libffi.so.7`）** —— 从被测命令到内核事件、根因、处方的完整链条

![Case 1 诊断](docs/images/x86_64_02_case1_diagnose.jpg)

**③ 事务时光机** —— 修复可逆：`已生效 → 移除沙箱软链 → 已回滚`

![事务时光机](docs/images/x86_64_03_tx_time_machine.png)

**④ eBPF vs strace 开销对比** —— 2 万次 `stat` 负载下快 **10.7×**；轻负载下仅增 11.56% 开销

![压测对比](docs/images/x86_64_04_benchmark.png)

**⑤ Case 7（SIGSEGV）拒绝自愈** —— 代码缺陷类故障判定 `NONE`，只给人工排查步骤

![Case 7 拒绝自愈](docs/images/x86_64_05_case7_none.jpg)

**⑥ RPM 部署结果** —— `1.0.0-2`，文件全在 `/opt/euler-doctor`，任意目录可直接调用

![RPM 部署](docs/images/x86_64_06_rpm_deploy.png)

**压测口径说明**：同机型多次采样为 **10.7× ~ 11.52×**，本章图片为 2026-12-08 当次实测（裸跑 64.23 ms / eBPF 132.46 ms / `strace -f` 1417.16 ms）；阶段二基线见 [`docs/logs/x86_64_phase2/`](docs/logs/x86_64_phase2/)。轻负载对照组（1.12×，开销 11.56%）见 `docs/images/x86_64_04b_benchmark_light.png`，用于回答"eBPF 是否拖慢被测程序"。

### AArch64 实证截图（QEMU 11.2.0 TCG 复现 · 口径与 M4 HVF 基线分列）

> 以下 8 张 ARM64 补充截图于 2026-12-21 在 Windows x86_64 + QEMU 11.2.0 TCG + 官方 `openEuler-24.03-LTS-SP4-aarch64` 镜像复现采集（7/7 `BCC_KERNEL_EBPF`，20k `stat` 21.83×），与 2026-11-21 Apple M4 QEMU+HVF 实测基线（9.93×，原始日志见 [`docs/logs/arm64_bench.txt`](docs/logs/arm64_bench.txt) 等）结论一致、**口径严格分列**。完整 8 张图索引与讲解词见 [`docs/images/INDEX.md`](docs/images/INDEX.md)。

**⑦ AArch64 `bpfcc` 导入与 7 靶场批量验收（7/7 全绿，全部 `BCC_KERNEL_EBPF`）**

![AArch64 7 靶场验收](docs/images/arm64_03_bcc_ok.png)

**⑧ AArch64 Web 急诊大屏（离线零依赖模式 + 全自动软件急诊 + 内联 183 规则兜底）**

![AArch64 Web 急诊大屏](docs/images/arm64_04_web_console.png)

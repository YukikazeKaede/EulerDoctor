# 人工智能（AI）辅助开发工具使用披露说明

> **文档归属**：队友 3（统稿）。内容由三名成员各自提供阶段一至阶段三交互记录及复核结论后合稿。
> **状态**：v1.0 终稿。三人自述、Prompt 技巧、阶段一~三交互记录均已按实际使用填写；
> 文中出现的 `【待填】` 字样仅作为"要求 AI 留占位、由人工实测回填"这一方法论的引用，**不含真实占位**。
> 原则：**不得隐瞒、不得虚增**。

| 项目 | 内容 |
| :--- | :--- |
| 项目名称 | EulerDoctor（欧拉急诊室） |
| 参赛赛事 | 2026 全国大学生计算机系统能力大赛 · 操作系统设计赛 |
| 文档版本 | v1.1（终版：v1.0 阶段三终稿 + 12-18 一键启动与零命令行自主急诊 + 12-21 队友 3 封版收口（8 张 ARM64 QEMU TCG 截图、183 规则内联 CSS、12 条新单测，全仓 180 条）+ 12-22 最终合拢） |
| 最后更新 | 2026-12-22 |
| 统稿人 | 队友 3 统稿 / 队长合稿（已合入三方阶段一~三全部交互记录与队友 2 最终核对结论；无真实待填占位） |

---

## 一、声明

本项目在开发过程中**使用了生成式人工智能工具**辅助完成部分代码编写、文档起草与错误排查。
依据竞赛规程关于 AI 使用披露的要求，本说明如实列明所使用工具的类别、用途范围、覆盖模块，
以及团队对 AI 产出所实施的人工审核与验证措施。

团队确认以下事实：

1. 项目**技术方案、架构设计、模块边界、接口契约与验收标准**由三名成员讨论确定，AI 仅参与具体实现；
2. 所有 AI 生成的代码均经过**人工逐行阅读、在本机 openEuler 环境实际运行验证**后才合入主干；
3. 项目**不包含**任何 AI 生成的开源许可证受限代码，不涉及对第三方闭源组件的封装调用；
4. AI 生成内容**未用于伪造实验数据**，本报告中所有性能数字与通过率均来自实际运行记录。

---

## 二、使用的 AI 工具清单

| 编号 | 工具名称 | 提供方 | 使用形态 | 主要用途 | 使用成员 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| T1 | Antigravity IDE AI 助手 | Google Deepmind | 编辑器内对话式生成与 Agent 协同 | 代码骨架生成、模块重构、测试脚本编写与报错排查 | 队长 / 队友 2 / 队友 3 |
| T2 | DeepSeek API（deepseek-chat） | 深度求索 | **产品运行期调用**（非开发期） | EulerDoctor 的运行时根因诊断引擎 | 全队（产品功能，非开发辅助） |
| T3 | DeepSeek 对话模型（网页版 / API 参考） | 深度求索 | 网页对话 / 方案参考 | 方案梳理、命令调试、文档结构起草 | 全队按需参考 |
| T4 | WorkBuddy（Agent 模式，含 DeepSeek / Claude） | 腾讯 / 深度求索 / Anthropic | Agent 编程助手 | 代码生成、重构、无 root 单测/教学指导书/答辩手册编写与缺陷排查；ARM64 虚拟机搭建脚本与取证脚本 | 队友 2（核心模块、5 处安全/噪音修复、64 条单测、教学指导书、答辩 QA 与预检脚本）、队友 3（Web/CLI 迭代、两份 docs 统稿、`t3_arm64_evidence.sh`、虚拟机启动脚本、`ai_doctor.py` 缺陷定位） |

> **重要区分**：T2 不是"开发辅助工具"，而是**产品自身的一个可选功能模块**（可离线降级）。
> 披露时应分列，避免被误读为"核心逻辑由 AI 在线生成"。

---

## 三、三人模块分工与 AI 辅助明细

### 3.1 队长（成员 1）· OS 内核取证层 + 安全自愈执行层

| 文件 | AI 辅助内容 | 人工工作 | 验证方式 |
| :--- | :--- | :--- | :--- |
| `edoctor/ebpf_tracer.py` | BPF C 探针结构定义（`tracked_pids`、`sock_req_t`、`signal_deliver`）、perf_buffer 事件解析与降级兜底骨架 | 选型 tracepoint 保证跨架构兼容、设计 POSIX 管道屏障消除短命令启动竞态、过滤动态库探测噪音并校准 `strace` 压测口径 | 在 openEuler `x86_64` 虚拟机以 `sudo` 运行 `python3 -m tests.test_leader_modules`，实测确认 `BCC_KERNEL_EBPF` 生效且 6 项核心测试全部通过 |
| `edoctor/healer_sandbox.py` | 6 种通用修复原语分发逻辑、JSON 事务快照与逆序回滚代码骨架 | 设计白名单原语边界、受保护端口（`22`）/关键系统文件（`/etc/passwd`、`/etc/ssh/` 等）/核心进程（`systemd`、`sshd`）防误杀保护与 `list_transactions` 接口 | 通过 `tests/test_leader_modules.py` 实测 `WRITE_CONF` + `CHMOD_FIX` 执行及 `rollback_transaction` 逆序恢复权限并清理测试文件 |
| `scripts/setup_openeuler.sh` | openEuler 环境依赖安装脚本（BCC、`strace`、FastAPI 等）初始化骨架 | 梳理 openEuler 24.03 所需软件源与自检步骤 | 已在 openEuler 24.03 LTS-SP4（`6.6.0-159.4.3.154.oe2403sp4.x86_64`）实测跑通 `[1/4]~[4/4]`：`bpfcc.BPF` 导入、内核头文件目录校验、最小化 BPF 探针编译加载与 7 个核心模块导入全部通过 |
| `edoctor/healer_sandbox.py`、`tests/test_leader_unit.py`、`scripts/leader_phase3_verify.sh`、`scripts/pre_push_check.py`、`packaging/euler-doctor.spec` | 阶段三安全拦截计数补丁、19 项无 root 跨平台 `unittest` 骨架、一键验收与提交前合规扫描脚本、RPM Spec 文档清单升级 | 加固 `CHMOD_FIX`/`WRITE_CONF` 空路径与相对路径校验并对齐全拦截 `BLOCKED` 不落盘空事务；校准 Windows/Linux 跨平台测试差异；核对 Git 敏感目录拦截规则并确保脚本纯 LF | 19 项无 root 单测在 Windows/openEuler 秒级全绿；`pre_push_check.py` 与 `euler-doctor-1.0.0-2.noarch.rpm` 在 openEuler 虚拟机实装验收通过 |
| `start.sh`、`scripts/auto_start.py`、`edoctor/auto_doctor.py`、`edoctor/privileged_healer.py`、`tests/test_auto_doctor.py`、`tests/test_launcher.py` | 一键启动器、候选发现与多轮闭环、跨框架自愈防超时改造、高权限命令防火墙与 X11 活体黑屏采样、53 条无 root 单测骨架 | 审定高权限命令白/黑名单与受保护路径/核心包/关键进程护栏；在 openEuler 实机定位桌面软件启动超时与黑屏问题并逐项核验 | `test_auto_doctor.py` 32 条 + `test_launcher.py` 21 条全绿（全仓 180 条无 root 单测通过） |

**队长自述（原话填入）**：先在 `team_tasks/00_团队协作与接口总规范.md` 锁定契约 A 与契约 D 的数据格式，再结合 `team_tasks/01_队长任务书_eBPF与自愈沙箱_AI指令包.md` 借助 Antigravity AI 助手分段生成 BCC 内核探针与事务沙箱执行器。针对短命令来不及挂载探针的竞态问题，采用 `/bin/sh` 管道屏障先挂起后插入 `tracked_pids` 再放行的方案，并在 openEuler 虚拟机跑通全部 6 项单元测试及 `strace` 性能对比。

### 3.2 队友 2 · openEuler 探针 + RAG 知识库 + 诊断智能体 + 故障靶场

| 文件 | AI 辅助内容 | 人工工作 | 验证方式 |
| :--- | :--- | :--- | :--- |
| `edoctor/knowledge_base.json` | 按模板将知识库从 5 条扩充至 44 条（涵盖动态库、命令缺失、端口、权限、信号、资源类故障） | 逐条核对 openEuler 真实包名（如 `zlib`、`ncurses-libs`）；将 `libpython3.8`、`SIGSEGV`/`SIGABRT`/`SIGILL`/`SIGKILL`、`ENOSPC`、SELinux 共 9 条从自动修改改为 `NONE`；11-20 人工将 `kb_038` SIGILL 建议文案改为双架构表述（x86_64 / AArch64） | 编写自检脚本校验 44 条字段集合一致、`kb_001~005` 原样未改、白名单全合规（已固化入 `TestKnowledgeBaseContract`） |
| `edoctor/openeuler_probe.py` | 重构动态事件分发与取证分支（`ldconfig` → `dnf provides`、`ss`、`ls -ld`+`id`+`getenforce`）及 RAG 打分框架 | 补充命令级超时（3s/8s）与缓存、`_probe_privileged_port` 能力判定、证据长度截断（600 字符/14 条）、两道防误命中规则（`-ENOENT` 关键字要求与 `execve`/shebang 门控），并在阶段三将 `SANDBOX_LIB_PREFIX` 与 `__init__.py` 噪音过滤前移至 `ctx` 写入之前防止末条噪音污染 `last_errno` | 6 组模拟事件验证 `rag_matches[0]` 全命中；openEuler 真机跑通 Case 1~7；`TestProbeNoiseOrdering` 3 条回归验证通过 |
| `edoctor/ai_doctor.py` | DeepSeek 云端调用、本地兜底引擎及 `diagnose_custom_command` / CLI 骨架 | 新增 `_sanitize_actions` 白名单二次清洗与 `openai` SDK → `urllib` 双通路降级；人工修正三处 AI 初版缺陷（`_missing_lib` 改为 stderr 点名优先 + 同族校验、`_local_diagnosis` 加入致命事件清空缺失库判据、`_event_target` 参数化 `errnos=(-13,-1)` 并跳过 `/tmp/euler_doctor_sandbox/`）；阶段三补齐 `posixpath` 跨平台安全清洗（路径穿越/22 端口/特权端口/受保护文件）、剔除 `WRITE_CONF` 死逻辑并加固 `--cmd --heal` 对 `BLOCKED`/`SKIPPED` 拦截 | 验证云端正常 / 越权 `RM_RF` 清洗 / 非 JSON 降级 / 无 Key 四条路径、x86_64（i7-13900HX 虚拟机）7 靶场 7/7 真机诊断自愈，以及 `TestSanitizeActionGuards` / `TestCmdHealSandboxVerdict` 回归 |
| `chaos_lab/run_chaos_case.py` | 生成 Case 6（非特权用户绑 80 端口）与 Case 7（`SIGSEGV` 段错误）骨架，保持 Case 1~5 不变 | 修正 Case 6 降权 `uid` 为 `65534`（nobody）并用 `try/finally` 恢复 `euid`；Case 7 采用 `ctypes.string_at(0)` 避免最小化系统无 `gcc`；联调修正 Case 4 `subprocess.Popen` 管道卡死与 Case 5 阻塞 `connect()` | 与原始 Case 1~5 逐行 diff 零改动；openEuler 真机执行 `sudo bash chaos_lab/verify_all_cases.sh` 实现 7/7 通过 |
| `tests/test_ai_and_probe.py`、`docs/OS_TEACHING_GUIDE.md`、`docs/presentation/QA_defense_guide.md`、`scripts/precommit_check.sh` | 生成单测骨架与用例命名、教学实验与答辩 QA 章节结构及 8 项提交前脚本骨架 | 设计 9 类断言口径并增补 12 条运行时环境/路径/图形/Agentic 规划防线回归（共 76 条无 root 用例），逐条构造真实事件序列与对抗样本；编排 5 个本科 OS 标准实验（含实验原理、步骤、思考题与评分表）并将答辩防坑手册扩充至 18 问；将 `packaging/edoctor*` 与 `euler-doctor.spec` 纳入纯 LF 扫描并接入 `check_doc_links.py` | 76 条用例在 Windows/openEuler 无 root 环境 0.15s 内全绿（全仓 180 条全绿）；openEuler 真机 7/7 + `euler-doctor-1.0.0-2.noarch.rpm` 实装验证 |

**队友 2 自述（摘录整理）**：AI 不直接改系统，所有诊断输出都经过 `_sanitize_actions` 白名单清洗，最终执行权在 `healer_sandbox` 事务沙箱；对程序缺陷（`SIGSEGV`/`SIGABRT`/`SIGILL`）、SELinux 策略、Python ABI 不兼容和磁盘满明确返回 `NONE`，宁缺毋滥；四个核心文件在阶段二已通过语法编译、契约校验、x86_64（i7-13900HX 虚拟机）7 靶场 7/7 真机验证及 mock 对抗用例验证；阶段三及封版前已固化为 `tests/test_ai_and_probe.py` 的 76 条无 root 单测（含 12 条运行时环境/路径/图形/Agentic 规划防线回归，全仓 180 条秒级全绿），并对"处方参数取错目标"等隐性缺陷用 `docs/reviews/ai_doctor_event_target_signoff.md` 记录机理与改前改后行为矩阵，由 `TestEventTargetRegression`（7 条）与 `TestSanitizeActionGuards`（7 条）锁定，避免同类问题回归。

### 3.3 队友 3 · Web 大屏 + CLI + 双架构验证 + 文档统稿

| 文件 | AI 辅助内容 | 人工工作 | 验证方式 |
| :--- | :--- | :--- | :--- |
| `edoctor/web_server.py` | FastAPI 路由骨架、单页 HTML/Tailwind 布局、ECharts 配置、跨人接口降级适配层、队长 v0.3 接口变更适配（`native_ms`→`baseline_ms`、`actions_taken`→`log_lines`、`env_patch` 注入重跑、`/api/transactions`） | 接口契约取舍、风险标签分级、交互流程设计、浏览器实际点击验证 | 逐接口 `curl` 验证 + 浏览器逐功能点击 + `/api/health` 模块就绪状态核对 |
| `edoctor/cli.py` | rich 表格/面板渲染结构、参数解析骨架、`tx` 子命令表格 | 交互流程（y/N 确认、回滚提示）、降级逻辑、颜色语义、`env_patch` 注入顺序 | 终端实际运行 `run` / `rollback` / `tx` 三种子命令 |
| `docs/ARM64_compatibility_report.md` | 章节框架、表格结构、变更对照表结构 | **全部实测数据、截图、差异分析结论**；逐条核对他人取证包后才填表；v0.6 的 AArch64 数字全部由本人机器上的取证脚本产出后回填 | x86_64 侧按队长与队友 2 取证包核对入表；**AArch64 侧已于 2026-11-21 在 Apple M4 上跑完 7 靶场 + 两轮压测并回填**（`docs/logs/`） |
| `docs/tools/t3_arm64_evidence.sh` | 脚本骨架、日志落盘结构、Markdown 行打印模板 | 采集项取舍、失败即留 `【待填】` 且非零退出的纪律、errno 取值口径 | 在 aarch64 虚拟机上连续三次实际运行，逐步修正脚本自身的两处抽取缺陷（见第九节 #5） |
| `edoctor/ai_doctor.py`（**他人文件，仅修 1 个函数**） | 修复方案（`_event_target` 权限事件优先 + 跳过沙箱路径）由 AI 提出并给出 diff | 判断"这是真缺陷而不是环境问题"、确认改动面最小、回归 7 靶场 | 修复前后各跑一轮 7 靶场，Case 3 由 `❌ 未通过` 变为 `✅ exit=0`，其余 6 例行为不变（`docs/logs/arm64_cases/`） |
| `docs/AI_usage_disclosure.md` | 章节框架 | 汇总三人记录、事实核对 | 与三人交互记录逐条对照 |
| `edoctor/web_server.py`、`tests/test_web_and_cli.py`、`tools/`、`scripts/check_doc_links.py`、`README.md`、`docs/DESIGN_DOC.md`、`docs/presentation/EulerDoctor_Defense/` | 断网内联 CSS 兜底工具、`TestClient` 单测骨架、文档断链检查脚本、设计文档统稿与 17 页 PPT SlideDSL 源 | 设计 `:where()` 零特异性内联兜底样式与离线桩验证页；编写 20 项 Web/CLI 无 root 单测；统稿 `DESIGN_DOC.md` 15 章与 `README.md` 14 章；逐页修正 PPT 版式与数据口径 | 无头 Chrome 断网/联网双分辨率截图实测、20 项单测全过、17 页 `slidep lint` 零诊断 |
| `docs/ARM64_compatibility_report.md`、`docs/images/arm64_0*.png`、`tools/gen_inline_css.py`、`edoctor/web_server.py`、`tests/test_web_and_cli.py`、`docs/DESIGN_DOC.md`（v1.1 封版收口） | 终端 typescript→PNG 与 CDP 截图脚本、183 条内联 CSS 规则映射审计、12 条 `/api/auto/*` 与 `edoctor auto` 单测骨架、`DESIGN_DOC.md` v1.1 章节修订 | 在 Windows x86_64 + QEMU 11.2.0 TCG + 官方 openEuler 24.03 aarch64 镜像复现 7 靶场并采集 8 张规范 PNG（与 M4 HVF 基线分列）；核验 `--audit` 零未映射类与断网零 Console 报错；实跑全仓 180 条无 root 单测 | 7/7 `BCC_KERNEL_EBPF`（201 s）、20k `stat` 21.83×（TCG）、`gen_inline_css.py --audit` 0 未映射、`tests/test_web_and_cli.py` 32 条（全仓 180 条）全绿 |

**队友 3 自述（摘录整理）**：先在 `team_tasks/00_团队协作与接口总规范.md` 锁定契约 C/D 的返回键名，
再按 03 指令包要求 AI 只产出"FastAPI 路由骨架 + 单页前端布局 + ECharts 配置"这三块可替换部分；
凡涉及性能数字、通过率、包名路径，一律要求 AI 留 `【待填】` 占位，由我在虚拟机上实测后回填。
队长下发 v0.3 接口变更时，不直接说"适配一下"，而是先让 AI 输出"队长返回键 → 本端读取键 → 缺失时降级分支"
三列对照表，人工确认后才允许改代码——`native_ms` / `actions_taken` / `env_patch` / `list_transactions`
四处变更因此一次对齐，没有出现"改完跑起来才报 KeyError"的返工。风险等级配色、`NONE` 拦截提示文案、
`env_patch` 注入顺序均由我逐行改写，AI 初版只作结构参考。

---

## 四、Prompt 设计原则

团队在使用 AI 辅助编码时遵循以下约定，以避免"AI 幻觉代码"进入主干：

1. **契约先行**：先把模块间的 JSON 数据结构（入参、返回键名、错误码语义）写入
   `team_tasks/00_团队协作与接口总规范.md`，再让 AI 按契约生成实现，禁止让 AI 自行发明接口；
2. **限定文件范围**：每次对话明确告知 AI "只允许修改 XX 文件"，防止跨文件污染导致合并冲突；
3. **要求可运行而非可读**：Prompt 中明确要求"不得引入无法安装的依赖""跨人函数缺失时必须降级而非报错"；
4. **禁止编造数据**：涉及性能数字、通过率、包名路径时，要求 AI 留 `【待填】` 占位，
   由人工实测后填入，不接受"看起来合理"的经验值；
5. **一次一问**：复杂重构拆成多个小任务，每步都要能在本机跑通再进入下一步；
6. **先要对照表，再要代码**（本队实测减少返工最明显的一条）——跨人接口变更时不直接下"适配新字段"的指令，
   而是先要求 AI 输出三列对照表（上游返回键 / 本端读取键 / 缺失时的降级分支），人工逐行确认后才允许落地。

> **前后对比（队友 3 侧真实经历）**：
> - **直接说"适配队长 v0.3 的新返回体"**：AI 会把 `native_ms` 直接改写成 `baseline_ms`，
>   但漏掉 `strace_available` / `ebpf_mode` 的透传，`strace` 未安装时压测图仍按 0 ms 画柱，运行后才暴露；
> - **改为先要对照表再改码**：把 `native_ms→baseline_ms`、`actions_taken→log_lines`、`env_patch→重跑注入`、
>   `list_transactions→/api/transactions` 四处一次列全，改完一次通过，且顺带发现"`strace` 缺失时不得用
>   经验倍率伪造柱状数据"这一处原先没意识到的隐患。

---

## 五、人工审核与安全校验机制

AI 生成的代码在合入前必须通过下列检查，任一项不通过即退回重写：

| 阶段 | 检查项 | 执行人 | 结果 |
| :--- | :--- | :--- | :--- |
| 静态 | `python3 -m py_compile` 通过；无未使用的高危导入 | 各自 | 已完成：全部核心 `.py`（队长/队友 2/队友 3 模块及 `chaos_lab`）编译检查通过 |
| 契约 | 返回 JSON 的键名/类型与 00 规范逐项对照 | 各自 | 已完成：队长（契约 A/D）、队友 2（契约 B/C）、队友 3（Web/CLI 对接）全部核对对齐 |
| 兼容 | 队长 v0.3 字段变更（`native_ms` / `actions_taken` / `env_patch` / `list_transactions`）后前端与 CLI 仍正常 | 队友 3 | 已完成：模块桩 + 真实 `healer_sandbox` 调用，自愈→回滚全链路通过，并补齐本地知识库兜底与 `NONE` 联动处理 |
| 运行 | 在本机 openEuler 虚拟机实际执行，观察 `ebpf_mode` 是否真实为 `BCC_KERNEL_EBPF` | 各自 | **双架构均已闭环**：x86_64 侧队长 `test_leader_modules.py` 6 项全过、队友 2 取证包 `PASS 13 / FAIL 0`；AArch64 侧队友 3 于 2026-11-21 在 Apple M4 上完成 7 靶场（7/7 `BCC_KERNEL_EBPF`）+ 两轮压测，证据在 `docs/logs/` |
| 安全 | 自愈动作只能落在白名单 6 种原语内，且全部在 `/tmp/euler_doctor_sandbox` 内执行 | 队长 | 已完成：未在白名单内的原语拒绝执行，链接库与备份均隔离于沙箱目录 |
| 安全 | 所有修复均记录事务快照，可 `rollback_transaction` 完整撤销 | 队长 | 已完成：记录 `tx_<tx_id>.json` 快照，单元测试验证权限还原与新建文件删除 |
| 安全 | 知识库与探测逻辑不下发、不执行外部指令；DeepSeek Key 仅存浏览器 localStorage | 队友 3 | 已核查：前端仅存 `localStorage` |
| 合规 | 不将报名材料、身份证件、密钥等敏感文件提交进 Git 仓库 | 队长 | 需在每次 `git push` 前执行路径核查 |

**沙箱白名单**（`healer_sandbox.execute_repair_actions` 仅接受以下 `action_type`，
其余一律拒绝执行）：`SYMLINK_LIB`、`DNF_INSTALL`、`CHMOD_FIX`、`KILL_PORT_PID`、`WRITE_CONF`、`START_MOCK_SERVICE`。

**AI 审查的反向使用**：对 AI 生成的 `subprocess` / `os.system` / `chmod` / `kill` 调用，
团队额外让 AI 做一次"红队式自审"（"这段代码如果参数被恶意构造会怎样"），
并把发现的问题记录在下表。

| 序号 | AI 生成代码中的风险点 | 发现方式 | 处置 |
| :--- | :--- | :--- | :--- |
| 1 | `DNF_INSTALL` 包名与 `SYMLINK_LIB` 文件名若未校验，可能被构造参数注入或路径穿越 | 人工代码审查与边界分析 | 在 `healer_sandbox.py` 中增加 `VALID_PKG_RE` / `VALID_FILENAME_RE`（`^[a-zA-Z0-9._+-]+$`）正则校验，并以列表传参调用 `subprocess.run` |
| 2 | `KILL_PORT_PID` 若误杀 `22` 端口（SSH）或 `systemd`/`sshd`/自身进程会导致虚拟机失联 | 红队自审与端口拦截测试 | 设置 `PROTECTED_PORTS = {22}`、`PROTECTED_PROCESS_NAMES`、`pid <= 1` 与当前/父进程保护，并由队友 3 实测验证拦截生效 |
| 3 | 大模型云端返回越权动作（如 `RM_RF`）或非 JSON 文本导致异常或危险执行 | 队友 2 对抗性测试用例验证 | 在 `ai_doctor.py` 中增加 `_sanitize_actions()` 二次清洗非白名单动作与非法参数，非 JSON 时自动降级到本地专家 + RAG 引擎 |

---

## 六、AI 使用边界说明（未使用 AI 的部分）

以下工作由团队成员独立完成，AI 仅提供资料性参考，未直接产出成果：

1. 选题与方案设计、三人分工与文件所有权划分；
2. 四个模块间的 JSON 接口契约定义与变更决策；
3. 所有实测数据采集、截图、故障复现与结论判断；
4. 安全白名单的最终取舍与风险评估；
5. 答辩材料中的技术判断与取舍陈述。

---

## 七、交互记录附录（按成员汇总）

> 以下汇总三名成员阶段一至阶段三的真实 AI 辅助交互记录，按时间与模块逐项可查。

| 序号 | 日期 | 成员 | 模块/文件 | Prompt 摘要（可截断） | AI 产出用途 | 人工修改要点 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 2026-11-19 | 队长 | `ebpf_tracer.py` | 按指令包 1A 与契约 A 升级 BCC 探针：新增 `tracked_pids` 进程树、`sockaddr_in` 端口解析、`signal_deliver` 及 `run_benchmark_vs_strace` | 生成完整 BPF C 程序、perf_buffer 回调解析与 `strace` 压测逻辑 | 设计 `/bin/sh` 管道屏障消除短命令竞态；在 openEuler 虚拟机实测通过 `test_leader_modules.py` 6 项用例 |
| 2 | 2026-11-19 | 队长 | `healer_sandbox.py` | 按指令包 1B 与契约 D 实现 6 种白名单原语、`tx_<tx_id>.json` 快照与 `rollback_transaction` | 生成原语分发、文件备份与逆序回滚代码 | 强化白名单正则、路径前缀与系统进程/22 端口保护；新增 `list_transactions` 供事务时光机查询 |
| 3 | 2026-11-20 | 队友 2 | `knowledge_base.json` | 保留 `kb_001~005` 不动，扩充到 30+ 条 openEuler 24.03 迁移故障，字段一致且限白名单 + `NONE` | 新增 39 条迁移、端口、权限、信号、资源故障条目（总计 44 条） | 逐条核对 openEuler 包名；将 9 条代码级/需人工决策条目改为 `NONE` 并跑结构校验；11-20 人工将 `kb_038` SIGILL 建议文案改为双架构表述（x86_64 / AArch64） |
| 4 | 2026-11-20 | 队友 2 | `openeuler_probe.py` & `ai_doctor.py` | 动态遍历 `kernel_events` 探针取证；DeepSeek 强制返回契约 C JSON + 白名单清洗 + 离线 RAG 兜底 + `diagnose_custom_command` | 生成动态探针分发、RAG 打分、云端/urllib 调用与离线推理代码 | 加超时与命令缓存、两道 RAG 防误命中门控、`_sanitize_actions` 清洗与真实事件参数覆盖模板；另修正三处 AI 初版缺陷：① `_missing_lib()` 原取"首个 .so + -ENOENT"，被解释器探测噪音（`_init.cpython-*.so`）带偏并建错软链，改为 stderr 点名优先 + 同族校验；② Case 5 曾因噪音与真故障同分而误判"缺 `libtinfo.so.6`"，加入"致命事件（bind/connect）清空缺失库判据"规则；③ `_event_target()` 由"取首个绝对路径"改为参数化 `errnos=(-13,-1)` 并跳过 `/tmp/euler_doctor_sandbox/`（队长与队友 3 独立命中，第三轮由队友 2 签收并补 7 条回归） |
| 5 | 2026-11-20 | 队友 2 | `run_chaos_case.py` | 新增 Case 6（降权绑 80 端口）与 Case 7（`SIGSEGV`），保留 Case 1~5 原样 | 生成两项高难度靶场故障触发代码 | 修正 `uid=65534`（nobody）+ `try/finally` 恢复、Case 7 改用 `ctypes.string_at(0)` 零 `gcc` 依赖，修复 Case 4/5 联调缺陷 |
| 6 | 2026-11-19 | 队友 3 | `web_server.py` | 按指令包 3A 升级 Web 急诊大屏：任意命令诊断、DeepSeek Key 弹窗、ECharts 压测图、修复动作风险卡片 | FastAPI 路由 + 单页前端骨架 + ECharts 配置 | 删除写死的"快 10 倍"文案，改为实测口径；风险分级配色与拦截提示由本人重写 |
| 7 | 2026-11-19 | 队友 3 | `cli.py` | 按指令包 3B 用 `rich` 做彩色终端诊断工具，支持 `run` / `rollback` / `tx` | 表格与面板渲染结构、参数解析骨架 | 补 `escape()` 防止 stderr 里的 `[TargetApp]` 被 rich 当作样式标记而崩溃 |
| 8 | 2026-11-21 | 队友 3 | `docs/ARM64_compatibility_report.md` | 按队长与队友 2 的核对结论统稿：删除与仓库事实冲突的表述，用队友 2 取证包填 x86_64 侧，AArch64 一律保留 `【待填】` | 变更清单结构、待填项归集表、口径提示段 | **逐条比对 `03_arch_scan.txt` 与 `01_env.txt` 后才动笔**；拒绝让 AI 以"合理估计"填任何 ARM64 数字，改为编写采集脚本 |
| 9 | 2026-12-06 | 队友 3 | `web_server.py`、`tests/test_web_and_cli.py`、`docs/DESIGN_DOC.md`、`docs/presentation/EulerDoctor_Defense/` | 补齐 Web 断网无 CDN 内联 CSS 兜底、20 项无 root 接口/CLI 单测、`DESIGN_DOC.md` 统稿与 17 页答辩 PPT | `gen_inline_css.py` / `make_offline_harness.py` 骨架、20 项 `TestClient` 用例、15 章设计文档结构与 SlideDSL 源文件 | 采用 `:where()` 零特异性兜底防覆盖 Tailwind；用无头 Chrome 模拟断网与窄屏验证；逐条核对日志与源代码后定稿 PPT |
| 10 | 2026-12-08 | 队长 | `edoctor/healer_sandbox.py`、`tests/test_leader_unit.py` | 加固 `CHMOD_FIX`/`WRITE_CONF` 空路径与相对路径校验、对齐全拦截 `BLOCKED` 状态返回，并编写无 root 跨平台单测 | 安全拦截计数分支补丁与 19 项 `unittest` 用例骨架 | 校准 Windows/Linux 跨平台 `errno` 与 `os.symlink` 差异，人工核查未破坏 `web_server.py` 与 `cli.py` 现有契约 D 兼容 |
| 11 | 2026-12-08 | 队长 | `scripts/leader_phase3_verify.sh`、`scripts/pre_push_check.py`、`packaging/` | 编写阶段三 x86_64 一键验收脚本、升级 RPM 文档打包列表并加固敏感文件扫描 | 脚本与合规检查增量代码 | 逐条核对 Git 远端与敏感目录规则，确保脚本纯 LF 且未引用未落盘路径 |
| 12 | 2026-12-08 | 队友 2 | `tests/test_ai_and_probe.py`、`docs/OS_TEACHING_GUIDE.md`、`docs/presentation/QA_defense_guide.md`、`packaging/` | 编写 50 条无 root 诊断/探针单测、5 个本科 OS 课程标准实验指导书与 15 问答辩 QA 手册，排查 RPM 安装后 `ModuleNotFoundError` | 单测用例骨架、教案与 QA 结构、外壳脚本及 `1.0.0-2` Spec 补丁 | 逐条构造真实事件序列与对抗样本；统一 Spec `/opt/euler-doctor` 前缀并在 openEuler 真机跑通 7/7、RPM 闭环与 10 张截图采集 |
| 13 | 2026-12-08 | 队友 2 | `edoctor/ai_doctor.py`、`edoctor/openeuler_probe.py`、`tests/test_ai_and_probe.py`、`scripts/precommit_check.sh` | 按沙箱同口径补齐 `_sanitize_actions()` 安全校验、前移探针噪音过滤至 `ctx` 写入前、增补 14 条回归单测与纯 LF 扩展扫描 | 路径规范化与前缀校验函数、噪音预筛分支与 14 条 `unittest` 用例 | 改用 `posixpath.normpath` 解决 Windows/Linux 跨平台路径误杀；显式排除 `.`/`..` 与 `/etc/ssh` 尾斜杠失配，剔除 `WRITE_CONF` 死逻辑并校验 `--cmd --heal` `BLOCKED`/`SKIPPED` 分支 |
| 14 | 2026-12-18 | 队长 | `start.sh`、`scripts/auto_start.py`、`edoctor/auto_doctor.py`、`edoctor/privileged_healer.py`、`tests/test_auto_doctor.py`、`tests/test_launcher.py`（commit `c695ff5`） | 【Antigravity】一键自动启动器、零命令行自主发现/多轮闭环与受控高权限修复 | 启动器脚本、自主急诊编排、高权限命令防火墙与单测骨架 | 审定受保护路径/核心包/关键进程护栏并编写无 root 单测 |
| 15 | 2026-12-18 | 队友 2 | `edoctor/ai_doctor.py`、`tests/test_ai_and_probe.py`、`docs/OS_TEACHING_GUIDE.md`、`docs/presentation/QA_defense_guide.md`（commits `f306606`/`28f4471`/`f8e317d`/`59c37f0`） | 【WorkBuddy/Claude】补齐事件排序与离线规划类型守卫、新增 12 条安全防线单测、扩充教学文档与 18 问答辩手册 | 类型守卫补丁、12 条回归单测、教学文档与 QA 增补稿 | 人工审查畸形输入边界与对抗用例，确保 76 条全绿 |
| 16 | 2026-12-18 | 队长 | `edoctor/auto_doctor.py`、`edoctor/privileged_healer.py`、`scripts/setup_openeuler.sh`、`tests/test_auto_doctor.py`、`tests/test_launcher.py`（commits `35112b2`/`aceca21`） | 【Antigravity】消除安装与自愈超时卡死、泛化跨框架（Electron/Qt/WebKit/GTK/Flutter/Python/Node/Shell）自愈能力并修复 Linux CI mock 递归问题 | 跨框架防超时逻辑改造与 CI 递归修复补丁 | 在 openEuler 实测验证防卡死逻辑并扩充单测至 168 条 |
| 17 | 2026-12-21 | 队友 3 | `docs/ARM64_compatibility_report.md`、`docs/images/arm64_0*.png`（8 张，commit `06aad7a`） | 封版收口：原 MacBook M4 不可用，改在 Windows x86_64 宿主机用 QEMU 11.2.0（TCG 软件模拟）跑官方 openEuler 24.03 LTS-SP4 aarch64 qcow2 镜像，复现 7 靶场并采集 8 张规范 PNG | 终端会话 typescript 渲染 PNG 脚本、`init=/bin/bash` 单用户初始化脚本、Web 三图 CDP 无头截图脚本 | 以本轮 aarch64 实跑为准（7/7 `BCC_KERNEL_EBPF`、`edoctor.cli run` Case 1 exit 0、20k `stat` 21.83×）；在 §8.1 如实注明 QEMU TCG 复现环境，与 M4 HVF 基线（9.93×）分列 |
| 18 | 2026-12-21 | 队友 3 | `tools/gen_inline_css.py`、`edoctor/web_server.py`、`tests/test_web_and_cli.py`、`docs/DESIGN_DOC.md` v1.1（commits `11a68e7`/`8bb0280`/`eb6fef8`） | 补齐全自主急诊面板工具类（183 规则并修 `.hidden`），为 `/api/auto/scan|run|launch` 与 `edoctor auto` 增补 12 条无 root 单测，统稿 `DESIGN_DOC.md` v1.1（§3.4 与 180 条单测矩阵） | CSS 审计补映射、12 条 `unittest` 用例骨架、`DESIGN_DOC.md` 章节修订 | `--audit` 未映射为 0；断网零 Console 报错；`test_web_and_cli.py` 扩至 32 条（全仓 180 条） |
| 19 | 2026-12-19 ~ 12-22 | 队长 / 队友 3 | `docs/presentation/EulerDoctor_Defense/EulerDoctor_Defense.pptx` | 【Antigravity】扩充 17 页答辩讲稿并整合 Apple M4 HVF 38s 实录视频与 ARM64 实证图至 20 页终版 PPT | 答辩 PPT 双语讲稿扩充与 ARM64 实证页整合 | 人工核验全部实测数据口径（区分 M4 HVF 9.93× 与 QEMU TCG 21.83×）、逐页版式与隐私脱敏 |
| 20 | 2026-12-22 | 队长 | `README.md`、`docs/`、`.gitignore`、`EulerDoctor_Defense.pptx` | 【Antigravity】合并队友 3 GitHub 封版提交、清理重复与内部草稿、回填 B 站演示视频链接、统一 180 条单测与 M4 HVF/QEMU TCG 双口径并修复 PPT 标注 | 合规审计脚本检查、三方合并冲突解决、文档与 PPT XML 文字标注精确更新 | 人工逐项确认删除清单、核验 B 站免登录播放、`--audit`/`--strict`/180 单测全绿 |

---

## 八、结论

本项目将 AI 定位为**编码加速器与文档助手**，而非方案决策者或数据来源。
所有对外声称的功能、性能与兼容性结论，均可追溯到本机实测记录。
团队愿就本说明中的任何条目提供原始对话记录、终端日志与提交历史以供核查。

---

## 九、队友 3 侧本轮（队长 v0.3 更新）AI 交互记录

> 以下为队友 3 本人可核实的真实交互，与第七节合并使用（第七节已按本节的 1~5 条与队长、队友 2 的原始记录统一编号）；
> 第 6~8 条为阶段二（2026-11-20 ~ 11-21）新增记录，覆盖本轮的接口加固、文档统稿与 ARM64 采集脚本；
> 第 9~14 条为 v0.6（2026-11-21 AArch64 实测轮）新增记录，**包含 AI 在虚拟机搭建中犯的错与纠正过程**。

| 序号 | 日期 | 成员 | 模块/文件 | Prompt 摘要 | AI 产出用途 | 人工修改要点 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 2026-11-19 | 队友 3 | `web_server.py` | 按指令包 3A 升级 Web 急诊大屏：任意命令诊断、Key 弹窗、ECharts 压测图、修复动作卡片 | FastAPI 路由 + 单页前端骨架、ECharts 配置 | 删除写死的"快 10 倍"数字，改为实测口径；风险等级配色与拦截提示由本人重写 |
| 2 | 2026-11-19 | 队友 3 | `cli.py` | 按指令包 3B 用 rich 做彩色终端诊断工具，支持 `run` / `rollback` | 表格与面板渲染结构、参数解析骨架 | 补 `escape()` 防止 stderr 中 `[TargetApp]` 被当作 rich 标记而崩溃 |
| 3 | 2026-11-19 | 队友 3 | `web_server.py` / `cli.py` | 队长下发 `ebpf_tracer.py`、`healer_sandbox.py` v0.3 后，要求适配新字段与新函数 | 字段归一函数 `_normalize_bench` / `_normalize_heal`、`env_patch` 注入重跑、`/api/transactions` 与 `cli tx` | 逐字段比对新版返回体；确认 `strace` 缺失时不得用经验倍率伪造柱状数据 |
| 4 | 2026-11-19 | 队友 3 | `scripts/setup_openeuler.sh` | 把 bpfcc 导入与内核头文件小版本不一致问题在装环境阶段提前暴露 | 自检脚本段落 | 改为 `kernel-devel-$(uname -r)` 精确安装 + 三段自检（BCC 导入 / 内核构建目录 / 项目导入与探针挂载） |
| 5 | 2026-11-19 | 队友 3 | 两份 docs | 按指令包 3C 生成 ARM64 适配报告与 AI 使用披露 | 章节框架与表格结构 | **所有实测数字、截图、通过率保留【待填】**，未由 AI 编造任何性能数据 |
| 6 | 2026-11-21 | 队友 3 | `web_server.py` | 队友 2 指出 `/api/heal/{case_id}` 缺少服务端 `NONE` 拦截（直接 `curl` 会拿到 `HEALED`）；要求补服务端判定并在压测栏加"2 万次 `stat`"一键预设 | `api_heal` 的 `SKIPPED` 判定分支、压测预设按钮与 `runBenchmark(cmdOverride)` 改造 | 判定条件改为按 `actions_taken` 实际文案识别（而非重复跑一次 AI 诊断）；预设命令按 04 §2.3 的 20k `stat` 原样落地 |
| 7 | 2026-11-21 | 队友 3 | 两份 docs 统稿 | 把队长与队友 2 的核对结论（3 处矛盾表述 + 1 处已失效限制）一次性改完，并补 20k `stat` 三轮中位数 | 变更记录表（第十节）、待填项归集表、口径提示 | 逐条核对 `03_arch_scan.txt` / `06_benchmark.txt` 原始值；发现 v0.4 混用"单轮"与"中位数"两种口径后统一为后者 |
| 8 | 2026-11-21 | 队友 3 | `docs/tools/t3_arm64_evidence.sh` | 把 04 §2.3 要求的 ARM64 采集动作（环境、7 靶场、压测、事务）收敛成一次可跑完的脚本，并直接打印可粘贴的表格行 | 脚本骨架、日志切分与 Markdown 表格打印 | 去掉一切"如果取不到就填默认值"的兜底，取不到即打印 `【待填】` 并置非零退出码，防止空数据流入文档 |
| 9 | 2026-11-21 | 队友 3 | 运行环境（非仓库） | "本机没有虚拟机环境，帮我装一下" → 要求 AI 在自己机器上把 aarch64 openEuler 跑起来 | 下载 UTM 5.0.9 与 openEuler 镜像、校验 SHA256、给出创建步骤 | **人工发现 AI 的第一版方案（UTM 图形向导）无法由 Agent 完成**：本机 `sudo` 不可用、也没有图形操作权限；改走命令行 QEMU + 官方 qcow2 镜像，全程可脚本复现 |
| 10 | 2026-11-21 | 队友 3 | `~/EulerDoctor-VM/bin/qemu_launch.c` | UTM 只提供 `qemu-aarch64-softmmu.framework`（dylib，不能直接 exec），要求写一个最小 launcher | 约 20 行 C 代码：`dlopen` + `dlsym("qemu_init"/"qemu_main_loop")` + ad-hoc 签名带 `com.apple.security.hypervisor` | 人工核对导出符号、验证 `-accel help` 有 `hvf`、`HVF: in-kernel GICv3` 真实生效后才继续 |
| 11 | 2026-11-21 | 队友 3 | 虚拟机初始化（非仓库） | 虚拟机起得来但 SSH 不通：cloud-init 的 NoCloud 种子盘未被识别 | 排错清单（换 vfat 种子盘 / 串口接管 / `init=/bin/bash`） | 最终采用双向串口 + `init=/bin/bash` 接管；并定位到真正原因是 `/home/student` 权限为 `rwxrwxrwx`，被 sshd 的 StrictModes 拒绝公钥——**AI 首轮判断"是 cloud-init 没跑"只对了表象** |
| 12 | 2026-11-21 | 队友 3 | `edoctor/ai_doctor.py`（他人文件） | "Case 3 诊断结果正确，但处方去 chmod `libtinfo.so.6` 了，为什么？" | 定位到 `_event_target()` 取"第一条绝对路径事件"，被启动期 `-ENOENT` 噪声抢先；给出权限事件优先 + 跳过沙箱路径的 diff | 人工判定这是**真缺陷而非 ARM64 环境问题**（事件顺序依赖，x86_64 同样可能中招）、限定只改 1 个函数、修复前后各跑一轮 7 靶场回归 |
| 13 | 2026-11-21 | 队友 3 | `docs/tools/t3_arm64_evidence.sh` | 脚本自身误报：① `bcc` 检查在 24.03 上永远是 FAIL（模块叫 `bpfcc`）；② errno 列把噪声取成了主因 | 两处修正方案 | 改为 `bcc`/`bpfcc` 双名探测；errno 改为按表格行格式取**末行**（真正的致命事件）并输出 target 便于人工核对 |
| 14 | 2026-11-21 | 队友 3 | 两份 docs | 把 7 靶场结果、两轮压测、环境信息回填进报告 v0.6 | 表格填充与措辞 | 逐处对照 `docs/logs/` 的文件名，**没有任何一个数字来自 AI 推算**；对"没有 UI 截图"这件事如实写进已知限制，而不是用示意图凑数 |

---

> **封版终稿核对完成（2026-12-22）**：三方阶段一至封版（含 2026-12-21 队友 3 `eb6fef8` 补录与 12-22 最终合拢）全部交互记录及复核结论已全部并入正文，严格落实“不得隐瞒、不得虚增”原则。

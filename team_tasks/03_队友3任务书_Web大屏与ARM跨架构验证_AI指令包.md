# 队友 3 任务书：Web 可视化急诊大屏、ARM64 双架构验证与文档统稿（含 AI 指令包）

* **负责人**：队友 3（`MacBook M4 / 16G` + VMware Fusion / UTM `openEuler 24.03 LTS aarch64`）
* **独占负责的文件（只改这些文件，绝不改动队友 1 和队友 2 的代码文件）**：
  1. `edoctor/web_server.py`（Web 可视化急诊大屏后端接口 + 前端炫酷界面）
  2. `edoctor/cli.py`（彩色终端命令行工具 `edoctor`）
  3. `docs/ARM64_compatibility_report.md`（Mac M4 ARM64 双架构适配测试报告）
  4. `docs/AI_usage_disclosure.md`（大赛强制要求的 AI 工具使用披露报告）
* **必须遵守的总规范**：请先通读 `team_tasks/00_团队协作与接口总规范.md`，前端页面调用的接口数据全部以该规范为准。

---

## 第一部分：MacBook M4 环境搭建指南（核心加分王牌！）

> [!TIP]
> **为什么你的 MacBook M4 是全队的杀手锏？**
> 队长和队友 2 都是 Intel/AMD x86 电脑，而你的 **M4 芯片是原生 ARM64 (AArch64) 架构**——这正是国产信创和 openEuler 最看重的鲲鹏生态架构！只要我们在你的 Mac 上把项目也跑通，答辩时就能直接亮出 **“x86_64 + AArch64 异构双架构原生适配”** 的王炸成果！

1. 在 Mac 上安装免费的虚拟机软件 **UTM**（或个人免费版 **VMware Fusion**）；
2. 前往 openEuler 官网下载 **`openEuler 24.03 LTS (aarch64 架构)`** 镜像；
3. 创建虚拟机（分配 `4 核 CPU + 4GB 内存 + 40GB 硬盘` 即可，不用装图形桌面，选 Minimal Install 最快）；
4. 装好后把队长发来的项目传进去，运行 `bash scripts/setup_openeuler.sh`；
5. 记录运行过程中遇到的一切架构差异（如 `/usr/lib64` 下库路径、eBPF 编译参数在 ARM64 下的表现等）并截图保存！

---

## 第二部分：队友 3 的 4 项具体任务与交付标准

### 任务 1：升级 `edoctor/web_server.py`（打造评委一眼惊艳的 Web 急诊大屏）
在现有基础上，增加 **4 个核心升级点**：
1. **顶部新增【任意自定义命令诊断栏】**：
   * 用户可以在输入框输入任何 Linux 命令（例如 `python3 test.py` 或 `ls /bad_path`），点击“启动内核诊断”调用后端 `POST /api/diagnose_custom`，实时抓取报错并生成通用修复方案！
2. **右上角新增【DeepSeek API Key 设置弹窗】**：
   * 支持用户在网页前端填一次 DeepSeek Key（仅保存在浏览器 `localStorage` 并在请求时传给后端），方便评委或队友零命令行配置切换云端大模型。
3. **新增【eBPF vs 传统 `strace` 性能对比图（ECharts）】**：
   * 在页面左下角或独立标签页增加一个“⚡ 性能压测对比”按钮，调用后端 `GET /api/benchmark`（底层调队长的 `run_benchmark_vs_strace`），用 **ECharts** 实时画出柱状对比图（展示 `EulerDoctor` 比传统 `strace` 快 10 倍以上且内核损耗 `< 2%`）。
4. **增强【修复动作预览与事务记录】**：
   * AI 诊断处方下面直接把 `repair_actions` 卡片列出来，显示风险等级（`LOW` 绿标 / `MEDIUM` 黄标），点【一键执行沙箱自愈】后调后端通用修复接口 `POST /api/heal_custom` 并立刻重跑验证是否变绿成功。

### 任务 2：新建 `edoctor/cli.py`（极客感十足的彩色终端 CLI 工具）
* **要做什么**：用 `rich` 库实现命令行模式，支持：
  * `python3 -m edoctor.cli run "python3 my_app.py"` —— 在黑窗口里用彩色表格打印 eBPF 抓取结果、AI 诊断处方，并询问 `[y/N] 是否立即执行安全沙箱修复并重跑？`。

### 任务 3：完成 `docs/ARM64_compatibility_report.md`（双架构实测报告）
* **要做什么**：整理在 MacBook M4 `openEuler aarch64` 虚拟机上安装部署、运行 Case 1~7 以及运行 `benchmark` 对比测试的全部截图、终端日志与硬件架构适配说明。

### 任务 4：汇总编写 `docs/AI_usage_disclosure.md`（大赛强制合规文档）
* **要做什么**：按照竞赛官方要求，把三名同学开发期间使用的 AI 工具（Antigravity、DeepSeek）、各模块对应的 Prompt 思路以及人工审核验证过程整理成正式表格与章节，避免答辩时因未披露 AI 使用情况被扣分！

---

## 第三部分：直接复制喂给你的 AI（Antigravity / DeepSeek）的提示词指令包

> 💡 **操作方法**：先把你收到的项目放进你的电脑，再依次把下面指令发给你的 AI 生成对应文件。

### 指令包 3A（用于让 AI 升级 `edoctor/web_server.py`）
```text
请你帮我全面升级 `edoctor/web_server.py`，严格遵守 `team_tasks/00_团队协作与接口总规范.md` 中的前后端数据契约。

具体要求：
1. 后端 FastAPI 接口新增与升级：
   - 保留 `/api/cases`、`/api/diagnose/{case_id}`、`/api/heal/{case_id}`、`/api/rollback/{case_id}`（支持请求体传可选的 `api_key`）。
   - 新增 `POST /api/diagnose_custom`：接收 JSON `{"cmd": "...", "api_key": "..."}`，调用 `edoctor.ai_doctor.diagnose_custom_command(cmd, api_key)` 返回完整诊断与 `repair_actions`。
   - 新增 `POST /api/heal_custom`：接收 JSON `{"cmd": "...", "actions": [...], "tx_id": "..."}`，调用 `edoctor.healer_sandbox.execute_repair_actions` 执行通用修复，随后立即用 `edoctor.ebpf_tracer.run_with_ebpf_trace` 重跑验证，返回修复动作与重跑结果。
   - 新增 `POST /api/rollback_tx/{tx_id}`：调用 `healer_sandbox.rollback_transaction(tx_id)`。
   - 新增 `POST /api/benchmark`：接收 JSON `{"cmd": "python3 -m chaos_lab.run_chaos_case 1"}`，调用 `ebpf_tracer.run_benchmark_vs_strace` 返回耗时间与加速比（若队长还没写完该方法，先捕获 ImportError 并返回一组带说明的模拟/本地计时兼容数据，保证前端不报错）。
2. 前端单页 HTML 界面升级（使用 TailwindCSS + ECharts CDN）：
   - 保持深色科技感主题。
   - 顶部增加【任意命令诊断控制台】输入框（例如可填 `ls /no_such_file` 或 `python3 ...`）+“启动内核追踪诊断”按钮，以及“🔑 配置 DeepSeek API Key”设置按钮（存浏览器 localStorage）。
   - 保留左侧“故障靶场 (Chaos Lab)”卡片列表（从 `/api/cases` 动态拉取，自动支持 Case 1~7）。
   - 新增“⚡ eBPF vs strace 内核开销对比”模块：点击“运行实时压测”按钮后，用 ECharts 绘制并排柱状图展示耗时对比。
   - 右侧 AI 诊断处方卡片中，清晰渲染出 `repair_actions` 列表及风险标签，并支持对自定义命令执行【一键沙箱自愈并重跑】和【回滚该事务】。

请直接修改 `edoctor/web_server.py` 并保证无外部构建依赖（纯单文件 HTML+JS 即可）。
```

### 指令包 3B（用于让 AI 新建 `edoctor/cli.py`）
```text
请你帮我新建 `edoctor/cli.py` 文件，打造一个基于 `rich` 库的彩色命令行诊断工具，严格遵守 `team_tasks/00_团队协作与接口总规范.md`。

功能要求：
1. 支持子命令 `run <command>`，例如：`python3 -m edoctor.cli run "python3 -m chaos_lab.run_chaos_case 1"`。
2. 执行流程：
   - 使用 rich.console 的 spinner 动画提示“正在挂载 openEuler eBPF 内核探针追踪进程...”；
   - 调用 `diagnose_custom_command` 获取追踪与诊断结果；
   - 用 `rich.table.Table` 漂亮地打印出 eBPF 捕获到的异常系统调用表格（PID、进程名、Syscall、目标、错误码）；
   - 用 `rich.panel.Panel` 打印 AI 根因诊断与建议修复动作列表；
   - 若存在 `repair_actions`，交互式提示用户：`是否立即执行安全沙箱修复并重新验证？[y/N]`；用户输入 y 后调用 `execute_repair_actions` 并重跑命令验证是否变为退出码 0，同时告知可用于回滚的 `tx_id`。
3. 支持子命令 `rollback <tx_id>` 回滚指定修复事务。
```

### 指令包 3C（用于让 AI 生成 `docs/ARM64_compatibility_report.md` 和 `docs/AI_usage_disclosure.md` 框架）
```text
请帮我生成两个比赛所需的正式 Markdown 文档模板（内容要符合全国大学生计算机系统能力大赛标准，预留好让我填实测截图和数据的地方）：
1. `docs/ARM64_compatibility_report.md`：《EulerDoctor 跨架构适配报告（x86_64 与 AArch64/ARM64）》，包含测试环境对比表（i9 x86_64 vs MacBook M4 openEuler 24.03 aarch64）、BCC eBPF 探针在双架构上的适配分析、实测 Case 1~7 通过率记录表。
2. `docs/AI_usage_disclosure.md`：《人工智能（AI）辅助开发工具使用披露说明》，严格符合 OSComp 官方赛制规范，包含：使用的工具名称（Antigravity IDE、DeepSeek API）、三人各模块 AI 辅助分工明细表、Prompt 设计原则以及团队对生成代码的安全性审查和沙箱白名单校验机制。
```

---

## 第三部分：队友 3 的验收标准与交付物

* **验收标准**：
  1. 在你的 Mac M4 openEuler (aarch64) 虚拟机里能够正常打开 Web 控制台（`http://虚拟机IP:8000`），输入框输入任意错误命令能够正常抓错；
  2. 点击页面上的“⚡ 压测对比”能正常绘制出 ECharts 柱状图；
  3. 终端运行 `python3 -m edoctor.cli run "ls /not_exist"` 彩色面板正常显示并支持交互修复。
* **交付物**：
  * `edoctor/web_server.py`、`edoctor/cli.py`
  * `docs/ARM64_compatibility_report.md`（填入真实截图和 ARM64 实测数据）
  * `docs/AI_usage_disclosure.md`（收集齐队长和队友 2 的 AI 使用笔记后填表定稿）

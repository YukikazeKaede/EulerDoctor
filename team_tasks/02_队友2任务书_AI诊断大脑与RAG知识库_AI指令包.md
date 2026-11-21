# 队友 2 任务书：openEuler 环境探针、RAG 知识库、DeepSeek 智能体与故障靶场（含 AI 指令包）

* **负责人**：队友 2（`i7-13900HX / 16G` + VMware `openEuler 24.03 LTS x86_64`）
* **独占负责的文件（只改这些文件，绝不改动队友 1 和队友 3 的文件）**：
  1. `edoctor/knowledge_base.json`（跨发行版故障与 openEuler 包名映射 RAG 知识库）
  2. `edoctor/openeuler_probe.py`（动态环境探针：实时调 `dnf` / `ldconfig` / `ss` / `sestatus` 取证）
  3. `edoctor/ai_doctor.py`（DeepSeek API 动态诊断推理引擎 + 支持任意命令的通用诊断入口）
  4. `chaos_lab/run_chaos_case.py`（扩充典型故障靶场至 6~8 个真实场景，含段错误 `SIGSEGV` 与命令缺失场景）
* **必须遵守的总规范**：请先通读 `team_tasks/00_团队协作与接口总规范.md`，严格遵守【契约 B】与【契约 C】的字段名称。

---

## 第一部分：队友 2 的 4 项具体任务与交付标准

### 任务 1：扩充 `edoctor/knowledge_base.json`（从 5 条扩充至 30+ 条高频案例）
* **要做什么**：整理 Linux / openEuler 上最常见、从 Ubuntu/CentOS 迁移时最容易踩坑的 30 条以上的报错映射，例如：
  * 动态库版本差异：`libssl.so.1.1`、`libcrypto.so.1.1`、`libncurses.so.5`、`libtinfo.so.5`、`libstdc++.so.6`、Python `libpython3.x`；
  * 编译/运行依赖缺失：`libGL.so.1`、`libX11.so.6`、`libz.so.1`、缺失命令 `gcc` / `make` / `cmake`；
  * 权限与安全机制：`-EACCES`、`-EPERM`（非 root 绑定 `<1024` 端口）、SELinux 拦截；
  * 常见崩溃信号：`SIGSEGV (-11)`、`SIGABRT (-6)`、`SIGILL (-4)`。
* **交付标准**：保持与现有 `knowledge_base.json` 完全一致的 JSON 字段结构，能被 `json.load()` 正常解析无语法错误。

### 任务 2：把 `edoctor/openeuler_probe.py` 升级为真正的“动态系统探针”
* **要做什么**：不能再写死 `if "libffi.so.7"` 这种固定判断！而是遍历 eBPF 传来的 `kernel_events` 列表，做到“见招拆招”：
  1. 遇到任意缺失的 `.so` 文件（`syscall == "openat"` 且 `errno_code == -2` 且文件名含 `.so`）：
     * 自动执行 `ldconfig -p | grep <库基名>` 看本机有没有高版本（比如缺 `.so.7` 但本机有 `.so.8`）；
     * 若本机没有，自动执行 `dnf provides "*/<库名>"`（加 8 秒超时保护）查询 openEuler 官方软件源里到底属于哪个 RPM 包！
  2. 遇到任意端口占用（`syscall == "bind"` 且 `errno_code == -98`）：提取出端口号，自动执行 `ss -tulnp | grep :<端口号>` 查明究竟是哪个 PID 和程序名占了端口；
  3. 遇到任意权限拒绝（`errno_code == -13` 或 `-1`）：自动执行 `ls -ld <目标路径>`、`id` 和 `getenforce 2>/dev/null || echo Disabled` 检查属主、权限位与 SELinux 状态；
  4. 从 `edoctor/knowledge_base.json` 中按关键字和错误码进行动态匹配检索（RAG），返回最相关的前 3 条知识条目。

### 任务 3：升级 `edoctor/ai_doctor.py`（真正打通 DeepSeek + 任意自定义命令诊断）
* **要做什么**：
  1. 接收参数中的 `api_key`（如果页面传了就用页面的，没传再读环境变量 `DEEPSEEK_API_KEY`）；
  2. 优化发给 DeepSeek 的 System Prompt，强制大模型严格返回符合【契约 C】的 JSON（必须包含 `root_cause`, `mechanism_analysis`, `fix_plan`, `safety_note`, `repair_actions` 数组，且 `repair_actions` 中的 `action_type` 只能使用沙箱白名单动作）；
  3. **新增任意命令通用诊断接口**：`diagnose_custom_command(cmd_str: str, api_key: str = "") -> Dict[str, Any]`，使用 `shlex.split(cmd_str)` 拆解命令并交给 `run_with_ebpf_trace` 追踪，再跑探针和 AI 诊断；
  4. **保留离线兜底引擎**：哪怕没有填 DeepSeek API Key，也要能结合 `probe_openeuler_context` 动态查到的结果 + `knowledge_base.json` 自动组装出可用的 `repair_actions`，保证断网环境下照样演示成功！

### 任务 4：升级 `chaos_lab/run_chaos_case.py`（新增第 6、7 个高难度故障靶场）
* **要做什么**：在现有 5 个靶场基础上，再加 2 个特别有说服力的靶场：
  * **Case 6**：非特权用户尝试绑定低位特权端口 `80` 触发内核 `-EACCES / -EPERM`；
  * **Case 7**：C 语言指针越界触发内核 `SIGSEGV (11)` 段错误崩溃，测试 eBPF 信号捕获探针和 AI 对段错误的分析能力。

---

## 第二部分：直接复制喂给你的 AI（DeepSeek / Antigravity）的提示词指令包

> 💡 **操作方法**：按任务顺序，把下面的整段文字复制发给你的 AI，让 AI 每次只改一个文件，改完立刻在你的 openEuler 虚拟机里运行测试！

### 指令包 2A（用于让 AI 扩充 `edoctor/knowledge_base.json`）
```text
请帮我扩充 EulerDoctor 项目的本地知识库文件 `edoctor/knowledge_base.json`。
要求：
1. 先读取现有的 `edoctor/knowledge_base.json`，保留原有的 kb_001 ~ kb_005 五条数据不要改动。
2. 在其基础上扩充至 30 条以上真实、高频的 openEuler 24.03 LTS 软件运行与跨发行版（Ubuntu/CentOS -> openEuler）迁移故障知识条目。
3. 必须覆盖以下几大类：
   - 动态库缺失（如 libssl.so.1.1, libcrypto.so.1.1, libncurses.so.5, libtinfo.so.5, libGL.so.1, libstdc++.so.6, libpython3.8.so.1.0 等）
   - 权限与安全拦截（-EACCES, -EPERM，绑定 80/443 低位端口失败，SELinux 拦截，脚本缺少 +x 执行权限）
   - 网络与端口冲突（-EADDRINUSE, -ECONNREFUSED，常见如 3306 MySQL / 6379 Redis / 8080 端口冲突）
   - 系统资源与崩溃信号（SIGSEGV 段错误，SIGKILL OOM 被杀，ENOSPC 磁盘满）
4. 严格保持每条数据的 JSON 字段与现有结构完全一致：
   id, keyword, errno_code, ubuntu_pkg, openeuler_pkg, symptom, best_practice, repair_action_template (内部含 action_type, params, risk_level)。
   其中 action_type 只能从以下 6 个白名单里选：SYMLINK_LIB, DNF_INSTALL, CHMOD_FIX, KILL_PORT_PID, WRITE_CONF, START_MOCK_SERVICE（如果是只能人工排查的代码bug如 SIGSEGV，可设为 NONE）。
5. 输出合法、格式整齐的完整 JSON 文件。
```

### 指令包 2B（用于让 AI 升级 `edoctor/openeuler_probe.py`）
```text
请你帮我重构升级 `edoctor/openeuler_probe.py`，严格遵守 `team_tasks/00_团队协作与接口总规范.md` 中的【契约 B】。

具体要求：
1. 从同目录读取 `edoctor/knowledge_base.json` 作为本地 RAG 知识库，不再写死在 Python 字典里。
2. `probe_openeuler_context(trace_result: Dict[str, Any]) -> Dict[str, Any]` 必须支持动态遍历 `trace_result["kernel_events"]` 与 `stderr`，对任意陌生程序进行真实探测：
   - 当发现任何缺失 `.so` 动态库事件（openat 返回 -2 且 target 含 `.so`）时：提取出库名（如 libfoo.so.1）和基名（libfoo.so），先查 `ldconfig -p | grep <基名>` 找本机是否有兼容高版本；如果本机完全没有，再带 6 秒超时执行 `dnf provides "*/<库名>"`（若 dnf 耗时或无网失败需捕获 TimeoutExpired 安全兜底）查出 openEuler RPM 包名。
   - 当发现任何端口占用事件（bind 返回 -98 / EADDRINUSE）时：从 `ev["target"]` 或 `stderr` 正则提取端口号，执行 `ss -tulnp | grep :<端口号>` 抓出真实占用的进程 PID 和名称。
   - 当发现任何权限不足事件（-13 EACCES 或 -1 EPERM）时：执行 `ls -ld <target>`、`whoami` 和 `getenforce 2>/dev/null || echo Disabled` 收集权限上下文。
   - 根据错误关键字、syscall 和 errno_code，从 `knowledge_base.json` 检索匹配度最高的前 3 条填入 `rag_matches`。
3. 返回结构必须严格包含：`os_pretty_name`, `kernel_arch`, `system_evidence` (字符串列表), `rag_matches` (字典列表)。
```

### 指令包 2C（用于让 AI 升级 `edoctor/ai_doctor.py`）
```text
请你帮我升级 `edoctor/ai_doctor.py`，严格遵守 `team_tasks/00_团队协作与接口总规范.md` 中的【契约 C】。

具体要求：
1. 完善 `generate_ai_diagnosis(trace_data, probe_data, api_key: str = "")`：
   - 优先使用传入的 `api_key`，若为空则读取环境变量 `DEEPSEEK_API_KEY`。
   - 调用 DeepSeek API (`base_url="https://api.deepseek.com"`, `model="deepseek-chat"`) 时，System Prompt 明确要求只返回 JSON，包含字段：`root_cause`, `mechanism_analysis`, `fix_plan`, `safety_note`, `repair_actions`。
   - 严格约束大模型生成的 `repair_actions` 数组元素格式为 `{"action_type": "...", "params": {...}, "risk_level": "LOW|MEDIUM"}`，且 `action_type` 只能是 `SYMLINK_LIB`, `DNF_INSTALL`, `CHMOD_FIX`, `KILL_PORT_PID`, `WRITE_CONF`, `START_MOCK_SERVICE` 之一。
   - 若未配置 `api_key` 或网络超时，必须平滑降级到本地规则+RAG 兜底引擎：根据 `probe_data["rag_matches"]` 和 `probe_data["system_evidence"]` 自动生成准确的诊断文本和对应的 `repair_actions`（比如从 ldconfig 结果里自动抽高版本路径生成 SYMLINK_LIB 动作）。
2. 保留 `diagnose_and_optionally_heal(case_id: int, auto_heal: bool = False, api_key: str = "")`。
3. 新增任意自定义命令诊断入口：
   def diagnose_custom_command(cmd_str: str, api_key: str = "") -> Dict[str, Any]:
   使用 `shlex.split(cmd_str)` 解析命令（需做空命令校验），调用 `run_with_ebpf_trace` -> `probe_openeuler_context` -> `generate_ai_diagnosis`，返回完整诊断结果字典，且可继续配合 `healer_sandbox.execute_repair_actions` 执行修复。
4. 更新命令行 CLI 参数：支持 `--cmd "python3 xxx.py"` 运行任意命令诊断，同时保留 `--case 1..7`、`--heal`、`--rollback`。
```

### 指令包 2D（用于让 AI 扩充 `chaos_lab/run_chaos_case.py`）
```text
请帮我在 `chaos_lab/run_chaos_case.py` 中新增 Case 6 和 Case 7 两个真实故障靶场：
- Case 6：非特权用户（使用 os.seteuid(65534) 降权后）尝试绑定 80 特权端口，真实触发内核 bind() 返回 -EACCES/-EPERM 异常。
- Case 7：通过 Python ctypes 加载 libc 或内置一段短 C 代码（在存在 gcc 时自动编译，或用 ctypes 操作空指针地址 `ctypes.string_at(0)`），在运行过程中真实触发内核 SIGSEGV (11) 段错误崩溃，用于验证 eBPF 对崩溃信号的捕获与 AI 代码调试建议。
请在 CHAOS_CASES 字典和 run_case() 中补齐这两个案例，并保证原来的 Case 1~5 完全不变。
```

---

## 第三部分：队友 2 的验收标准与交付物

* **验收标准**：
  1. 用命令 `python3 -m edoctor.ai_doctor --cmd "ls /not_exists_xyz"` 能正常跑通追踪、探测并输出中文诊断结果；
  2. 配置一个真实 DeepSeek API Key（`export DEEPSEEK_API_KEY="sk-..."`）运行任意报错命令时，能返回合法的 `repair_actions` JSON 数组；不配置 API Key 时也能离线自动兜底返回结果；
  3. 7 个靶场案例全部能在终端单独触发报错。
* **交付物**：
  * 更新后的 4 个文件：`edoctor/knowledge_base.json`、`edoctor/openeuler_probe.py`、`edoctor/ai_doctor.py`、`chaos_lab/run_chaos_case.py`；
  * 记录你使用 DeepSeek 写代码和调试 Prompt 的笔记，发给队友 3 汇总进披露文档。

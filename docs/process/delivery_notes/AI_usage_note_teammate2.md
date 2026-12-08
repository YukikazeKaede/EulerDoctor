# 队友 2 · AI 辅助开发记录（提交给队友 3 汇总进 `docs/AI_usage_disclosure.md`）

> 用途：大赛强制要求披露 AI 工具使用情况。本文按"哪个文件 / 用什么 Prompt / AI 产出了什么 / 人工怎么审"记录，队友 3 可直接摘进披露文档的表格。

## 一、使用的工具

| 工具 | 用途 | 使用范围 |
| :--- | :--- | :--- |
| WorkBuddy（Agent 模式，底层 DeepSeek V4.1-Flash） | 代码生成、重构、自测脚本编写、缺陷排查 | 本人名下 4 个文件 |
| DeepSeek API（`deepseek-chat`） | **被诊断对象本身**：作为 EulerDoctor 的推理引擎 | 项目运行时依赖，非开发工具 |

> 注意区分：DeepSeek API 既是开发辅助工具，也是参赛作品的功能组件（EulerDoctor 调用它做根因分析）。披露文档里建议分两栏写，避免评委误解。

## 二、按文件的 AI 使用明细

| 文件 | Prompt 要点 | AI 产出 | 人工审查与修改 |
| :--- | :--- | :--- | :--- |
| `knowledge_base.json` | "保留 kb_001~kb_005 不动，扩充到 30 条以上 openEuler 24.03 迁移故障，字段结构与现有完全一致，action_type 只能取 6 个白名单 + NONE" | 39 条新条目（库缺失、命令缺失、端口、权限、信号、资源） | 逐条核对 openEuler 包名（如 `zlib` 而非 Ubuntu 的 `zlib1g`、`ncurses-libs` 而非 `libncurses5`）；把 libpython3.8、SIGSEGV、SIGABRT、SIGILL、SIGKILL、ENOSPC、SELinux 共 9 条从"硬修"改为 `NONE`，理由是代码缺陷/需人工决策；编写程序校验字段集合与白名单 |
| `openeuler_probe.py` | "不许写死 if libffi.so.7，遍历 kernel_events 见招拆招：缺 .so 走 ldconfig→dnf provides，端口占用走 ss，权限走 ls -ld+id+getenforce，RAG 取 top3" | 初版探针骨架 + 各类取证分支 | 人工补充：命令级超时（3s/8s）与结果缓存；`_probe_privileged_port` 的 CAP_NET_BIND_SERVICE 判定；证据长度截断（600 字符/14 条）；**两道 RAG 防误命中规则**——通用 -ENOENT 必须有关键字支撑，`Permission denied`/`bad interpreter` 做上下文门控（要求出现 execve / shebang 线索）。后者是实测发现 bind 场景误带 kb_033 后补的 |
| `ai_doctor.py` | "严格返回契约 C 的 JSON，repair_actions 只能白名单动作，无 Key 时用 RAG 兜底自动拼动作，新增 diagnose_custom_command" | 云端调用 + 本地兜底 + CLI 骨架 | 人工补充：`_sanitize_actions` 二次清洗（模型返回 `RM_RF` 也能拦住）；`openai` SDK 失败后改用 `urllib` 重试一次的降级链；兜底引擎用**真实事件参数覆盖模板参数**（软链目标取探针实际找到的路径）；"知识库无命中但探针找到同族库仍可软链"的补充分支 |
| `run_chaos_case.py` | "新增 Case 6（seteuid 65535 绑 80）和 Case 7（ctypes 触发 SIGSEGV），Case 1~5 不变" | 两个新案例 | 人工修正：任务书写 65534（实际是 nobody 的 uid，65535 是 no-user），改为 65534 并用 `try/finally` 恢复 euid；Case 7 选择 `ctypes.string_at(0)` 而非编译 C，避免最小化安装无 gcc；补 `--list` |
| `web_server.py`（队友 3 名下，**仅文案**） | "把底部性能面板的占位值 `15x~45x` / `<1.8%` 换成本次实测值" | 三行实测数字 + 一行实测条件脚注 | 人工核对：数值取自 `run_benchmark_vs_strace` 实际输出（64.56 / 110.36 / 1316.52 / 11.93x），未改任何接口、路由或前端逻辑；交付前需知会队友 3 |

## 三、AI 辅助的边界（答辩可讲）

1. **AI 不直接改系统。** 所有诊断输出都要过 `_sanitize_actions` 白名单校验，最终执行权在 `healer_sandbox` 的事务沙箱里，且每次修改都有 tx 快照可回滚。
2. **AI 不确定就认怂。** System Prompt 明确要求：程序缺陷（SIGSEGV/SIGABRT/SIGILL）、SELinux 策略、Python ABI 不兼容、磁盘满，一律返回 `action_type: NONE`，不允许编造路径去改系统。
3. **生成代码必须过自测。** 四个文件都跑了语法编译 + 契约字段校验 + 7 组场景的端到端演练（含"模型返回越权动作""模型返回非 JSON"两类对抗性用例）。

## 四、可引用的验证证据

- 知识库：44 条、字段集合零差异、白名单全合规、kb_001~005 与原版逐字段一致
- 靶场：Case 1~5 与原始包逐行比对完全一致，新增 Case 6/7 字段完整
- 真机验收：openEuler 24.03 LTS-SP4 上 7/7 靶场全绿，全部 `BCC_KERNEL_EBPF`，Case 7 捕获 `-11`
- 自愈闭环：Case 1 / Case 5 修复后重跑 `exit=0`，回滚均返回 `ROLLED_BACK` 且现场无残留；Case 6 / Case 7 明确拒绝自愈且沙箱无任何改动记录
- 性能：2 万次 `stat` 负载下，eBPF 110.36ms（+70.94%）vs strace 1316.52ms（慢 20.4x），加速比 11.93
- 云端与降级：真实 Key 下 `fallback=false`；无效 Key 下 `fallback=true` 且退出码 0、处方不变
- 探针：6 组模拟事件 `rag_matches[0]` 全部命中预期条目
- 诊断：云端正常 / 越权返回 / 非 JSON / 无 Key 四条路径均按预期表现
- 兼容：`diagnose_and_optionally_heal(1)` 返回键与旧版一致；`web_server.py` 仅底部性能面板三行占位数值被替换为实测值，接口与逻辑零改动

> 本文及所有交付文件中均未写入任何真实 API Key；云端验证通过环境变量现场注入完成。

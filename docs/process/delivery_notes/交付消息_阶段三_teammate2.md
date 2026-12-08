# 交付消息（可直接复制发群）

各位，阶段三我这边四项任务已交付，包名 `teammate2_phase3_delivery_20261204.zip`：

【1. 阶段二签收（05 §1.2 差异②）】
`edoctor/ai_doctor.py::_event_target()` 复核结论：**签收通过**。但要注意一个事实——我手上的 11-20 版签名只有 `syscalls`，**没有 `errnos` 参数、也没跳过沙箱目录**，和 05 描述的主干版不一致。本轮已按主干语义补齐：`errnos=(-13,-1)` 严格只认 `-EACCES/-EPERM`，并始终跳过 `/tmp/euler_doctor_sandbox/`，调用点同步收紧。队长合入前请 `git diff edoctor/ai_doctor.py` 核对一遍，避免"两份都叫修复版、实际语义不同"。真机 Case 3 的 7/7 还要麻烦在虚机上跑一次 `sudo bash chaos_lab/verify_all_cases.sh` 贴结果——我这边是 Windows，只能做构造事件回归。

【2. 无 root 单测 `tests/test_ai_and_probe.py`】
50 条用例、0.145 秒全绿，Windows/macOS/openEuler 通用，不需要 root/BCC/外网/Key。覆盖 6 类：知识库契约（44 条 + 双架构无后缀 + kb_001~005 冻结 + 9 条 NONE 冻结）、`_event_target` 回归、RAG 两道门控、`_sanitize_actions` 对抗、离线兜底与 NONE、Mock 云端 JSON/非 JSON 降级。封版命令第 6 条现在有内容可跑了。

【3. 教学指导书 `docs/OS_TEACHING_GUIDE.md`（10% 教学分项）】
1002 行，把 7 靶场 + 压测重构为 5 个标准实验：动态链接 / DAC 与进程身份 / 套接字状态机 / 虚拟内存与信号 / eBPF vs ptrace 定量对比。每个实验含目的+教材章节、内核调用链、启动命令、分步操作与数据记录表、2~4 道思考题、参考答案与 100 分评分表；另附教师预检清单、常见问题处置、4 个扩展课题、学术诚信条款。**README 的文档导航请务必加上这个链接**，否则评委看不到 10 分在哪。

【4. 答辩 QA + 设计文档章节】
- `docs/presentation/QA_defense_guide.md`：15 问，每题"一句话答法→三点展开→可能的追问→禁忌说法"，含 BCC vs CO-RE、+68% 开销怎么解释、幻觉防护、为什么 Case 6/7 必须 NONE、沙箱 vs 改 /usr/lib64、AArch64 9.93× 是否算数等。
- `docs/DESIGN_DOC_teammate2_sections.md`：探针 / 44 条 RAG 门控 / 双引擎防幻觉 / 云端离线实证 / 竞品四维对比，共 5 章草稿，文末有给队友 3 的合入检查清单。

【需要各位配合】
- 队长：diff 核对 ai_doctor.py + 真机 verify_all_cases + 把 Case 3 真机结果补进签收报告第 7 节；
- 队友 3：DESIGN_DOC 章节重排合入、README 加教学文档链接；`web_server.py` 我这边是旧版 11.5KB，本轮没碰，`test_web_and_cli.py` 仍归你；
- 统稿方：AI 披露第七节 3~5 与 3.2 节按 `docs/reviews/AI_disclosure_corrections_teammate2.md` 改，三组性能数据分机器标注（i9/i7/M4），别合并成一个数。

详细验收结果与已知限制见包内 `交付说明_阶段三_teammate2.md`。

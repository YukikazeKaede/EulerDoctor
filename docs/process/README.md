# 《EulerDoctor（欧拉急诊室）》过程性资料总索引

> **适用文档协议**：CC-BY-SA 4.0（代码部分遵循根目录 `LICENSE` 中的 MulanPSL-2.0）  
> **维护人**：队长（成员 1）  
> **目录用途**：响应《2026 全国大学生计算机系统能力大赛操作系统设计赛华东区域赛技术方案》第三.2 条关于**“过程性资料（各阶段过程性文档、开发历史、线上仓库提交记录等）”**的评审要求，系统化归档团队从立项、接口锁定、并行研发、双架构联调到工程封版的全过程证据。

---

## 一、 项目演进里程碑总览

| 阶段 | 时间范围 | 核心目标 | 关键交付与过程产出 |
| :--- | :---: | :--- | :--- |
| **阶段零：立项与架构选型** | 2026-11-18 | 确定 OS 应用开发赛道选题、差异化定位、三人三机（i9 x86_64 / i7 x86_64 / M4 AArch64）分工与接口规范 | 1. [项目计划书](../../openEuler_AI_project_plan.md)<br>2. [00_团队协作与接口总规范](../../team_tasks/00_团队协作与接口总规范.md) |
| **阶段一：契约驱动并行开发** | 2026-11-18 ~ 11-19 | 按契约 A/B/C/D 严格分文件开发：eBPF 零竞态追踪、白名单沙箱回滚、44 条 RAG + DeepSeek 智能体、7 故障靶场、58KB Web 大屏与 Rich CLI | 1. [01_队长任务书](../../team_tasks/01_队长任务书_eBPF与自愈沙箱_AI指令包.md)<br>2. [02_队友2任务书](../../team_tasks/02_队友2任务书_AI诊断大脑与RAG知识库_AI指令包.md)<br>3. [03_队友3任务书](../../team_tasks/03_队友3任务书_Web大屏与ARM跨架构验证_AI指令包.md)<br>4. [tests/test_leader_modules.py](../../tests/test_leader_modules.py) |
| **阶段二：双架构真机联调与缺陷闭环** | 2026-11-20 ~ 11-21 | 在 x86_64（i9 / i7）与 AArch64（Apple M4 QEMU+HVF）三台环境跑通 `BCC_KERNEL_EBPF` 7/7 靶场、云端/离线双通路、`NONE` 服务端拦截与 20k `stat` 性能压测；联合定位并修复 Case 3 `_event_target` 隐性缺陷 | 1. [04_阶段二联调与答辩冲刺规范](../../team_tasks/04_阶段二联调与答辩冲刺_任务与协作规范.md)<br>2. [队友2阶段二交付说明](phase2_delivery_teammate2.md)<br>3. [队友3阶段二交付说明](phase2_delivery_teammate3.md)<br>4. [x86_64 13项全过取证日志](../logs/x86_64_phase2/SUMMARY.md) & [AArch64 日志](../logs/arm64_case1_7.log.cases)<br>5. [跨架构适配报告 v0.8](../ARM64_compatibility_report.md) & [AI 披露 v0.7](../AI_usage_disclosure.md) |
| **阶段三：工程封版与答辩冲刺** | 2026-11-21 ~ 12-24 | 补齐开源许可与工程基建、加固 `setup_openeuler.sh`、构建 openEuler 原生 RPM、沙箱边界加固与跨平台无 root 单测、系统设计文档统稿、答辩 PPT、推送竞赛 GitLab 与录制演示视频 | 1. [05_阶段三封版交付与答辩冲刺规范](../../team_tasks/05_阶段三_封版交付与答辩冲刺_任务与协作规范.md)<br>2. [队长阶段三交付说明](phase3_delivery_leader.md) & [队友3阶段三交付说明](phase3_delivery_teammate3.md)<br>3. [系统设计与实现文档](../DESIGN_DOC.md) & [答辩 PPT](../presentation/EulerDoctor_Defense/EulerDoctor_Defense.pptx)<br>4. [队长设计文档终稿章节](leader_design_sections.md) & [GitLab 与演示录屏实操手册](gitlab_and_demo_playbook.md)<br>5. [RPM Spec](../../packaging/euler-doctor.spec)、[提交前自检脚本](../../scripts/pre_push_check.py) 与 [队长无 root 单测](../../tests/test_leader_unit.py) |

---

## 二、 过程性文档索引

| 文档路径 | 内容摘要 | 归档说明 |
| :--- | :--- | :--- |
| [`team_tasks/00_团队协作与接口总规范.md`](../../team_tasks/00_团队协作与接口总规范.md) | 文件所有权矩阵、契约 A/B/C/D JSON Schema 定义、GitLab Commit 规范 | 阶段零锁定 |
| [`team_tasks/01~03` 任务书](../../team_tasks/01_队长任务书_eBPF与自愈沙箱_AI指令包.md) | 面向三名成员及各自 AI 编程助手的独立任务包与约束边界 | 阶段一指令包 |
| [`team_tasks/04_阶段二联调与答辩冲刺_任务与协作规范.md`](../../team_tasks/04_阶段二联调与答辩冲刺_任务与协作规范.md) | 阶段二三方合拢清单、联调分工与 5 条基础验收命令 | 阶段二基准 |
| [`docs/process/phase2_delivery_teammate2.md`](phase2_delivery_teammate2.md) | 队友 2 阶段二 13/13 取证交付说明（脱敏，含三轮 `stat` 与云端对比） | 从反馈包脱敏归档 |
| [`docs/process/phase2_delivery_teammate3.md`](phase2_delivery_teammate3.md) | 队友 3 阶段二 M4 AArch64 实测、Case 3 缺陷定位与 Web 加固交付说明 | 从反馈包脱敏归档 |
| [`team_tasks/05_阶段三_封版交付与答辩冲刺_任务与协作规范.md`](../../team_tasks/05_阶段三_封版交付与答辩冲刺_任务与协作规范.md) | 对照 100 分评分标准的查漏补缺、三人并行分工与 7 条封版命令 | 阶段三规范 |
| [`docs/process/leader_design_sections.md`](leader_design_sections.md) | 队长撰写的《系统设计与实现文档》内核追踪、沙箱回滚、RPM 打包与压测章节 | 已由队友 3 统稿合入 [`docs/DESIGN_DOC.md`](../DESIGN_DOC.md) |
| [`docs/process/phase3_delivery_leader.md`](phase3_delivery_leader.md) | 队长阶段三交付说明（沙箱边界加固、19 项跨平台单测、RPM 升级与合规扫描） | 阶段三队长交付 |
| [`docs/process/phase3_delivery_teammate3.md`](phase3_delivery_teammate3.md) | 队友 3 阶段三交付说明（Web 断网兜底、20 项单测、终版 README/设计文档与 17 页 PPT） | 阶段三队友 3 交付 |
| [`docs/process/gitlab_and_demo_playbook.md`](gitlab_and_demo_playbook.md) | `https://os.educg.net` 建仓与双远端推送命令、x86_64 截图清单与演示视频分镜+口播脚本 | 队长操作手册 |
| [`scripts/leader_phase3_verify.sh`](../../scripts/leader_phase3_verify.sh) & [`tests/test_leader_unit.py`](../../tests/test_leader_unit.py) | openEuler x86_64 阶段三一键验收脚本（含 RPM 实装）与 19 项无 root 跨平台单测 | 阶段三封版验证 |

---

## 三、 阶段三队友 2 交付归档（2026-12-05 追加）

| 文档 / 文件 | 内容摘要 | 状态 |
| :--- | :--- | :--- |
| [`delivery_notes/交付说明_阶段三_teammate2.md`](delivery_notes/交付说明_阶段三_teammate2.md) | 阶段三四项任务交付清单、验收结果、P1 合规底座说明 | 已交付 |
| [`delivery_notes/交付消息_阶段三_teammate2.md`](delivery_notes/交付消息_阶段三_teammate2.md) | 发全组的交付通报与协同请求 | 已发出 |
| [`delivery_notes/AI_usage_note_teammate2.md`](delivery_notes/AI_usage_note_teammate2.md) | 队友 2 阶段二 AI 使用过程记录（原始素材） | 已归档 |
| [`docs/OS_TEACHING_GUIDE.md`](../OS_TEACHING_GUIDE.md) | OS 课程 5 个标准实验指导书（教学 10% 分项） | 已交付 |
| [`docs/DESIGN_DOC_teammate2_sections.md`](../DESIGN_DOC_teammate2_sections.md) | 探针 / RAG 门控 / 双引擎 / 云端实证 / 竞品对比 5 章设计草稿 | 待队友 3 统稿 |
| [`docs/reviews/ai_doctor_event_target_signoff.md`](../reviews/ai_doctor_event_target_signoff.md) | Case 3 处方缺陷复核签收报告（含 12-05 主干逐字节 diff 结论） | 已签收 |
| [`docs/reviews/AI_disclosure_verification_v0.7.md`](../reviews/AI_disclosure_verification_v0.7.md) | AI 披露 v0.7 第七节 3~5 / 3.2 节最终核对结论与补充文本 | 已核对 |
| [`tests/test_ai_and_probe.py`](../../tests/test_ai_and_probe.py) | 50 条无 root 单测（知识库契约 / Case 3 回归 / RAG 门控 / 清洗对抗 / 离线兜底 / JSON 降级） | 已交付 |
| [`scripts/precommit_check.sh`](../../scripts/precommit_check.sh) | 05 §5.2 七条封版命令封装（PASS/WARN/ERR 分级） | 已交付 |
| [`delivery_notes/回传书_阶段三_teammate2_20261205.md`](delivery_notes/回传书_阶段三_teammate2_20261205.md) | 主干同步执行结果、`ai_doctor.py` diff 结论、验证输出与四项待办交接 | 已回传 |
| [`delivery_notes/交付说明_阶段三合入_20261208.md`](delivery_notes/交付说明_阶段三合入_20261208.md) | 阶段三 `e8f518b` 合入交付摘要（已剥离误传 `.zip` 仅归档说明文本） | 已归档 |

> 说明：原 `docs/process/00~05` 副本已删除，统一以 `team_tasks/` 为唯一事实源，避免同一文档双份归档；本目录新增的 `delivery_notes/` 保留阶段二/三的真实交付记录（含"AI 初版失败 → 人工改写"的过程痕迹），用于佐证过程分。

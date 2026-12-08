# 阶段三交付说明（队友 2）

> **交付日期**：2026-12-04
> **对应任务书**：`05_阶段三_封版交付与答辩冲刺_任务与协作规范.md` §3.2（队友 2 任务清单）
> **交付内容**：阶段二签收结论 + 无 root 自动化单测 + OS 教学实验指导书 + 答辩 QA 手册 + 设计文档章节

---

## 一、交付清单

| 文件 | 规模 | 用途 | 所有权 |
| :--- | ---: | :--- | :--- |
| `edoctor/ai_doctor.py` | 约 780 行 | 参数化 `_event_target()` 修复 Case 3 处方取错；`ENOSPC` 的 `NONE` 理由判据改为错误码优先 | 队友 2（本轮修改） |
| `tests/test_ai_and_probe.py` | 679 行 / 50 条用例 | 无 root 自动化单测，覆盖 05 §3.2 第 2 条要求的 6 类测试 | 队友 2（新建） |
| `docs/OS_TEACHING_GUIDE.md` | 1002 行 | 《基于 EulerDoctor 的操作系统课程故障诊断与内核追踪实验指导书》：5 个标准实验 × 6 要素 | 队友 2（新建，对应 10% 教学分项） |
| `docs/presentation/QA_defense_guide.md` | 252 行 | 15 个答辩高频问题（含追问与禁忌说法），附开场/收尾模板 | 队友 2（新建） |
| `docs/DESIGN_DOC_teammate2_sections.md` | 341 行 | 探针 / RAG 门控 / 双引擎防幻觉 / 云端离线实证 / 竞品四维对比，共 5 章草稿 | 队友 2（新建，待队友 3 统稿） |
| `docs/reviews/ai_doctor_event_target_signoff.md` | 201 行 | `_event_target()` 复核签收报告（含缺陷机理、改前改后、行为矩阵、遗留观察） | 队友 2（新建） |
| `docs/reviews/AI_disclosure_corrections_teammate2.md` | 62 行 | AI 披露文档第七节 3~5 与 3.2 节的逐条事实核对与建议表述 | 队友 2（新建，供统稿方替换） |

---

## 二、本轮代码改动（仅 2 处，均在我的所有权文件内）

### 2.1 `_event_target()` 参数化 + 沙箱噪音过滤（05 §1.2 差异②）

```python
# 改前
def _event_target(trace_data, syscalls=()): ...

# 改后
def _event_target(trace_data, syscalls=(), errnos=None):
    ...  # 严格模式只认 -EACCES/-EPERM；始终跳过 /tmp/euler_doctor_sandbox/

# 调用点
perm_target = _event_target(trace_data, FS_TARGET_SYSCALLS, errnos=(-13, -1))
```

### 2.2 `ENOSPC` 的 `NONE` 理由判据硬化

原来只在探针证据文本含 `ENOSPC`/`inode` 时才追加"需人工决策"的说明；现改为"真实事件错误码 `-28/-24` 或证据文本，二者命中其一即可"，避免 `df` 输出措辞差异导致处方"只拒绝、不说理由"。

**两处改动都不改变任何动作类型与参数的安全边界**，且都有单测锁定。

---

## 三、验收结果（本机 Windows / Python 3.13，无 root / 无 BCC / 无 Key）

```text
[1] python3 -m py_compile edoctor/*.py chaos_lab/*.py tests/*.py        → COMPILE_OK
[2] knowledge_base.json len == 44                                      → KB OK: 44
[3] shell 脚本纯 LF 检查                                                → LF OK
[4] from edoctor import ebpf_tracer, healer_sandbox, openeuler_probe, ai_doctor → IMPORTS OK
[6] python3 -m unittest discover -s tests -p "test_*.py" -v            → Ran 50 tests in 0.145s / OK
[7] 新增文件密钥与占位符扫描                                            → HITS: NONE
```

未执行项：`[5] sudo bash chaos_lab/verify_all_cases.sh`（需 openEuler 虚拟机 + root，见第五节）。

---

## 四、与 05 任务书的完成度对照

| 任务书条目 | 状态 | 交付物 |
| :--- | :---: | :--- |
| §3.2-1① 复核签收 `ai_doctor.py::_event_target` | 完成（逻辑签收） | 签收报告 + 代码对齐 + 7 条回归 |
| §3.2-1② 核对 AI 披露序号 3~5 与 3.2 节 | 完成（出核对清单） | `docs/reviews/AI_disclosure_corrections_teammate2.md` |
| §3.2-2 无 root 单测 `tests/test_ai_and_probe.py`（6 类） | 完成 | 50 条用例，0.145s 全绿 |
| §3.2-3 `docs/OS_TEACHING_GUIDE.md`（5 实验 × 6 要素） | 完成 | 1002 行，含评分表与扩展课题 |
| §3.2-4① `DESIGN_DOC` 探针/RAG/AI/竞品章节 | 完成 | 5 章草稿，待统稿 |
| §3.2-4② `docs/presentation/QA_defense_guide.md`（15 问） | 完成 | 252 行，含追问与禁忌 |

---

## 五、需要协同处理的三件事

1. **队长**：请 `git diff edoctor/ai_doctor.py` 核对签收报告第 4 节与主干是否等价后再合入；并在 openEuler 虚机上跑 `sudo bash chaos_lab/verify_all_cases.sh`，把 Case 3 的真机 `EBPF_MODE / ACTION` 结果贴到签收报告第 7 节第 3 条（构造回归不能替代真机实测）。
2. **队友 3**：`docs/DESIGN_DOC_teammate2_sections.md` 按文末"合入检查清单"重排章节号后并入 `docs/DESIGN_DOC.md`；`README.md` 的"核心文档矩阵导航"请增加 `docs/OS_TEACHING_GUIDE.md`（这是 10% 教学分项的入口，必须能被评委一键点到）。
3. **统稿方**：`docs/AI_usage_disclosure.md` 第七节 3~5 与 3.2 节按核对清单第 3.2 节的替换文本更新；三组性能数据务必分机器标注（i9 / i7 / M4），不要合并成一个数字。

---

## 六、已知限制（如实声明）

1. **工作副本缺主干包**：本目录没有 `EulerDoctor_Phase3_Sync_20261121.zip`，签收以 05 §1.2 的文字约定为准，未做逐字节比对。
2. **`edoctor/web_server.py` 是旧版**：当前副本 11.5 KB，不是队友 3 的 58 KB 加固版；队友 2 本轮未改动该文件，`tests/test_web_and_cli.py` 属队友 3 职责，未代做。
3. **真机 7/7 未在本机复跑**：本机为 Windows 开发环境，无 BCC。单测用构造事件完成等价回归，真实内核行为以 VM 记录为准。

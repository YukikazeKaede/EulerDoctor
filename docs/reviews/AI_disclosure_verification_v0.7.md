# 《AI 使用披露》v0.7 队友 2 侧最终核对结论

| 项目 | 内容 |
| :--- | :--- |
| 核对对象 | `docs/AI_usage_disclosure.md`（v0.7，26,584 B，主干版） |
| 核对范围 | §3.2「队友 2」整节 + §7 交互记录序号 **3 / 4 / 5** + 3.2 节末自述摘录 |
| 核对人 | 队友 2（`knowledge_base.json` / `openeuler_probe.py` / `ai_doctor.py` / `chaos_lab/*` Owner） |
| 核对依据 | 代码现状（含行号）、`docs/logs/x86_64_phase2/*` 取证日志、`tests/test_ai_and_probe.py`（50 条） |
| 结论 | **三条记录与自述无事实错误、无虚增**；但有 **5 处漏记**（人工修正过的 AI 产物）与 **2 处措辞需精确化**，按"不得隐瞒"原则建议补写 |
| 日期 | 2026-12-05 |

---

## 一、总体结论

1. **§7 序号 3 / 4 / 5 的事实部分全部成立**：条数（5 → 44）、`kb_001~005` 未动、9 条改 `NONE`、Case 6 降权 `65534`、Case 7 用 `ctypes.string_at(0)`、Case 4/5 联调修正——逐项与代码和日志对得上。
2. **§3.2 自述摘录未歪曲原意**：`_sanitize_actions` 前置、事务沙箱持有执行权、四类明确 `NONE` 的边界，均是代码中的硬约束，不是话术。
3. **需要补的是"漏记"而不是"改写"**：有三处典型"AI 初版被真机打回、人工定位后改写"的过程没有写进去；按《章程》第八条与 05 §2 红线第 1 条，这类过程恰恰是"如实披露"的核心，写少了比写多了更容易被追问。

---

## 二、§7 三条记录的逐条核对

### 序号 3 · `knowledge_base.json`（2026-11-20）

| 披露表述 | 核对结论 | 证据 |
| :--- | :---: | :--- |
| 保留 `kb_001~005` 不动，扩充到 30+ 条 | ✅ 属实 | 44 条，`kb_001~005` 字段逐项锁定在 `tests/test_ai_and_probe.py::TestKnowledgeBaseContract::test_08_first_five_entries_frozen` |
| AI 新增 39 条迁移/端口/权限/信号/资源条目（总计 44） | ✅ 属实 | 动作分布：`DNF_INSTALL 15 / NONE 9 / SYMLINK_LIB 7 / WRITE_CONF 5 / KILL_PORT_PID 4 / CHMOD_FIX 2 / START_MOCK_SERVICE 2` |
| 逐条核对 openEuler 包名；9 条改 `NONE` 并跑结构校验 | ✅ 属实 | 9 条 `NONE` = `kb_015/031/032/036/037/038/039/040/044`，锁定于 `test_09_none_entries_frozen` |
| **漏记**：`kb_038` 的 SIGILL 建议文案在 11-20 由人工改为双架构表述 | ⚠ 建议补 | 现行文案为「x86_64: `-march=x86-64 -mtune=generic`；AArch64: `-march=armv8-a`」，原为单一 x86 指令集 |

### 序号 4 · `openeuler_probe.py` & `ai_doctor.py`（2026-11-20）

| 披露表述 | 核对结论 | 证据 |
| :--- | :---: | :--- |
| 动态遍历 `kernel_events` 探针取证（6 类）+ RAG 打分 | ✅ 属实 | `probe_openeuler_context()` 六个分支；`_match_rag()` 打分表 |
| DeepSeek 强制契约 C JSON + 白名单清洗 + 离线 RAG + `diagnose_custom_command` | ✅ 属实 | `SYSTEM_PROMPT`、`_parse_llm_json`、`_local_diagnosis`、`diagnose_custom_command` |
| 人工加超时（3s/8s）与命令缓存、两道门控、`_sanitize_actions` | ✅ 属实 | `TIMEOUT_FAST/TIMEOUT_DNF`、`_CMD_CACHE`、`gates = {kb_033, kb_044}` |
| **漏记 A**：`_missing_lib()` 的"stderr 点名优先 + 同族校验" | ⚠ 建议补 | Case 1 首次自愈命中了 `_init.cpython-311-*.so`，建错软链导致重跑仍 `exit=1`，人工改写后才有 `test_07_local_diagnosis_prefers_stderr_named_lib` |
| **漏记 B**：`_local_diagnosis()` 的"致命事件清空 `lib`"规则 | ⚠ 建议补 | Case 5 被 `libtinfo.so.6` 噪音抢走主因，处方误写 `SYMLINK_LIB`；现规则见 `ai_doctor.py` 中 `if last_sc in ("bind","connect") … lib = ""` |
| **漏记 C**：`_event_target()` 参数化 `errnos=(-13,-1)` + 跳过沙箱前缀 | ⚠ 建议补 | 队长与队友 3 独立命中、我在第三轮签收并补 7 条回归；`TestEventTargetRegression` |

### 序号 5 · `run_chaos_case.py`（2026-11-20）

| 披露表述 | 核对结论 | 证据 |
| :--- | :---: | :--- |
| 新增 Case 6 / Case 7 骨架，Case 1~5 原样 | ✅ 属实 | 与原始 Case 1~5 逐行比对一致 |
| 人工修 `uid=65534` + `try/finally` 恢复 | ✅ 属实 | 任务书原文 65535 为笔误；`nobody` 实为 65534 |
| Case 7 改 `ctypes.string_at(0)` 零 `gcc` 依赖 | ✅ 属实 | 最小化镜像无 gcc，改用 ctypes 直触发真 `SIGSEGV` |
| 修 Case 4 `Popen` 管道卡死、Case 5 阻塞 `connect()` | ✅ 属实 | Case 4 原 `os.fork()` 导致追踪器等不到 EOF；Case 5 `settimeout` 使内核只返回 `-EINPROGRESS(-115)` |
| `--list` 参数由 AI 生成 | ⚠ 建议改 | 该项归属无法从记录确证，建议写「`--list` 为人工补充」或删除该表述，避免无法举证的归属 |

---

## 三、§3.2 自述摘录的核对

> 原文："AI 不直接改系统，所有诊断输出都经过 `_sanitize_actions` 白名单清洗，最终执行权在 `healer_sandbox` 事务沙箱；对程序缺陷…明确返回 `NONE`，宁缺毋滥；四个文件均通过了语法编译、契约校验及 7 组真机场景和对抗性用例验证。"

| 结论 | 说明 |
| :--- | :--- |
| **未歪曲原意** | 三句均对应代码事实：`generate_ai_diagnosis()` 返回前必经 `_sanitize_actions`；`execute_repair_actions()` 才有写权限；`NONE` 集合见 `TestKnowledgeBaseContract::test_09` |
| **建议精确化 1** | "7 组真机场景" → 明确为「x86_64（i7-13900HX 虚拟机）7 靶场 7/7」，避免与 AArch64 的 7/7 混为一谈 |
| **建议精确化 2** | "对抗性用例验证" → 明确为「阶段二为 mock 对抗用例；阶段三已固化为 `tests/test_ai_and_probe.py` 的 50 条无 root 单测（0.15s 全绿）」，让评委知道它可复跑，而非一次性手测 |

---

## 四、可直接插入的补充文本

### 4.1 追加到 §7 序号 4 的"人工修改要点"列

```text
加超时与命令缓存、两道 RAG 防误命中门控、`_sanitize_actions` 清洗与真实事件参数覆盖模板；
另修正三处 AI 初版缺陷：① `_missing_lib()` 原取"首个 .so + -ENOENT"，被解释器探测噪音（`_init.cpython-*.so`）带偏并建错软链，改为 stderr 点名优先 + 同族校验；② Case 5 曾因噪音与真故障同分而误判"缺 libtinfo.so.6"，加入"致命事件（bind/connect）清空缺失库判据"规则；③ `_event_target()` 由"取首个绝对路径"改为参数化 `errnos=(-13,-1)` 并跳过 `/tmp/euler_doctor_sandbox/`（队长与队友 3 独立命中，第三轮由本人签收并补 7 条回归）。
```

### 4.2 追加一行到 §3.2 表格之后

```markdown
| `tests/test_ai_and_probe.py` | 生成测试骨架与用例命名 | 设计 6 类断言口径（知识库契约 / Case 3 回归 / RAG 门控 / 清洗对抗 / 离线兜底 / JSON 降级），逐条构造真实事件序列与对抗样本 | 50 条用例在 Windows/macOS/openEuler 无 root 环境 0.15s 全绿 |
```

### 4.3 追加到 §3.2 自述末尾

```text
阶段三补充：对"处方参数取错目标"这一类隐性缺陷，已用 `docs/reviews/ai_doctor_event_target_signoff.md`
记录机理、改前改后与行为矩阵，并由 `TestEventTargetRegression`（7 条）锁定，避免同类问题回归。
```

---

## 五、对 `队友2_待确认事项_来自队友3.md` 的三项答复

| 队友 3 的请求 | 我的答复 |
| :--- | :--- |
| **① 是否应用 `ai_doctor_event_target.patch`** | **不直接应用**。主干已采用等价但更严格的实现：`errnos=(-13,-1)` 只认 `-EACCES/-EPERM`（队友 3 补丁为"权限优先 + 回退 `-ENOENT`"）。严格版不会把 `-ENOENT` 路径写进 `CHMOD_FIX`，安全边界更清晰；行为差异已用 7 条回归锁定，Case 3 结果一致（`path=/var/log/euler_app/run.log`）。补丁原文留档在 `反馈/队友3/反馈2/` 与本同步包 `reference_from_teammate3/`。 |
| **② 两处 `-march=x86-64` 文案** | **11-20 晚已改完，无需再动**：`kb_038.best_practice` 与 `ai_doctor.py` 的 SIGILL 建议现为「x86_64: `-march=x86-64 -mtune=generic`；AArch64: `-march=armv8-a`」。关于建议值：`-march=armv8-a` 是 GCC 在 AArch64 上的通用基线（`-mcpu=generic` 亦可，但 GCC 文档中 `-march` 更稳定），故保留现写法。 |
| **③ 报告第二节 x86_64 环境数据** | **与日志一致，可放心用**：`4 vCPU / 3.3GiB 内存 / 45G 磁盘（7.7G 已用）/ Python 3.11.6 / bcc-0.29.1-6 / python3-bpfcc-0.29.1-6.oe2403sp4 / 6.6.0-159.4.3.154.oe2403sp4`，见 `docs/logs/x86_64_phase2/01_env.txt`。**一处需注意**：取证日志只记录了虚拟机规格，**宿主 `i7-13900HX` 与 `16 GB` 宿主机内存未写入日志**；建议在报告里标注为"宿主信息（口头确认，未在取证文件记录）"，或补一条 `lscpu`/`free -g` 到 `docs/logs/x86_64_phase2/`。性能数据 `64.47 / 108.75 / 1266.61 ms`、`11.52×`、`+68.68%` 与 `06_benchmark.txt` 一致。 |

---

## 六、核对方法（供评委复核）

1. **对照代码**：`grep -n` 定位到具体行（如 SIGILL 文案 `ai_doctor.py:352-353`），确认披露描述的行为在代码里真实存在。
2. **对照日志**：`docs/logs/x86_64_phase2/{01_env,06_benchmark,07_cloud_compare}.txt` 与披露中的数字、环境逐项比对。
3. **对照测试**：每条"人工修改要点"尽量能在 `tests/test_ai_and_probe.py` 找到对应用例；找不到的（如 `--list`）就标注"归属待确认"，不硬认领。

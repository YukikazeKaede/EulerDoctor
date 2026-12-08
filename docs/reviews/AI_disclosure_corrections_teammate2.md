# 《AI 使用披露》第三轮核对清单（队友 2 侧）

> 依据：`05_阶段三_封版交付与答辩冲刺_任务与协作规范.md` §3.2 第 1 条② —— "逐条核对 `docs/AI_usage_disclosure.md` 第七节序号 3~5 与 3.2 节自述是否完全符合实际开发与人工修改过程，如有措辞需修正请发回明确 diff"。
>
> 现状说明：`docs/AI_usage_disclosure.md` v0.7 由队长与队友 3 统稿，**不在我的工作副本中**，故本清单不直接改文件，而是给出"逐条事实 + 建议表述"，供统稿方按需替换。凡我无法从证据链确认的表述，一律标注"需统稿方回查原始记录"，不做背书。

---

## 一、总原则（三条，写进文档前先过一遍）

1. **不得虚增**：AI 产出的是"候选实现/候选文案"，凡是靠真机实测、日志比对、缺陷定位才定稿的部分，必须写成"AI 生成 + 人工定位问题后改写"，不能写成"AI 自动完成"。
2. **不得隐瞒**：AI 参与过的每一次改写都要留痕，包括"只改了三行文案"这种小事（我在阶段二改过队友 3 的 `web_server.py` 三行硬编码，属跨文件改动，必须写明）。
3. **可核验**：每条披露尽量挂一个可点开的证据（日志路径、补丁文件名、单测用例名），评委追问时能当场打开。

---

## 二、逐条事实核对表

| # | 事项 | 常见但不准确的表述 | 实际过程（可核验） | 建议表述 |
| :---: | :--- | :--- | :--- | :--- |
| 1 | 知识库 44 条 | "AI 生成了 44 条知识库" | AI 生成初稿；我逐条校对 `openEuler 24.03 LTS-SP4` 真实包名（`libffi`/`ncurses-libs`/`mesa-libGL` 等），把 9 条改为 `NONE`（程序缺陷/安全策略/资源耗尽），并锁定 `kb_001~005` 不改 | "44 条条目由 AI 起草，人工完成 openEuler 包名核对与 9 条 `NONE` 边界判定，`kb_001~005` 保持阶段一基线不变" |
| 2 | RAG 误命中治理 | "RAG 检索准确率高" | 阶段二真机联调时发现 `-ENOENT` 与 `Permission denied` 两类通用错误码会跨场景误命中；人工补两道门控（`kb_033` 需 `execve`、`kb_044` 需 bad interpreter 线索）与"致命事件 +5"加权 | "误命中问题是联调中人工定位的，AI 未主动发现；治理手段为关键字门控 + 致命事件加权，回归用例见 `tests/test_ai_and_probe.py::TestRagGating`" |
| 3 | Case 4 诊断卡死 | "AI 完成了靶场代码" | AI 生成初稿 `os.fork()`；真机出现追踪器 `communicate()` 等不到 EOF → 3s `TimeoutExpired`；人工改为 `subprocess.Popen` + 三流 `DEVNULL` + `start_new_session`，并加"等端口 LISTEN" | "Case 4 的 `fork()` 方案在真机联调中失效，人工改为 `Popen` 脱离会话；AI 未参与该缺陷定位" |
| 4 | Case 5 抓不到 `-ECONNREFUSED` | "eBPF 能抓到所有网络错误" | 初版给 socket 设了 `settimeout`，`connect` 变非阻塞返回 `-EINPROGRESS(-115)`，真正的 `-111` 由程序从 `getsockopt(SO_ERROR)` 读出，内核侧从未出现；人工改回阻塞 `connect` | "非阻塞 `connect` 下内核不产生 `-111`，这是人工读内核行为后修正的；该结论同时写进教学实验三" |
| 5 | 软链名被噪音带偏 | "自愈一次成功" | Case 1 首次 `--heal` 建错软链（命中了 `_init.cpython-311-*.so`），重跑仍 `exit=1`；人工改为"stderr 点名的库优先 + 仅同族才覆盖 `link_name`" | "自愈首轮失败过一次，原因是软链名取自噪音；修正策略为 stderr 优先 + 同族校验" |
| 6 | Case 6 降权 UID | "按任务书用 65535" | 任务书写 65535，实际 `nobody` 为 **65534**；65535 在部分镜像上是 `nogroup`/无效 uid，降权后行为不稳定 | "Case 6 降权到 `nobody(65534)`，任务书原文 65535 为笔误，已更正" |
| 7 | `setup_openeuler.sh` 重建 | "AI 编写了安装脚本" | 我收到的原件实际是 `ebpf_tracer.py` 的过期副本（首行 `#!/usr/bin/env python3`，`bash -n` 在 330 行报错，含 7 处 BCC 非法宏 `events.perf_buffer_output`）；判定原器件不可用后**基于项目初始脚本重建** | "原分发包内 `setup_openeuler.sh` 为损坏副本，不可执行；脚本系基于项目初始版本重建，非 AI 从零生成" |
| 8 | 跨文件改动 | 未提及 | 阶段二为了把大屏底部占位文案换成实测值，我改过 `edoctor/web_server.py` **三行硬编码文案**（`15x~45x`、`<1.8%` 等），属队友 3 所有权文件 | "队友 2 在阶段二对 `web_server.py` 有三行文案改动（性能实测值替换占位），已向队友 3 报备；阶段三该文件由队友 3 独占维护" |
| 9 | 性能数据归属 | "本项目加速比 13.30×" | `13.30×` 为队长 i9 机器实测（`114.51 / 163.16 / 2170.71 ms`）；我的 x86_64 三轮中位数为 `64.47 / 108.75 / 1266.61 ms`、`11.52×`、`+68.68%`；队友 3 AArch64 为 `32.19 / 90.37 / 900.27 ms`、`9.93×` | 三个数字必须**分机器标注**，不得只写最大值；表格中注明明测人与环境 |
| 10 | 云端对比结论 | "AI 诊断准确" | 真 Key 对比为 `engine=DeepSeek-V3 + openEuler Local RAG`、`fallback=false`；无效 Key 场景直连返回 401，证明降级触发点是鉴权失败；`PASS 13 / FAIL 0` 为我的取证脚本统计 | "云端通路以真 Key 与无效 Key 两组对照验证；降级触发点定位为鉴权失败（HTTP 401），非超时" |
| 11 | 密钥安全 | 未提及 | 开发过程中用户 Key 曾出现在截图中，已提醒吊销重签；所有交付文档与 zip 内**不含任何真实 Key** | 建议保留一句："开发期曾出现截图泄露风险，已处置并复查全仓无密钥" |

---

## 三、建议直接替换的 3.2 节自述（队友 2 段落）

```markdown
### 3.2 队友 2：AI 诊断大脑 / openEuler 探针 / RAG 知识库

AI 工具在本模块承担"初稿生成"角色，**缺陷定位与真机验证全部由人工完成**，具体分工如下：

| 环节 | AI 参与方式 | 人工介入内容 | 证据 |
| :--- | :--- | :--- | :--- |
| `knowledge_base.json`（44 条） | 起草条目结构与修复模板 | 校对 openEuler 真实包名；把 9 条判定为 `NONE`（SIGSEGV/SIGILL/SELinux/ENOSPC 等）；锁定 `kb_001~005` 基线 | `tests/test_ai_and_probe.py::TestKnowledgeBaseContract` |
| `openeuler_probe.py` | 生成取证分支骨架 | 设计 6 类取证路径（缺库/端口/权限/信号/资源/缺命令）；补 `-EINPROGRESS` 端口还原；补沙箱与 `__init__.py` 噪音过滤 | `docs/logs/x86_64_phase2/*` |
| `ai_doctor.py` 双引擎 | 生成 DeepSeek 调用与本地兜底框架 | 设计 `_sanitize_actions` 二次白名单清洗；补"致命事件优先"与"stderr 点名库优先"；参数化 `_event_target` 修复 Case 3 处方取错 | `tests/test_ai_and_probe.py`（50 条） |
| `chaos_lab/run_chaos_case.py` | 生成 Case 1~5 骨架 | Case 6 降权 `nobody(65534)` 触发真 `-EACCES`；Case 7 用 `ctypes.string_at(0)` 触发真 `SIGSEGV` 且不依赖 gcc；Case 4 由 `fork` 改 `Popen` | `chaos_lab/verify_all_cases.sh` 7/7 |

**人工修正过的典型 AI 产物（如实记录）**：
1. AI 给出的 Case 4 `os.fork()` 方案在真机上导致追踪器等不到管道 EOF，改为 `Popen` + `DEVNULL` + `start_new_session`；
2. AI 给出的非阻塞 `connect` 写法使内核侧不产生 `-ECONNREFUSED`，改回阻塞 `connect`；
3. AI 首版 `_missing_lib()` 取"第一个 `.so` + `-ENOENT`"，被解释器探测噪音带偏并建错软链，改为 stderr 点名优先 + 同族校验。

**未使用 AI 的部分**：所有真机实测数据（双架构 7/7、20k `stat` 三组耗时、云端/离线对照）均为人工在 openEuler 虚拟机采集，AI 不参与数据生成。
```

---

## 四、给统稿方的两个提醒

1. **第七节序号 3~5 若描述的是"AI 独立实现 RAG 与自愈"，请按上表第 2、3、5、7 条修正**——这三处都有"AI 初版失败、人工定位改写"的明确记录，写反了属于虚增。
2. **数据表格务必带机器与测人**。`13.30× / 11.52× / 9.93×` 分属三台不同机器（i9-14900HX / i7-13900HX / Apple M4），合并成一个数字会被评委当场问穿。

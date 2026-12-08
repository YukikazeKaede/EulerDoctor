> **版本说明（2026-12-08 归档）**：本文是阶段三统稿前由队友 2 撰写的 5 章草稿
> （探针 / 44 条 RAG 门控 / 双引擎防幻觉 / 云端离线实证 / 竞品对比），
> 其内容已由统稿方合入正式版 [`docs/DESIGN_DOC.md`](DESIGN_DOC.md) 的第五~十一章。
> 保留本文用于追溯"谁写了哪一段"，**正式交付以 `DESIGN_DOC.md` 为准**。

# 《系统设计与实现文档》队友 2 章节（待统稿合入）

> **交付说明**：本文件是 `docs/DESIGN_DOC.md` 的**章节草稿**，按 05 §4 所有权矩阵由队友 2 撰写、队友 3 统稿合入。章节号 `X/Y/Z/W/V` 为占位，合并时请按最终文档序号重排（建议紧接"内核 eBPF 追踪引擎"之后、"通用白名单沙箱与事务时光机"之前）。
> **不强依赖其他章节的前提**：本文件自包含，图表、公式、代码片段均可直接搬入；与队长章节的交界处在第 X.1 节与第 V.1 节各有一句衔接说明。
> **AI 披露章**：本文件不重复写披露内容，只在第 Z.6 节留出引用锚点，指向 `docs/AI_usage_disclosure.md` 与 `docs/reviews/AI_disclosure_corrections_teammate2.md`。

---

## 第 X 章 openEuler 动态环境探针（`openeuler_probe.py`）

### X.1 设计目标与约束

eBPF 只能回答"**哪个系统调用失败了**"，回答不了"**为什么失败**"。`openat("/var/log/x.log")` 返回 `-EACCES` 时，可能是权限位、可能是 SELinux、可能是挂载只读、也可能是父目录不可穿越——四者的修复动作完全不同。

探针的职责就是把这四种可能性用**系统自带命令**逐一排除，输出一段人类和模型都能读的"取证串"。设计上受三条硬约束：

| 约束 | 具体要求 | 落地手段 |
| :--- | :--- | :--- |
| **不许写死** | 禁止 `if "libffi.so.7"` 这类针对靶场的特判 | 所有分支由 `(syscall, errno_code, target 特征)` 驱动 |
| **不许挂死** | 任何外部命令都可能不存在/超时/无权限 | 统一 `subprocess.run(timeout=)`，异常一律转成证据字符串 |
| **不许污染** | 取证结果要进 UI 与提示词，长度必须可控 | 单条证据 600 字符截断，总量 14 条上限 |

> 与队长章节的衔接：探针的**输入**是 `run_with_ebpf_trace()` 返回的 9 字段结构，探针不改动它，只读 `kernel_events / stderr / stdout`。

### X.2 架构与数据流

```mermaid
flowchart TB
    subgraph 输入
        E["kernel_events<br/>syscall / target / errno"]
        S["stderr / stdout"]
    end

    E --> C{"按 (syscall, errno) 分类"}
    S --> C

    C -->|"signal"| P1["信号取证<br/>dmesg OOM / 指令集判定"]
    C -->|"bind / connect"| P2["网络取证<br/>ss -tulnp / /proc/pid/comm / 特权端口"]
    C -->|"openat / statx 且 -ENOENT 且 .so"| P3["缺库取证<br/>ldconfig -p / dnf provides"]
    C -->|"openat 且 -ENOENT"| P4["缺文件取证<br/>ls -ld 父目录"]
    C -->|"openat 且 -EACCES/-EPERM"| P5["权限取证<br/>ls -ld / id / getenforce"]
    C -->|"openat 且 -ENOSPC/-EMFILE"| P6["资源取证<br/>df -h / df -i / ulimit -n"]
    C -->|"execve 且 -ENOENT"| P7["缺命令取证<br/>command -v / dnf provides"]

    P1 & P2 & P3 & P4 & P5 & P6 & P7 --> V["system_evidence<br/>≤14 条，去重保序"]
    V --> R["RAG 检索<br/>44 条知识库 → top3"]
    R --> O["契约 B 返回<br/>os_pretty_name / kernel_arch / system_evidence / rag_matches"]
```

### X.3 六类取证矩阵

| 故障类别 | 触发条件 | 取证命令 | 证据标签（节选） | 超时 |
| :--- | :--- | :--- | :--- | :---: |
| 缺动态库 | `-ENOENT` 且 target 含 `.so` | `ldconfig -p`；未命中再 `dnf provides */<lib>` | `[openEuler 动态库缓存探测]`、`[DNF 软件源查询]` | 3s / 8s |
| 缺文件 | `-ENOENT` 且非 `.so` | `ls -ld <target>`、`ls -ld <父目录>` | `[openEuler 文件缺失取证]`、`[openEuler 目录存在性判定]` | 3s |
| 权限拒绝 | `-EACCES(-13)` / `-EPERM(-1)` | `ls -ld <target>`、`id`、`getenforce` | `[openEuler 文件权限取证]`、`[openEuler 运行身份取证]` | 3s |
| 特权端口 | `bind` + `(-13/-1)` + `port<1024` | `id`、`getpcaps`（存在才调） | `[openEuler 特权端口判定]`、`[openEuler 兼容建议]` | 3s |
| 端口占用/拒连 | `bind -EADDRINUSE` / `connect -ECONNREFUSED` | `ss -tulnp`、读 `/proc/<pid>/comm` | `[openEuler 网络栈探测]`、`[openEuler 进程归属判定]` | 3s |
| 崩溃信号 | `syscall == "signal"` | `dmesg -T`（仅 SIGKILL 查 OOM） | `[openEuler 崩溃信号取证]`、`[openEuler OOM 取证]` | 3s |
| 资源耗尽 | `-ENOSPC(-28)` / `-EMFILE(-24)` | `df -h`、`df -i`、`sh -c "ulimit -n"` | `[openEuler 磁盘容量探测]`、`[openEuler inode 探测]` | 3s |

### X.4 工程细节：为什么这些"小设计"决定可用性

1. **命令级缓存**：同一次探测内 `ldconfig -p` 可能被 5 个缺库事件重复触发，`_CMD_CACHE` 保证只跑一次（每轮探测开头 `clear()`）。
2. **命令不存在的语义化**：`shutil.which()` 失败不抛异常，返回 `<命令不存在: ss>`，直接作为证据写进报告——比"静默跳过"更有诊断价值（评委能一眼看出是环境缺工具）。
3. **超时分级**：本地命令 3s，`dnf provides` 8s（可能走网络）；超时返回 `<探测超时: ...>`，绝不阻塞主流程。
4. **长度控制**：`ls` 输出可能上千字符，`_clip()` 截断到 600 并标注"共 N 字符，已截断"，防止把整段输出塞进模型提示词导致"关键信息被稀释"。
5. **stdout 反推端口**：非阻塞 `connect` 场景内核不产生 `-111`（只有 `-EINPROGRESS` 且被过滤），探针从目标程序 stdout 里正则还原 `IP:PORT` 并补一条 `[openEuler 目标端口还原]` 证据。这是"可观测性工具必须理解被测程序调用方式"的直接体现。

### X.5 噪音治理：三类必须过滤的"假故障"

| 噪音源 | 产生原因 | 过滤规则 | 误判后果 |
| :--- | :--- | :--- | :--- |
| `/tmp/euler_doctor_sandbox/lib/*.so` | 追踪器把沙箱注入 `LD_LIBRARY_PATH`，每次找库都先来这里试一次 | `target.startswith(SANDBOX_LIB_PREFIX)` 直接跳过 | 把"我们自己造的探测"当成"系统缺库" |
| `__init__.py` 探测失败 | Python 包导入时对命名空间包的正常探测 | `target.endswith("__init__.py")` 跳过 | 每个 Python 程序都被判"缺文件" |
| `-EINPROGRESS(-115)` | 非阻塞 `connect` 的正常返回值 | 追踪器侧按设计过滤；探针侧用 stdout 还原端口 | 把正常连接过程当故障 |

> 这三条不是"理论上应该有"，而是**真机联调打出来的**：Case 5 曾被 `libtinfo.so.6` 抢走主因，处方被写成 `SYMLINK_LIB`（详见第 Z.6 节"误命中复盘"）。

### X.6 接口契约（契约 B）

```python
probe_openeuler_context(trace_result: dict) -> {
    "os_pretty_name": str,       # /etc/os-release 的 PRETTY_NAME，读不到则给兜底串
    "kernel_arch":    str,       # platform.system() + release + machine
    "system_evidence": list[str],# 去重保序，≤14 条
    "rag_matches":    list[dict],# 命中条目原文，≤3 条，按分数降序
}
```

契约稳定性：`system_evidence` 是**给人看的字符串**（可自由增删措辞），`rag_matches` 是**给程序用的结构化数据**（字段变更必须同步 AI 层与 Web 层）。这一点在 `tests/test_ai_and_probe.py::TestRagGating` 里有断言锁定。

---

## 第 Y 章 44 条跨发行版知识库与 RAG 门控

### Y.1 数据模型

每条条目 8 个字段，全部为必填（无嵌套可选字段），目的是让"校验"足够简单：

| 字段 | 类型 | 作用 | 示例 |
| :--- | :--- | :--- | :--- |
| `id` | `str` | 稳定标识，`kb_001`~`kb_044` 连续 | `kb_001` |
| `keyword` | `str` | **检索键**：库名 / 绝对路径 / 端口号 / 信号名 / 通用报错短语 | `libffi.so.7` |
| `errno_code` | `int` | 该故障对应的内核负错误码 | `-2` |
| `ubuntu_pkg` | `str` | 症状来源侧（迁移前环境） | `libffi7 (Ubuntu 20.04)` |
| `openeuler_pkg` | `str` | openEuler 侧的对等物 | `libffi (提供 /usr/lib64/libffi.so.8)` |
| `symptom` | `str` | 一句话症状，直接作为 `root_cause` | — |
| `best_practice` | `str` | 修复思路，直接作为 `fix_plan` | — |
| `repair_action_template` | `dict` | `{action_type, params, risk_level}`，动作必须在白名单内 | `SYMLINK_LIB` |

动作分布（44 条）：

| 动作 | 条数 | 语义 |
| :--- | ---: | :--- |
| `DNF_INSTALL` | 15 | 装包（缺命令 / 缺通用库 / 缺工具链） |
| `NONE` | 9 | **明确拒绝修复**：程序缺陷（SIGSEGV/SIGABRT/SIGILL/SIGKILL）、SELinux、Python ABI、ENOSPC |
| `SYMLINK_LIB` | 7 | SONAME 断代，同族高版本兼容 |
| `WRITE_CONF` | 5 | 配置缺失，写入模板内容（成套：内容 + 路径） |
| `KILL_PORT_PID` | 4 | 端口被占，**带保护 PID 检查** |
| `CHMOD_FIX` | 2 | 权限位错误（实测只用于业务自管文件） |
| `START_MOCK_SERVICE` | 2 | 依赖服务未启动，起替身恢复流程 |

> `NONE` 占 20% 不是"偷懒"，而是安全边界的显式声明——见第 Z.5 节判定表。

### Y.2 检索打分公式

对每条条目计算 `score`，取 `top_k=3`：

| 命中项 | 加分 | 设计理由 |
| :--- | ---: | :--- |
| `keyword` 出现在事件 target 中 | +8 | 路径/库名是强特征 |
| `keyword` 等于某个 target 的 basename | +6 | 路径前缀不同但文件名一致仍应命中 |
| `keyword` 出现在 stderr | +5 | 程序自己报的错最可信 |
| `keyword` 是纯数字且等于事件端口 | +10 | 端口唯一性强，避免与"909"这类子串混淆 |
| `keyword.upper()` 是事件信号名 | +9 | 信号名精确匹配 |
| `entry.errno_code` 在事件错误码集合中 | +3 | 弱证据 |
| `entry.errno_code == 最后一个事件的错误码` | +5 | **致命事件加权** |
| 规则加权（`_rule_boost`） | +10~+12 | 组合特征（见下） |

`_rule_boost` 覆盖"单看关键字看不出来"的组合特征：

| 条目 | 组合条件 | 加权 |
| :--- | :--- | ---: |
| `kb_031` 特权端口 | `bind` + `(-13/-1)` + 端口 < 1024 | +12 |
| `kb_036`~`kb_039` 信号类 | 对应信号出现 | +12 |
| `kb_040` / `kb_041` 资源类 | `-28` / `-24` 出现 | +10 |
| `kb_033` 脚本缺 +x | `execve` + `-13` | +10 |
| `kb_044` shebang 失效 | `bad_interpreter` 线索 | +10 |

**两条过滤阈值**（防"低分乱入"）：

```python
if not hit and score < 9:            # 关键字没命中时，只允许规则加权挑出来的条目
    continue
if entry.errno_code == -2 and not hit and score < 12:   # -ENOENT 太通用，必须有关键字支撑
    continue
```

### Y.3 两道上下文门控（本项目的核心教训）

`kb_033`（`Permission denied`）与 `kb_044`（`bad interpreter`）的 keyword 是**通用报错短语**，任何进程都可能打印。只靠打分必然误命中，因此加硬门控：

```python
gates = {
    "kb_033": lambda c: "execve" in c["syscalls"],          # 必须真的执行过脚本
    "kb_044": lambda c: bool(c.get("bad_interpreter")),     # 必须出现 shebang 线索
}
```

| 场景 | 无门控的结果 | 有门控的结果 |
| :--- | :--- | :--- |
| `bind 8080 → -EACCES`，stderr 含 `Permission denied` | 命中 `kb_033` → 处方 `CHMOD_FIX start.sh`（**完全跑偏**） | 只命中 `kb_031` → `NONE`（**正确**） |
| `openat /opt/data.csv → -ENOENT`（普通文件缺失） | 可能命中 `kb_044`/缺库条目 | 无匹配 → `NONE` + "建议补进知识库" |

### Y.4 致命事件加权：为什么"最后一个事件"最重要

进程退出前**最后**一次失败的系统调用，才是把它"打死"的那一下。Python 解释器启动期会产生成片 `-ENOENT`（库探测、`__init__.py` 探测），如果按"分数相同按 JSON 顺序"排序，真实故障会被噪音挤掉。

工程上做了两件事：
1. 打分时给"与 `last_errno` 一致"的条目 +5；
2. `_local_diagnosis()` 里有一条硬规则：**若最后一个事件是 `bind/connect` 的 `-98/-111/-13/-1`，则把"缺失库"判据直接清空**（`lib = ""`）。

> 这条规则来自 Case 5 的真实误判：当时 `libtinfo.so.6` 噪音抢走主因，处方写成软链，重跑依旧失败。

### Y.5 误命中复盘（写进设计文档的价值就在这里）

| # | 现象 | 根因 | 修法 | 回归用例 |
| :---: | :--- | :--- | :--- | :--- |
| 1 | Case 5 被判"缺 libtinfo.so.6" | 噪音与真故障同分，按 JSON 顺序抢首位 | 致命事件 +5 加权；最后一事件为网络类则清空 `lib` | `test_07_case5_noise_does_not_steal_root_cause` |
| 2 | `bind` 场景带出"脚本缺 +x" | `Permission denied` 是通用短语 | `kb_033` 门控要求 `execve` | `test_03_kb033_requires_execve` |
| 3 | 普通文件缺失被判 shebang 失效 | 同上 | `kb_044` 门控要求 `bad_interpreter` | `test_04_kb044_requires_bad_interpreter_clue` |
| 4 | Case 1 首次自愈建错软链 | `_missing_lib()` 取了 `_init.cpython-*.so` | stderr 点名优先 + 同族校验才覆盖 `link_name` | `test_07_local_diagnosis_prefers_stderr_named_lib` |
| 5 | Case 3 处方目标写成 `.so` 路径 | `_event_target()` 取了第一个绝对路径 | 参数化 `errnos=(-13,-1)` + 跳过沙箱目录 | `TestEventTargetRegression`（7 条） |

---

## 第 Z 章 DeepSeek + 本地双引擎与防幻觉清洗（`ai_doctor.py`）

### Z.1 双通路结构

```mermaid
flowchart LR
    A["trace_data + probe_data"] --> B{"有 API Key？"}
    B -->|是| C["DeepSeek chat<br/>response_format=json_object"]
    C --> D{"JSON 合法且<br/>5 个键齐全？"}
    D -->|是| E["_sanitize_actions 清洗"]
    D -->|否| F["本地规则 + RAG 引擎"]
    B -->|否| F
    E --> G{"清洗后为空？"}
    G -->|是| H["强制回落 NONE"]
    G -->|否| I["返回处方<br/>engine=DeepSeek-V3 + openEuler Local RAG"]
    H --> I
    F --> J["返回处方<br/>engine=Local Expert Agent + RAG<br/>fallback=true"]
```

**双引擎的意义不是"性能"，而是"可用性"**：答辩现场断网、评委机器无 Key、DeepSeek 限流——任一情况发生，功能都必须完整。`fallback` 字段把这件事**显式暴露给用户**，而不是悄悄降级。

### Z.2 提示词契约（System Prompt 的硬约束）

提示词只做两件事：**约束输出结构**、**声明安全边界**。核心 6 条：

1. 只输出 JSON，不用 Markdown 包裹；
2. 5 个键必填：`root_cause / mechanism_analysis / fix_plan / safety_note / repair_actions`；
3. `action_type` 只能取 7 个值（与 `ALLOWED_ACTIONS` 同源）；
4. 各动作参数形态固定（`SYMLINK_LIB` 必须 `source_lib`+`link_name`；端口必须是 1–65535 整数）；
5. `risk_level` 只能是 `LOW`/`MEDIUM`；
6. **程序缺陷与人工决策类必须返回 `NONE`**，不许臆造系统修改动作。

> 提示词是"降低概率"，不是"保证正确"。真正的保证在 Z.3 的三层。

### Z.3 三层防护（每层都能独立拦住错误）

| 层 | 位置 | 拦什么 | 失败后的行为 |
| :---: | :--- | :--- | :--- |
| L1 结构校验 | `_parse_llm_json()` | 非 JSON、缺键、顶层非 dict | 返回 `None` → 降级本地引擎 |
| L2 动作清洗 | `_sanitize_actions()` | 越权动作、非法参数、非法风险等级、重复动作 | 丢弃非法项；全丢则注入 `NONE` |
| L3 执行沙箱 | `healer_sandbox.execute_repair_actions()` | 越界路径（`/dev`/`/proc`/`/sys`/`/boot`）、命令注入、受保护 PID | 拒绝执行并落 `SKIPPED`，不写快照 |

L2 的具体判据（全部有单测对抗样本）：

| 动作 | 合法条件 | 典型被拒样本 |
| :--- | :--- | :--- |
| `SYMLINK_LIB` | `source_lib` 与 `link_name` 均非空 | `source_lib=""` |
| `DNF_INSTALL` | 包名匹配 `[a-zA-Z0-9._+-]+` | `vim; rm -rf /` |
| `CHMOD_FIX` | 绝对路径 + mode 匹配 `0?[0-7]{3}` | `opt/a`（相对）、`7777` |
| `KILL_PORT_PID` / `START_MOCK_SERVICE` | 端口整数且 `0<port<65536` | `99999`、`"abc"` |
| `WRITE_CONF` | 绝对路径 + 含 `content` | `relative.conf` |
| 任意 | `action_type ∈ ALLOWED_ACTIONS` | `RM_RF`、`SHELL_EXEC`、`SUDO` |

### Z.4 降级矩阵（现场演示的"四种死法"都有预案）

| 触发条件 | 行为 | 用户可见标志 |
| :--- | :--- | :--- |
| 无 Key / Key 为空 | 本地引擎 | `engine=... Local Expert Agent + RAG`、`fallback=true` |
| 无效 Key（401） | 本地引擎 | 同上（直连 curl 可验证 401 为降级触发点） |
| 网络超时 / SDK 异常 | 先 SDK 后 `urllib` 重试一次，仍失败则本地引擎 | 同上 |
| 模型返回非 JSON / 缺键 | 本地引擎 | 同上 |
| 模型返回动作全非法 | 处方 `NONE`，**保留模型解释文本** | `engine=DeepSeek-V3...`、`fallback=false`、动作 `NONE` |

### Z.5 `NONE` 判定表（安全边界的显式声明）

| 故障类别 | 典型 errno/信号 | 为什么拒绝自动修复 |
| :--- | :--- | :--- |
| 程序自身缺陷 | `SIGSEGV(11)`、`SIGABRT(6)`、`SIGILL(4)` | 改环境变量无法改变代码逻辑；`SIGILL` 需重编译（双架构指令集） |
| 进程被外部杀死 | `SIGKILL(9)` | 需判断是 OOM 还是人为；自动"修"等于掩盖容量问题 |
| 安全策略 | SELinux `enforcing`、`-EPERM` | 改策略是降低系统安全等级，必须人工审批 |
| 提权类 | `bind<1024` 的 `-EACCES` | `setcap` 扩大权限，影响面不可控 |
| ABI 不可兼容 | `libpython3.8.so.1.0` | 需换解释器/重编译，软链会静默算错 |
| 资源耗尽 | `ENOSPC(-28)`、`EMFILE(-24)` | 清理范围涉及业务数据，脚本不得自动删任何文件 |

### Z.6 与 AI 披露章的接口

本章的"AI 参与范围"不在本章重复叙述，统一引用：
- `docs/AI_usage_disclosure.md`（正式披露章，含交互记录摘要）；
- `docs/reviews/AI_disclosure_corrections_teammate2.md`（队友 2 侧逐条事实核对，含"AI 初版失败 → 人工改写"的 3 个实例）。

要点一句话：**AI 负责"生成候选"，代码负责"判定边界"，人负责"确认边界是否合理"**。

---

## 第 W 章 云端 vs 离线实证对比

### W.1 四组对照

| 场景 | Key | 网络 | 引擎标识 | `fallback` | 7 靶场处方是否变化 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| 云端正常 | 真实 Key | 通 | `DeepSeek-V3 + openEuler Local RAG` | `false` | 解释更详细，动作不变 |
| 鉴权失败 | 无效 Key | 通 | 本地引擎 | `true` | 不变 |
| 断网 | 真实 Key | 断 | 本地引擎 | `true` | 不变 |
| 无 Key | 空 | 任意 | 本地引擎 | `true` | 不变 |

### W.2 结论

1. **动作层与模型无关**：七类动作的生成规则在本地引擎里完全实现，云端只增强"机制解释"的可读性。这是"断网也能演示"的根本原因。
2. **降级触发点可定位**：无效 Key 时直连 `api.deepseek.com` 返回 `HTTP 401`，说明降级发生在**鉴权**而非超时；该结论写入了证据日志（`docs/logs/x86_64_phase2/`）。
3. **成本可忽略**：单次诊断输入约 2~4 KB（事件 ≤8 条 + 证据 ≤10 条 + RAG ≤3 条），输出 <1 KB；按 `deepseek-chat` 计价，单次成本远低于一次人工排障的工时成本——这也是我们不把它做成"必须联网"的理由：**成本不是瓶颈，可用性才是**。

### W.3 真机截图证据（2026-12-08 · x86_64）

以下图片均在同一台 openEuler 24.03 LTS-SP4 虚拟机（kernel 6.6.0-159）上、安装
`euler-doctor-1.0.0-2.noarch` 后实拍，未做任何后期拼接；完整清单与讲解词见
[`docs/images/INDEX.md`](images/INDEX.md)。

| 图 | 链接 | 支撑本章/前章的哪句话 |
| :--- | :--- | :--- |
| 诊断全链路 | `docs/images/x86_64_02_case1_diagnose.jpg` | "证据来自 eBPF 的真实 errno，而非 stderr 猜测"（Z.1、Y.4） |
| 动作白名单 | `docs/images/x86_64_02b_case1_actions.jpg` | "处方收敛到 7 个受控原语"（Z.3） |
| 自愈闭环 | `docs/images/x86_64_02c_heal_closed_loop.jpg` | "执行后自动复跑验证"（第三层防护） |
| 事务可逆 | `docs/images/x86_64_03_tx_time_machine.png` | "改坏了能退"（V.1 第四维度） |
| 高密度压测 | `docs/images/x86_64_04_benchmark.png` | "2 万次 stat 负载下 10.7×"（W.2 / 报告第六节） |
| 轻负载压测 | `docs/images/x86_64_04b_benchmark_light.png` | "低密度负载仅增 11.56% 开销" |
| NONE 边界 | `docs/images/x86_64_05_case7_none.jpg` | "越权自愈比不自愈更危险"（Z.5 判定表） |
| RPM 部署 | `docs/images/x86_64_06_rpm_deploy.png` | "一条命令安装、任意目录可用"（部署章） |

> 加速比对外表述统一为**同机型多次采样区间 10.7× ~ 11.52×**，图注标注当次数值；
> 阶段二基线见 `docs/logs/x86_64_phase2/`，避免图与文字数字不一致被追问。

---

## 第 V 章 与同类工具的深度对比

### V.1 对比维度说明

四个维度对应评审最关心的四件事：**怎么拿到证据**（原理）、**代价多大**（性能）、**是否绑定生态**（可移植性）、**改坏了能不能退**（安全）。对比对象为公开可查的四类工具；对未开源或文档未覆盖的细节，一律标注"公开资料未覆盖"，不做推测。

### V.2 四维对比表

| 维度 | `strace` / `ldd` | openEuler EulerCopilot（智能运维助手） | A-Ops / gala-gopher（可观测框架） | sysAK（系统分析工具箱） | **EulerDoctor** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **追踪原理** | `ptrace` 逐调用停获；`ldd` 静态列依赖，不抓运行期失败 | 以日志/指标/知识库问答为主，公开资料未说明其内核事件级取证 | eBPF 采集指标与拓扑，侧重"面"上的健康度 | 提供多类分析子工具（时延、内存、任务等），需人工选用 | eBPF `sys_exit_*` + `signal_deliver` 抓**失败调用与信号**，探针补齐环境证据 |
| **性能损耗** | 2 万次 `stat` 下 `strace` 使耗时放大 11.5~13.3 倍 | 未公开（非逐调用追踪，通常较低） | 采集类开销通常较低，取决于采集粒度 | 视具体子工具而定 | 同场景 +42%~+180%；相对 `strace` 快 11.5~13.3 倍 |
| **openEuler 生态绑定** | 发行版无关 | 强绑定 openEuler 智能运维体系 | 强绑定 openEuler（A-Ops 体系） | 强绑定 openEuler 系 | 面向 openEuler 设计（`bpfcc`/`dnf`/`ss`/`getenforce` 原生命令），但**知识库与探针逻辑可替换发行版** |
| **修复与回滚边界** | 只观测，不修复 | 以建议/问答为主，不直接执行事务级修改（公开资料未显示事务回滚能力） | 以观测与告警为主 | 以诊断分析为主 | **白名单原语 + 事务快照 + 逆序回滚**；越权类显式 `NONE` |

### V.3 定位结论（答辩口径）

> 观测类工具解决"**看见**"，工具箱解决"**能查**"，智能助手解决"**能问**"；EulerDoctor 解决"**改得对、改得回**"。三者是流水线上的不同工位，不是替代关系。我们复用 BCC、复用系统命令、复用大模型，**真正自研的是"44 条知识库 + 门控打分 + 白名单处方 + 事务沙箱"这四层**。

### V.4 第三方开源依赖与协议（合规声明素材）

| 依赖 | 用途 | 许可证 |
| :--- | :--- | :--- |
| BCC（`python3-bpfcc`） | eBPF 程序加载与 perf buffer | Apache-2.0 |
| FastAPI / Uvicorn | Web 大屏服务端 | MIT / BSD-3-Clause |
| Rich | CLI 富文本输出 | MIT |
| ECharts（前端，CDN + 内联兜底） | 压测柱状图 | Apache-2.0 |
| DeepSeek API（可选） | 云端解释增强 | 商业服务条款 |

> 说明：以上条款以各项目官方仓库声明为准，README 与设计文档需同步列出；本项目代码遵循 `MulanPSL-2.0`，文档遵循 `CC-BY-SA 4.0`。

---

## 合入检查清单（给统稿的队友 3）

- [ ] 章节序号重排，`X/Y/Z/W/V` 全部替换为最终编号
- [ ] 第 X.1 与 "内核 eBPF 追踪引擎" 章末衔接一句（探针输入即追踪器输出）
- [ ] 第 V.2 表格中的性能数字与 README 的"双架构实测成绩总览表"保持一致（`13.30× / 11.52× / 9.93×`）
- [ ] 第 Z.6 的引用锚点指向真实存在的 `AI_usage_disclosure.md` 章节号
- [ ] 全文 Mermaid 图在 GitLab 渲染通过（`flowchart` 语法，无 HTML 标签）
- [ ] 术语统一：`处方`（不用"方案"）、`事务`（不用"快照"单称）、`靶场`（不用"用例"）

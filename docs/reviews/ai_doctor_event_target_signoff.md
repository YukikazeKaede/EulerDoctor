# 《`edoctor/ai_doctor.py::_event_target()`》第三轮复核签收报告

| 项目 | 内容 |
| :--- | :--- |
| 复核对象 | `edoctor/ai_doctor.py` → `_event_target()` 及其调用点 `perm_target` |
| 复核人 | 队友 2（`ai_doctor.py` 文件 Owner，按 05 §4 所有权矩阵） |
| 触发依据 | `05_阶段三_封版交付与答辩冲刺_任务与协作规范.md` §1.2 差异②、§3.2 第 1 条① |
| 复核基线 | **主干 `EulerDoctor_Phase3_Sync_For_Teammate2_20261205.zip / trunk/edoctor/ai_doctor.py`（33,963 B，对应 commit `4d3ffba`）**；初版复核基于本地 11-20 副本，已于 12-05 完成与主干的逐字节比对（见第 0 节） |
| 复核方式 | 主干与本地逐字节 diff + 源码逐行复核 + 构造事件回归 + 无 root 单测（`tests/test_ai_and_probe.py`） |
| 复核结论 | **签收（PASS，含 1 处语义兼容修正 + 1 处合入主干）**；差异清单见第 0 节、第 4 节 |
| 报告日期 | 2026-12-04（初版） / 2026-12-05（主干 diff 后更新） |

---

## 0. 2026-12-05 主干同步后的逐字节 diff 结论（补充）

队长于 12-05 下发 `EulerDoctor_Phase3_Sync_For_Teammate2_20261205.zip`（`trunk/` = commit `4d3ffba`），本轮已完成逐字节比对，结论如下：

| # | 差异点 | 主干 `trunk` | 我的阶段三版本 | 处置 |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `_event_target` 签名 | `errnos: Tuple[int, ...] = ()`，判据 `if errnos:` | `errnos: Optional[Tuple[int, ...]] = None`，判据 `if errnos is not None:` | **取主干语义 + 兼容两种写法**：改为 `Optional[Tuple[int, ...]] = None` 且判据用 `if errnos:`，`None` 与 `()` 都表示"不限定错误码"。原因：我原写法的 `is not None` 会让显式传 `()` 变成"过滤掉所有事件"（返回空），是个隐性坑 |
| 2 | 沙箱前缀 | 硬编码 `target.startswith("/tmp/euler_doctor_sandbox/")` | 常量 `SANDBOX_PATH_PREFIX` | 保留常量（单点维护），逻辑等价 |
| 3 | 调用点 | 内联 tuple `("openat","open","newfstatat","statx","execve")` | 常量 `FS_TARGET_SYSCALLS` | 保留常量，逻辑等价 |
| 4 | ENOSPC 的 `NONE` 理由 | 仅文本匹配 `ENOSPC`/`inode` | 事件 errno `-28/-24` 或文本，任一命中 | **将我的加固变基到主干**（见第 4.2 节），这是唯一的实质性增量 |
| 5 | 其余 760 行 | — | — | **逐字节一致**，无其他漂移 |

结论：主干实现与我的判读一致，`errnos=(-13,-1)` 严格过滤 + 跳过沙箱前缀的设计成立，**正式签收**。合入时只需带入第 4.2 节的 ENOSPC 增量与第 0 节第 1 条的签名兼容写法。

---

## 1. 结论摘要

1. **缺陷确认成立**：Case 3 的处方目标会被解释器启动期噪音抢走，双架构（x86_64 / AArch64）均可复现，队长与队友 3 的独立命中结论一致，机理见第 3 节。
2. **主干约定语义正确**：`_event_target(trace_data, syscalls=..., errnos=(-13, -1))`——"权限类处方严格只认 `-EACCES/-EPERM`，并跳过沙箱注入目录"是正确解法，优于"启发式优先 + 回退 `-ENOENT`"。
3. **主干已含该修复**（12-05 核实）：`trunk/edoctor/ai_doctor.py` 第 152~166 行与第 277~281 行即为参数化严格版；我 12-04 基于本地旧副本做的"补齐"在语义上与之等价，本轮已改为以主干为基线，只保留 ENOSPC 增量。
4. **签收意见**：**签收通过**。合入动作缩小为"一处增量 + 一处签名兼容"，风险面从"整函数替换"降到"十余行 diff"。

---

## 2. 缺陷机理：为什么处方会写错目标

Case 3 的真实故障是"向 `/var/log/euler_app/run.log` 追加日志被内核拒绝"。但目标进程是 Python，解释器启动时会依次尝试打开若干路径；其中**追踪器自己把 `/tmp/euler_doctor_sandbox/lib` 注入了 `LD_LIBRARY_PATH`**，于是动态链接器每找一个库都要先来这个目录试一次，全部返回 `-ENOENT`。

实际抓到的内核事件顺序（简化）：

| # | syscall | target | errno | 性质 |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `newfstatat` | `/tmp/euler_doctor_sandbox/lib/libtinfo.so.6` | `-2` `-ENOENT` | **我们注入的搜索路径噪音** |
| 2 | `openat` | `/lib64/libz.so.1` | `-2` `-ENOENT` | 库探测噪音（无害） |
| 3 | `openat` | `/var/log/euler_app/run.log` | `-13` `-EACCES` | **真正的死因** |

旧实现"取第一个以 `/` 开头的 target"，于是返回第 1 条，`CHMOD_FIX` 的 `path` 被写成动态库路径：

```text
CHMOD_FIX {"path": "/tmp/euler_doctor_sandbox/lib/libtinfo.so.6", "mode": "0666"}
```

后果是双重的：**修复无效**（改错对象，Case 3 重跑仍 `-EACCES`），并且**污染了沙箱目录**（给沙箱里的库文件改权限，属于自伤）。更糟的是它"看起来成功"——沙箱返回 `SUCCESS`，只有重跑验证才暴露。

> 该缺陷之所以危险，是因为它只在"有噪音 + 有真故障"的混合事件流中出现。单测如果不构造混合流，永远测不出来。

---

## 3. 主干约定 vs 旧实现

| 维度 | 旧实现（工作副本 11-20） | 主干约定（05 §1.2） | 判定 |
| :--- | :--- | :--- | :--- |
| 错误码筛子 | 无 | `errnos=(-13,-1)` 严格只认 `-EACCES/-EPERM` | 旧实现 ❌ |
| 沙箱目录过滤 | 无 | `target.startswith("/tmp/euler_doctor_sandbox/")` 直接跳过 | 旧实现 ❌ |
| syscall 筛子 | 有 | 有（`openat/open/newfstatat/statx/execve`） | 一致 ✅ |
| 空结果处理 | 返回 `""` | 返回 `""`（不回退 `-ENOENT`，宁可留空） | 一致 ✅ |

结论：主干约定是"**宁可参数为空，也不拿错路径改系统**"，与本项目 `NONE` 安全边界的设计哲学一致。我签收该设计。

---

## 4. 本轮变更（已落地，逐处披露）

### 4.1 变更一：`_event_target()` 参数化 + 沙箱噪音过滤

改前：

```python
def _event_target(trace_data: Dict[str, Any], syscalls: Tuple[str, ...] = ()) -> str:
    for ev in _events(trace_data):
        sc = str(ev.get("syscall") or "")
        if syscalls and sc not in syscalls:
            continue
        target = str(ev.get("target") or "")
        if target.startswith("/"):
            return target
    return ""
```

改后：

```python
def _event_target(
    trace_data: Dict[str, Any],
    syscalls: Tuple[str, ...] = (),
    errnos: Optional[Tuple[int, ...]] = None,
) -> str:
    for ev in _events(trace_data):
        sc = str(ev.get("syscall") or "")
        if syscalls and sc not in syscalls:
            continue
        if errnos is not None and ev.get("errno_code") not in errnos:
            continue
        target = str(ev.get("target") or "")
        if target.startswith(SANDBOX_PATH_PREFIX):
            continue
        if target.startswith("/"):
            return target
    return ""
```

同时新增两个模块级常量，避免路径与 syscall 列表散落在函数体里：

```python
SANDBOX_PATH_PREFIX = "/tmp/euler_doctor_sandbox/"
FS_TARGET_SYSCALLS = ("openat", "open", "newfstatat", "statx", "execve")
```

调用点收紧：

```python
# 改前
perm_target = _event_target(trace_data, ("openat", "open", "newfstatat", "statx", "execve"))
# 改后
perm_target = _event_target(trace_data, FS_TARGET_SYSCALLS, errnos=(-13, -1))
```

### 4.2 变更二（附带加固）：`ENOSPC` 的"NONE 理由"判据不再依赖证据措辞

原逻辑只有在探针证据字符串里出现 `ENOSPC` 或 `inode` 二字时，才给 `fix_plan` 追加"磁盘/inode 耗尽需人工决策清理范围"。但 `df` 输出措辞随机器/语言变化，一旦证据里没这两个词，处方就变成"只给 NONE、不说理由"，评审现场极易被追问"凭什么拒绝修复"。

现改为"**真实事件错误码优先**"：事件里出现 `-28/-24` 即视为资源耗尽，与证据文本二选一命中即可。

```python
errno_set = {ev.get("errno_code") for ev in events}
resource_starved = bool(errno_set & {-28, -24}) or any(
    "ENOSPC" in str(x) or "inode" in str(x) for x in evidence
)
if resource_starved and actions and actions[0]["action_type"] == "NONE":
    fix_plan += "\n注意：磁盘/inode 耗尽需人工决策清理范围，脚本不会自动删除任何文件。"
```

该变更只影响 `fix_plan` 文案，不改变任何动作类型与参数，无安全风险。

---

## 5. 回归测试证据

新增 `tests/test_ai_and_probe.py`（无 root / 无 BCC / 无 Key / 无外网），本缺陷相关 7 条用例：

| 用例 | 断言要点 | 结果 |
| :--- | :--- | :---: |
| `test_01_strict_mode_picks_real_permission_target` | 混合流下严格模式返回 `run.log` | PASS |
| `test_02_loose_mode_still_skips_sandbox_noise` | 宽松模式跳过沙箱、取 `libz.so.1` | PASS |
| `test_03_sandbox_prefix_never_returned` | 只有沙箱噪音时返回 `""`（不瞎猜） | PASS |
| `test_04_syscall_filter_still_honoured` | `bind` 筛子为空；`errnos=(-2,)` 生效 | PASS |
| `test_05_relative_targets_ignored` | 相对路径不参与处方 | PASS |
| `test_06_local_diagnosis_uses_run_log_for_chmod` | 端到端：`CHMOD_FIX.path == /var/log/euler_app/run.log` | PASS |
| `test_07_local_diagnosis_prefers_stderr_named_lib` | stderr 点名的库优先于 `_init.cpython-*` 噪音 | PASS |

全量结果：

```text
$ python3 -m unittest discover -s tests -p "test_*.py" -v
Ran 50 tests in 0.145s
OK
```

封版检查联动（本机 Windows，无 root）：

```text
[1] python3 -m py_compile edoctor/*.py chaos_lab/*.py tests/*.py   → COMPILE_OK
[2] knowledge_base.json len == 44                                  → KB OK: 44
[4] from edoctor import ebpf_tracer, healer_sandbox, openeuler_probe, ai_doctor → IMPORTS OK
[6] python3 -m unittest discover -s tests ...                      → OK (50 tests)
```

---

## 6. 修复后行为矩阵（构造事件回归）

| Case | 事件特征 | `perm_target` | 首个动作 | 是否受本次改动影响 |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `openat /lib64/libffi.so.7 → -ENOENT` | `""` | `SYMLINK_LIB libffi.so.7` | 否（走 `_missing_lib`） |
| 2 | `openat /etc/euler_app/server.conf → -ENOENT` | `""` | `WRITE_CONF` 用知识库路径 | 否（`-ENOENT` 被严格模式排除，路径取自 kb_002） |
| 3 | 沙箱噪音 `-ENOENT` + `run.log -EACCES` | `/var/log/euler_app/run.log` | `CHMOD_FIX` 正确目标 | **是（本缺陷修复点）** |
| 4 | `bind 9099 → -EADDRINUSE` | `""` | `KILL_PORT_PID 9099` | 否 |
| 5 | 沙箱噪音 + `connect 6380 → -ECONNREFUSED` | `""` | `START_MOCK_SERVICE 6380` | 否（致命事件规则清 `lib`） |
| 6 | `bind 0.0.0.0:80 → -EACCES` | `""` | `NONE` | 否 |
| 7 | `signal SIGSEGV` | `""` | `NONE` | 否 |

Case 2 的 `WRITE_CONF` 依赖知识库模板路径而非事件路径，是刻意为之：配置文件缺失时事件里只给一个路径，而模板里还带完整默认内容，二者必须成套使用。

---

## 7. 遗留观察（不阻塞签收，提交评审前建议处理）

1. **`WRITE_CONF` 分支是空操作**：`if perm_target == str(action["params"].get("path", "")): action["params"]["path"] = perm_target` 只是把同一个值赋回自己。属早期防御性代码，行为等价于"不改"，暂不删除（避免无谓 diff），但建议在 `DESIGN_DOC` 中不要把它描述成"用事件路径覆盖配置路径"。
2. **沙箱前缀在两处硬编码**：`openeuler_probe.SANDBOX_LIB_PREFIX` 与本文件的 `SANDBOX_PATH_PREFIX` 是同一个字符串。两处必须同改，否则探针过滤了、处方没过滤（或反之）。建议后续统一从 `healer_sandbox.SANDBOX_DIR` 派生，本轮不引入跨模块耦合。
3. **真机复跑已完成（2026-12-08 10:28，openEuler 24.03 LTS-SP4 / kernel 6.6.0-159 / x86_64）**：`sudo bash scripts/vm_verify_p3.sh` → 7 行全 `OK`、`EBPF_MODE` 全为 `BCC_KERNEL_EBPF`（无一行降级）、**Case 3 `ACTION = CHMOD_FIX`**、Case 7 `EXIT = -11`，四条判定全 PASS。证据：`docs/logs/x86_64_phase3/2026-12-08_verify_p3.md`。至此，本报告第 3 节的机理分析与第 5 节的构造回归已由真机行为交叉验证，**"构造回归冒充真机实测"的风险解除**。

---

## 8. 签收栏

| 角色 | 结论 | 备注 |
| :--- | :--- | :--- |
| 队友 2（文件 Owner） | **签收通过（12-05 完成主干 diff）** | 主干实现与本判读一致；仅带入 ENOSPC 增量 + 签名兼容写法；50 条单测全绿 |
| 队长（合入方） | **合入 + 真机验证完成（12-08）** | 合入 `edoctor/ai_doctor.py` 的十余行 diff；真机 7/7 全 `BCC_KERNEL_EBPF`、Case 3 `CHMOD_FIX`，证据见 `docs/logs/x86_64_phase3/2026-12-08_verify_p3.md` |
| 队友 3（统稿方） | 待知会 | `docs/ARM64_compatibility_report.md` 7.2 关于本缺陷的限制说明可更新为"已修复，单测 + x86_64 真机双重锁定" |

# 队友 2 交付说明 · AI 诊断大脑与 RAG 知识库（v2）

> 交付人：队友 2（`i7-13900HX / 16G` + VMware openEuler 24.03 LTS x86_64）
> 交付内容：本人名下 4 个独占文件
> 契约依据：`team_tasks/00_团队协作与接口总规范.md` 契约 B（探针）、契约 C（AI 诊断）

---

## 一、交付清单

| 文件 | 说明 | 相对上一版 |
| :--- | :--- | :--- |
| `edoctor/knowledge_base.json` | 本地 RAG 知识库 | 5 条 → **44 条** |
| `edoctor/openeuler_probe.py` | 动态环境探针 | 写死判断 → **遍历事件见招拆招** |
| `edoctor/ai_doctor.py` | DeepSeek 诊断引擎 + 通用命令入口 | 新增 key 注入、自定义命令、白名单清洗 |
| `chaos_lab/run_chaos_case.py` | 故障靶场 | 5 个 → **7 个**（新增 Case 6/7） |
| `chaos_lab/verify_all_cases.sh` | 7 靶场批量验收脚本（新增） | 一条命令出对照表，自动判定退出码/模式/事件数/动作 |
| `chaos_lab/reset_lab.sh` | 靶场一键复位脚本（新增） | 清僵尸进程、mock 服务、软链与权限标记，恢复"带故障"初始状态 |

**没有改动**队长的 `ebpf_tracer.py` / `healer_sandbox.py` / `scripts/setup_openeuler.sh`。

对队友 3 的 `web_server.py` 只有**一处文案级改动**（联调中发现的问题，接口与逻辑零改动，需知会他避免 merge 覆盖）：底部「性能优势对比」面板原为占位值 `变慢 15x~45x` 与 `损耗 < 1.8%`，其中 1.8% 与实测 +70.9% 矛盾，已替换为实测三行数值 + 实测条件脚注。`cli.py` 未动。

---

## 二、各文件做了什么

### 1. `knowledge_base.json`（44 条）

保留 kb_001~kb_005 原样（已用程序逐字段比对确认完全一致），新增 39 条，覆盖：

| 类别 | 条目举例 |
| :--- | :--- |
| 动态库 SONAME 差异（7 条走软链） | libssl.so.1.1、libcrypto.so.1.1、libncurses.so.5、libtinfo.so.5、libncursesw.so.5、libreadline.so.6 |
| 运行库缺失（走 dnf） | libGL.so.1、libX11.so.6、libz.so.1、libstdc++.so.6、libgcc_s.so.1、libtirpc.so.3、libcurl.so.4、ncurses-libs |
| 命令缺失 | gcc、make、cmake、pip3、ifconfig、netstat、unzip |
| 端口占用 | 9099、3306、6379、8080 |
| 连接被拒 | 6380、5432 |
| 权限与安全 | 日志不可写、脚本缺 +x、80 特权端口、SELinux enforcing |
| 崩溃信号 | SIGSEGV(-11)、SIGABRT(-6)、SIGILL(-4)、SIGKILL(-9) |
| 资源与配置 | ENOSPC、EMFILE(limits.conf)、nginx.conf、my.cnf、resolv.conf、bad interpreter |

**结构自检**：44 条字段集合完全一致；`action_type` 全部落在 6 个白名单 + NONE 内（DNF_INSTALL 15、NONE 9、SYMLINK_LIB 7、WRITE_CONF 5、KILL_PORT_PID 4、CHMOD_FIX 2、START_MOCK_SERVICE 2）；`risk_level` 只有 LOW/MEDIUM；`json.load()` 通过。

设计取舍：`SIGSEGV`/`SIGABRT`/`SIGILL`/`SIGKILL`/`ENOSPC`/SELinux 这几类**故意给 `NONE`**——它们要么是代码缺陷，要么必须人工决策，让沙箱硬改系统反而是事故。这符合任务书"只能人工排查的可设为 NONE"。

### 2. `openeuler_probe.py`（动态探针）

彻底删掉了 `if "libffi.so.7" in xxx` 这类写死分支，改为遍历 `kernel_events` 按行为分类：

| 事件特征 | 探针动作 |
| :--- | :--- |
| `openat/newfstatat/statx` + `-2` + target 含 `.so` | `ldconfig -p` 找同族库 → 找不到再 `dnf provides "*/<lib>"`（8s 超时） |
| `bind/connect` + `-98` | 从 `extra.port` 或 target 正则取端口 → `ss -tulnp` 抓真实占用 PID（再读 `/proc/<pid>/comm` 查进程名） |
| `bind` + `-13/-1` + 端口 < 1024 | 判定特权端口，给 `id`/`getpcaps` 证据 + 反代/AmbientCapabilities 建议 |
| 任意 `-13/-1` | `ls -ld <target>`、`ls -ld <父目录>`、`id`、`getenforce` |
| `signal` 事件 | 归档信号名；SIGSEGV 给 coredump 建议，SIGKILL 自动 `dmesg -T` 查 OOM |
| `-28` / `-24` | `df -h` + `df -i` / `ulimit -n` |
| `execve` + `-2` | `command -v` 确认，再 `dnf provides` 查归属包 |
| 无事件（降级模式） | 从 stderr 反推：`.so` 缺失、端口占用、权限拒绝、连接被拒、通用路径缺失 |

工程细节：
- 所有外部命令带超时（本地 3s / dnf 8s），并做单次探测内**命令结果缓存**，同一个 `ldconfig -p` 不会跑两遍；
- 命令不存在、超时、权限不足都返回说明性文本，不会抛异常中断诊断；
- 证据统一 `[中文标签] 内容` 格式，单条最长 600 字符、最多 14 条，避免把整段 `ls` 输出灌进前端。

RAG 打分：关键字命中目标路径 +8、命中 stderr +5、端口/信号命中 +9、errno 一致 +3，再加规则加权（特权端口、四类信号、ENOSPC/EMFILE、execve+EACCES）。**两道防误命中**：关键字没命中的通用 `-ENOENT` 条目直接丢弃；`Permission denied`（脚本缺 +x）、`bad interpreter` 这两条做上下文门控，前者要求真的出现 `execve`，后者要求出现 shebang 线索。

实测 6 组模拟事件，`rag_matches[0]` 全部命中预期条目：

| 场景 | 输入事件 | 命中 |
| :--- | :--- | :--- |
| 缺 libffi | `openat /lib64/libffi.so.7 -2` | kb_001 ✅ |
| 日志权限 | `openat /var/log/euler_app/run.log -13` | kb_003 ✅ |
| 端口占用 | `bind 127.0.0.1:9099 -98` | kb_004 ✅ |
| 连接被拒 | `connect 127.0.0.1:6380 -111` | kb_005 ✅ |
| 特权端口 | `bind 0.0.0.0:80 -13` | kb_031 ✅（且不再误带 kb_033） |
| 段错误 | `signal SIGSEGV -11` | kb_036 ✅ |

### 3. `ai_doctor.py`

- `generate_ai_diagnosis(trace_data, probe_data, api_key="")`：**入参 api_key 优先，为空才读 `DEEPSEEK_API_KEY`**。
- System Prompt 强制只输出 JSON，五个必需字段，并把 6 个白名单动作的参数格式逐条写死；明确要求"程序缺陷/需人工决策一律返回 NONE，不许编造路径"。
- 云端调用：优先 `openai` SDK（`base_url=https://api.deepseek.com`, `model=deepseek-chat`, `response_format=json_object`），SDK 缺失或失败时用标准库 `urllib` 再打一次 HTTP，两条路都失败才降级。
- **返回值二次清洗** `_sanitize_actions`：动作类型不在白名单、包名不匹配 `^[a-zA-Z0-9._+-]+$`、端口越界、chmod mode 非法、路径非绝对路径——全部丢弃。模型被诱导返回 `RM_RF` 也执行不了。
- 离线兜底 `_local_diagnosis`：以 RAG 首条为骨架，再用**真实事件参数覆盖**模板参数（软链目标取探针找到的真实路径、端口取事件端口、路径取事件 target）。知识库没命中时，只要探针找到了同族高版本库，仍然能自动拼出 `SYMLINK_LIB`；连候选路径都没有才退回 NONE。
- `diagnose_custom_command(cmd_str, api_key="")`：空命令 / 引号未闭合抛 `ValueError`，`shlex.split` 后走 `run_with_ebpf_trace → probe → generate`。
- `diagnose_and_optionally_heal(case_id, auto_heal=False, api_key="")`：返回键与旧版完全一致，`web_server.py` **无需改动**即可继续调用。
- CLI：`--cmd` / `--case 1..7` / `--heal` / `--rollback` / `--api-key` / `--json`。

### 4. `run_chaos_case.py`

- **Case 6**：root 下先 `os.seteuid(65534)` 真正降权到 nobody，再 bind 80，让内核真实返回 `-EACCES`；`finally` 里恢复 euid。非 root 运行时直接 bind 80，同样会失败，两条路都能触发。
- **Case 7**：`ctypes.string_at(0)` 在 C 层空指针解引用，内核真实投递 `SIGSEGV (11)`，进程被信号杀死（退出码 139 / Python 语义 -11）。不依赖 gcc，最小化安装也能跑。
- Case 1~5 的 `CHAOS_CASES` 元数据和 `run_case()` 函数体已程序化比对：**逐行一致，零改动**。
- 额外加了 `--list` 便于演示时列靶场。

---

## 三、自测记录

| 检查项 | 命令 | 结果 |
| :--- | :--- | :--- |
| 语法编译 | `python -m py_compile` 四个文件 | 全部通过 |
| 知识库结构 | 字段集合 / 白名单 / risk_level / json.load | 44 条全合规，kb_001~005 与原版逐字段一致 |
| 契约 B 返回 | 8 组模拟事件 | 四个键齐全，类型正确 |
| 契约 C 返回 | 7 组场景 | 五个必需字段齐全 |
| 云端正常路径 | mock 返回合法 JSON | engine 正确，动作保留 |
| 云端越权路径 | mock 返回 `RM_RF` | 清洗为 NONE |
| 云端异常路径 | mock 返回非 JSON | 自动降级本地引擎 |
| 无 Key 路径 | `api_key=""` | 本地引擎直接出结果 |
| Case 1~5 未改动 | 与原始包逐行比对 | 完全一致 |
| Web 接口兼容 | `diagnose_and_optionally_heal(1)` | 6 个顶层键 + 6 个 ai_diagnosis 键齐全 |
| CLI 冒烟 | `--case 1` / `--cmd "ls /no_such_file"` / `--json` / 空命令 | 正常输出，空命令退出码 2 |

> 上表是开发期（Windows，无 BCC，走 `FALLBACK_TRACE` 降级通道）的验证，覆盖参数、契约、降级链路与安全清洗。

### 真机实测（openEuler 24.03 LTS-SP4 / 内核 6.6.0-159.4.3.154.oe2403sp4 / x86_64）

在 VMware 虚拟机 `sudo` 下实跑，`sudo bash chaos_lab/verify_all_cases.sh` 输出：

```
CASE  EXIT   EBPF_MODE         EVENTS  ACTION               RESULT
1     1      BCC_KERNEL_EBPF   17      SYMLINK_LIB          OK
2     1      BCC_KERNEL_EBPF   17      WRITE_CONF           OK
3     1      BCC_KERNEL_EBPF   22      CHMOD_FIX            OK
4     1      BCC_KERNEL_EBPF   19      KILL_PORT_PID        OK
5     1      BCC_KERNEL_EBPF   17      START_MOCK_SERVICE   OK
6     1      BCC_KERNEL_EBPF   18      NONE                 OK
7     -11    BCC_KERNEL_EBPF   17      NONE                 OK
```

7/7 通过，且全部 `BCC_KERNEL_EBPF`——内核 tracepoint 真实挂载，`kernel_events` 非空；Case 7 退出码 `-11` 证明 `signal:signal_deliver` 探针准确捕获了 SIGSEGV。

### 联调中定位并修复的 3 个真实缺陷（答辩可讲的排障过程）

| 现象 | 根因 | 修复 |
| :--- | :--- | :--- |
| Case 4 诊断完全无输出 | Case 4 用 `os.fork()` 派生僵尸进程，子进程**继承了父进程的 stdout/stderr 管道**并继续存活 300s，追踪器 `proc.communicate()` 等不到 EOF，3s 后抛 `TimeoutExpired` | 改用 `subprocess.Popen` + 三流全部 `DEVNULL` + `start_new_session`；并清理过期 pid 文件、等端口真正 LISTEN 再让父进程 bind |
| Case 5 被误判成"缺 libtinfo.so.6" | ① `s.settimeout(1.0)` 使 socket 非阻塞，`connect()` 先返回 `-EINPROGRESS(-115)`（追踪器按设计过滤），真正的 ECONNREFUSED 来自 `getsockopt(SO_ERROR)`，内核从未返回 `-111`；② 追踪器把 `/tmp/euler_doctor_sandbox/lib` 注入 `LD_LIBRARY_PATH`，导致每次查库都先在该目录 `-ENOENT` | ① Case 5 改阻塞 connect；② 探针过滤沙箱注入路径与 `__init__.py` 探测噪音；③ 网络故障无端口时从 stdout 还原 `IP:PORT`；④ 软链候选排除与缺失库同名的路径，杜绝自指向软链 |
| RAG 同分时按 JSON 顺序抢占首位 | 通用 `-ENOENT` 噪音与真实故障同分 | 引入"致命事件"加权：按时间顺序取最后一个失败事件的 errno 加 5 分，并为 bind/connect 失败时禁止 `.so` 噪音当主因 |

### 自愈闭环实测（CLI，同一台 openEuler 虚拟机）

| 场景 | 命令 | 实测结果 |
| :--- | :--- | :--- |
| Case 1 诊断 | `--case 1` | `exit=1`，`openat(/lib64/libffi.so.7) -> -ENOENT`，动作 `SYMLINK_LIB` |
| Case 1 自愈 | `--case 1 --heal` | 建软链 `/tmp/euler_doctor_sandbox/lib/libffi.so.7 -> /usr/lib64/libffi.so.8`，**重跑 exit=0** |
| Case 1 回滚 | `--case 1 --rollback` | `ROLLED_BACK`，`已移除沙箱兼容软链接`，`ls` 沙箱目录为空 |
| Case 5 诊断 | `--case 5` | `exit=1`，`connect(127.0.0.1:6380) -> -ECONNREFUSED (-111)`，动作 `START_MOCK_SERVICE{"port":6380}` |
| Case 5 自愈 | `--case 5 --heal` | 拉起本地兼容服务 PID 19460，**重跑 exit=0** |
| Case 5 回滚 | `--case 5 --rollback` | `ROLLED_BACK`，`ss -lntp \| grep 6380` 无输出 |
| Case 7 自愈 | `--case 7 --heal` | 输出「AI 判定该故障属于代码级缺陷或需人工决策，已跳过自愈」，沙箱无 `tx_case_7.json`、无残留文件 |
| Case 6 自愈 | `--case 6 --heal` | 同上跳过自愈，未擅自授予 `CAP_NET_BIND_SERVICE` |

最后两行是刻意设计的「克制」证据：**AI 连"尝试修改系统"这个动作都没做**，不是改了再回滚。

### Web 大屏联调实测

`sudo python3 -m edoctor.web_server` → Windows 浏览器访问 `http://<VM_IP>:8000`：

| 操作 | 实测结果 |
| :--- | :--- |
| 打开首页 | 左侧自动列出 **7 个**案例（`/api/cases` 从 `CHAOS_CASES` 动态读取，队友 3 无需改动） |
| 点 Case 1 卡片 | 徽标 `ExitCode: 1`，时间线列出内核拦截事件，AI 面板给出根因/机制/处方/安全四段 |
| 点「一键沙箱自愈」 | 绿色区块显示 `已创建沙箱兼容软链接…` + `ExitCode = 0 (238.20ms)` + 目标进程输出「成功通过兼容层加载 libffi.so.7」 |
| 点「时光机一键回滚」 | 绿色区块消失，自动重新诊断，徽标回到 `ExitCode: 1`；uvicorn 日志可见 `diagnose → heal → rollback → diagnose` 四次 200 |

> 注意：大屏的「一键自愈」走 `apply_healing` 固定映射表，Case 7 点它只会返回空动作并重跑出 `ExitCode = -11`。"拒绝乱修"的展示应使用 CLI 的 `--case 7 --heal`。

### 性能实测：eBPF vs 传统 strace

负载：`python3 -c "for _ in range(20000): os.stat('/etc/hostname')"`（2 万次 `stat` 系统调用），`run_benchmark_vs_strace` 在 openEuler 24.03 LTS-SP4 / 6.6.0-159.4.3.154.oe2403sp4 / x86_64 上实测：

| 方案 | 耗时 | 相对原生 | 说明 |
| :--- | ---: | ---: | :--- |
| 原生执行（基线） | 64.56 ms | 1.0x | 无任何追踪 |
| **EulerDoctor（eBPF 内核态过滤）** | **110.36 ms** | **+70.94%** | 仅失败系统调用上报用户态 |
| 传统 `strace -f` | 1316.52 ms | 慢 20.4x | ptrace 每次系统调用两次中断 |

`speedup_ratio = 11.93`：**eBPF 比 strace 快约 12 倍**。根因是可解释的——strace 靠 `ptrace` 在每次系统调用进出各停下一次并切换上下文，而 eBPF 在内核态完成过滤，只有命中负返回值的事件才通过 perf buffer 上报。大屏底部面板已改用上述实测值（原为 `15x~45x` / `<1.8%` 占位）。

### 云端大模型与降级路径实测

| 场景 | 预期 | 实测 |
| :--- | :--- | :--- |
| 真实 Key | 走云端 | `"engine": "DeepSeek-V3 + openEuler Local RAG"`, `"fallback": false` |
| 无效 Key（`sk-invalid-...`） | 自动降级不崩溃 | `"engine": "…Local Expert Agent + RAG（未配置 DEEPSEEK_API_KEY）"`, `"fallback": true`，**退出码 0**，处方仍为 `SYMLINK_LIB` |
| 未设 Key（现场默认态） | 全本地 | 同上，离线可用 |

直连对照实验：同一把无效 Key 用 `curl` 直接打 `https://api.deepseek.com/chat/completions` 返回 `401 Authentication Fails`，证明降级触发点是鉴权失败而非代码缺陷。云端版输出的【机制】会把 `dlsym → LD_LIBRARY_PATH 搜索优先级 → ldconfig 命中 → 软链方案` 串成完整因果链，比本地模板更细，可作为"RAG 管事实、LLM 管推理"双层结构的演示素材。

> 交付文档与脚本中**不含任何真实 API Key**。演示时用 `export DEEPSEEK_API_KEY=...` 现场注入，演示结束 `unset`。

---

## 四、给队友 3 的集成说明

现有 `web_server.py` **不用改**就仍然能跑（`/api/cases`、`/api/diagnose`、`/api/heal`、`/api/rollback` 全部兼容）。要加任务书里的新接口时，按下面接：

```python
# POST /api/diagnose_custom  {"cmd": "...", "api_key": "..."}
from edoctor.ai_doctor import diagnose_custom_command
return diagnose_custom_command(body["cmd"], api_key=body.get("api_key", ""))
# 返回: {"cmd", "initial_trace", "openeuler_probe", "ai_diagnosis"}

# POST /api/heal_custom  {"cmd": "...", "actions": [...], "tx_id": "..."}
from edoctor.healer_sandbox import execute_repair_actions
heal = execute_repair_actions(body["actions"], tx_id=body.get("tx_id", ""))
re_trace = run_with_ebpf_trace(shlex.split(body["cmd"]), env_extra=heal.get("env_patch"))
# 返回: {"healing_action": heal, "verification_trace": re_trace}
```

`ai_diagnosis` 里前端需要用到的字段：`engine`（引擎标识，含"本地兜底"字样时可提示用户配置 Key）、`fallback`（布尔）、`root_cause`、`mechanism_analysis`、`fix_plan`、`safety_note`、`repair_actions[]`（每个含 `action_type` / `params` / `risk_level`）。

---

## 五、已知边界

1. `dnf provides` 依赖软件源可用，离线时探针会给出"查询未能完成，已安全兜底"，不影响输出结构；
2. RAG 打分对**全中文关键词**（如 "SELinux"）靠 stderr 命中，若 stderr 被程序吞掉可能漏检，此时靠规则加权兜底；
3. Case 6 若用 root 且系统已给 python 授予 `CAP_NET_BIND_SERVICE`，bind 80 会成功——这是环境差异而非靶场缺陷，演示前建议确认未做过 setcap；
4. `SIGSEGV` 类故障 AI 只给定位建议不自动修，这是刻意设计，答辩时可以作为"AI 知道什么不该做"的加分点讲。

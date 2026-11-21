# 队长（成员 1）任务书：OS 内核取证与安全自愈沙箱（含 AI 指令包）

* **负责人**：队长（`i9-14900HX / 16G` + VMware `openEuler 24.03 LTS x86_64`）
* **独占负责的文件（只改这些文件）**：
  1. `edoctor/ebpf_tracer.py`（核心 eBPF 内核追踪引擎 + `strace` 性能对比函数）
  2. `edoctor/healer_sandbox.py`（通用安全沙箱自愈执行器 + 事务回滚引擎）
  3. `scripts/setup_openeuler.sh`（openEuler 环境依赖维护）
* **必须遵守的总规范**：所有函数名、入参和返回 JSON 结构严格遵守 `team_tasks/00_团队协作与接口总规范.md`。

---

## 第一部分：队长核心开发任务清单

### 任务 1：升级 `edoctor/ebpf_tracer.py`（从 Demo 版升级为通用全链路内核追踪器）
1. **父子进程树全追踪**：目前只追踪了单个 `TARGET_PID`。需在 eBPF C 代码里增加 `TRACEPOINT_PROBE(sched, sched_process_fork)` 和 `BPF_HASH(tracked_pids, u32, u8)`，只要是目标进程派生出来的子进程、孙进程，全部自动加入 `tracked_pids` 追踪范围！
2. **真实网络端口与 IP 提取**：在 `sys_enter_bind` 和 `sys_enter_connect` 中读取 `struct sockaddr_in` 指针（使用 `bpf_probe_read_user`），提取真实的 `sin_port`（大小端转换 `bpf_ntohs`）和 IPv4 地址，把 `target` 从写死的 `"socket_bind"` 变成真实的 `"127.0.0.1:8080"` 或 `"0.0.0.0:9099"`！
3. **崩溃信号捕获**：新增 `TRACEPOINT_PROBE(signal, signal_deliver)`，当目标进程收到 `SIGSEGV (11)`、`SIGABRT (6)`、`SIGILL (4)`、`SIGKILL (9)` 时，立刻向用户态上报崩溃信号事件。
4. **支持传入自定义环境变量**：`run_with_ebpf_trace(cmd, env_extra=None, timeout_sec=15)` 支持注入 `LD_LIBRARY_PATH=/tmp/euler_doctor_sandbox/lib`，这样沙箱修好缺库问题后重跑任意程序就能直接生效！
5. **实现 `eBPF vs strace` 性能压测对比函数**：新增 `run_benchmark_vs_strace(cmd)`，分别用 `strace -f` 和你的 `run_with_ebpf_trace` 运行同一条命令，返回毫秒耗时和加速比（供队友 3 在网页上画柱状图）。

### 任务 2：升级 `edoctor/healer_sandbox.py`（从“只修 5 个 case”升级为“通用原语自愈 + 通用事务回滚”）
1. **保留兼容旧接口**：保留 `apply_healing(case_id)` 和 `rollback_healing(case_id)`，保证现有 5 个靶场按钮继续正常工作。
2. **新增通用原语执行器 `execute_repair_actions(actions, tx_id)`**：根据 AI 输出的通用修复动作列表安全执行：
   * `SYMLINK_LIB`：自动在 `/tmp/euler_doctor_sandbox/lib/` 创建软链接；
   * `DNF_INSTALL`：对包名做白名单正则校验（防止命令注入！）后执行 `dnf install -y <pkg>`；
   * `CHMOD_FIX`：记录文件原本的权限（`os.stat(path).st_mode`）到事务快照后再修改权限；
   * `KILL_PORT_PID`：先通过 `ss -tulnp` 查出占用端口的进程 PID，**安全防护：严禁杀 PID=1 或 sshd/systemd 等系统关键进程**，仅杀普通冲突进程；
   * `WRITE_CONF`：如果目标配置文件已存在，先备份原文件到 `/tmp/euler_doctor_sandbox/backups/` 再写入新内容。
3. **新增通用事务回滚 `rollback_transaction(tx_id)`**：读取对应的 JSON 快照，把权限恢复原值、删除新建软链接/配置文件或还原备份文件（注：`DNF_INSTALL` 记录在案并提供卸载或状态标注）。

---

## 第二部分：直接复制喂给你的 AI（Antigravity / DeepSeek）的提示词指令包

> 💡 **操作方法**：当你准备做任务 1 或任务 2 时，把下面对应的代码块**完整复制**发给你的 AI，它就会严格按接口契约帮你写出可直接运行的专业代码！

### 指令包 1A（用于让 AI 升级 `edoctor/ebpf_tracer.py`）
```text
请你帮我升级 D:\A应技大\2026全国大学生计算机系统能力大赛\edoctor\ebpf_tracer.py 文件。
请严格遵守 team_tasks/00_团队协作与接口总规范.md 中的【契约 A】。

具体技术要求如下：
1. 保持原有 BCC (from bcc import BPF) 架构，并在无 bcc 环境时保留异常捕获降级模式。
2. 在 BPF C 程序中：
   - 使用 BPF_HASH(tracked_pids, u32, u8) 替代单一的 TARGET_PID 宏比较。启动时由 Python 往 tracked_pids 写入主进程 PID，并在内核新增 TRACEPOINT_PROBE(sched, sched_process_fork)，当 parent_pid 在 tracked_pids 中时，自动把 child_pid 也插入 tracked_pids！进程退出时 (sched_process_exit) 可清理。
   - 在 sys_enter_bind / sys_enter_connect 中暂存 sockaddr 指针（用 BPF_HASH 按 pid_tgid 存），在 sys_exit_bind / sys_exit_connect 若 ret < 0，用 bpf_probe_read_user 读取 struct sockaddr_in，如果是 AF_INET (family == 2)，提取真实的 IPv4 地址和端口（注意大端序转小端序），组装成可读信息传回用户态，格式如 "127.0.0.1:9099"。
   - 新增 TRACEPOINT_PROBE(signal, signal_deliver)，如果当前 pid 在 tracked_pids 中且 sig 为 4(SIGILL)、6(SIGABRT)、9(SIGKILL)、11(SIGSEGV)，向 perf_buffer 上报信号事件，syscall 字段填 "signal"，target 填信号名（如 "SIGSEGV"），errno_code 填 -sig。
   - 保留对 /etc/ld.so.preload、glibc-hwcaps 等正常动态链接目录探测噪音的过滤。
3. 修改函数签名：
   def run_with_ebpf_trace(cmd: List[str], env_extra: Dict[str, str] = None, timeout_sec: int = 15) -> Dict[str, Any]:
   - 如果 env_extra 为 None，默认自动把 "/tmp/euler_doctor_sandbox/lib" 追加到环境变量 LD_LIBRARY_PATH 中，以便重跑时自动命中沙箱兼容动态库！
   - 注意：为了防止 eBPF 挂载前的 100ms 竞态丢失主进程事件，可在启动子进程前用 Python preexec_fn 或先启动探针再拉起子进程（如果用 BPF 传参或先让子进程短暂等待/先插 PID 均可，请用最稳妥且同时兼容 Python 命令与任意二进制命令的方式处理，例如在 Popen 后立即写入 tracked_pids 并允许短延迟，或通过追踪 execve 匹配目标命令）。请确保同时兼容 `python3 -m chaos_lab.run_chaos_case 1` 和任意普通命令（如 `ls /no_such_file`、`./my_app`）。
   - 返回字典必须包含：cmd, pid, tracked_pids, exit_code, duration_ms, ebpf_mode, stdout, stderr, kernel_events。
4. 新增函数：
   def run_benchmark_vs_strace(cmd: List[str]) -> Dict[str, Any]:
   - 分别用 `strace -f -o /dev/null` 和 `run_with_ebpf_trace` 各执行一次 cmd（若系统未装 strace 则给出提示）。
   - 返回 {"cmd": ..., "ebpf_ms": ..., "strace_ms": ..., "speedup_ratio": ..., "ebpf_overhead_pct": ...}。

请先说明你的实现思路并修改代码，同时确保代码能在 openEuler 24.03 LTS (x86_64 & aarch64) 下通过 BCC 编译。
```

### 指令包 1B（用于让 AI 升级 `edoctor/healer_sandbox.py`）
```text
请你帮我升级 D:\A应技大\2026全国大学生计算机系统能力大赛\edoctor\healer_sandbox.py 文件。
请严格遵守 team_tasks/00_团队协作与接口总规范.md 中的【契约 D】。

具体要求如下：
1. 完整保留现有的 apply_healing(case_id: int) 和 rollback_healing(case_id: int)，确保原有的 5 个测试靶场功能不受任何影响。
2. 新增通用事务修复函数：
   def execute_repair_actions(actions: List[Dict[str, Any]], tx_id: str = "") -> Dict[str, Any]:
   支持以下 6 种严格白名单内的通用修复动作（每种动作执行前必须记录可逆回滚信息到 `/tmp/euler_doctor_sandbox/tx_<tx_id>.json`）：
   - SYMLINK_LIB: 参数 source_lib, link_name。校验 source_lib 存在后，在 /tmp/euler_doctor_sandbox/lib/<link_name> 建立软链接。
   - DNF_INSTALL: 参数 package_name。使用严格正则 `^[a-zA-Z0-9._+-]+$` 校验包名防止注入，然后调用 `dnf install -y <package_name>`。
   - CHMOD_FIX: 参数 path, mode（如 "0666" 或 "0755"）。记录原文件权限 oct(os.stat(path).st_mode) 后再 chmod。
   - KILL_PORT_PID: 参数 port。使用 `ss -tulnp` 或 `lsof` 查找占用该端口的 PID，严格保护白名单进程（禁止 kill pid<=1、sshd、systemd、python web_server 自身），仅终止冲突进程。
   - WRITE_CONF: 参数 path, content。如果原文件存在，先备份至 `/tmp/euler_doctor_sandbox/backups/`，再创建父目录并写入。
   - START_MOCK_SERVICE: 参数 port。若未运行则在后台拉起对应端口的守护测试监听进程。
   返回结构：{"status": "HEALED", "tx_id": tx_id, "actions_taken": [...], "env_patch": {"LD_LIBRARY_PATH": "/tmp/euler_doctor_sandbox/lib"}, "timestamp": "..."}
3. 新增通用事务回滚函数：
   def rollback_transaction(tx_id: str) -> Dict[str, Any]:
   读取对应的 tx_<tx_id>.json，逆序还原备份的配置文件、恢复原 chmod 权限、删除新建的软链接或停止拉起的 mock 进程，并返回 {"status": "ROLLED_BACK", "tx_id": tx_id, "reverted_actions": [...]}。

请直接修改 healer_sandbox.py，并在完成后写一段简短的自测验证说明。
```

---

## 第三部分：队长的验收标准与交付物

* **验收标准**：
  1. 用 `sudo python3 -c "from edoctor.ebpf_tracer import run_with_ebpf_trace; print(run_with_ebpf_trace(['ls', '/not_exist_dir']))"` 能真实抓到 `openat` 返回 `-ENOENT`；
  2. 用 `run_benchmark_vs_strace` 对任意测试命令压测，能够输出可信的 `eBPF` vs `strace` 耗时对比数据；
  3. 通用 `execute_repair_actions` 和 `rollback_transaction` 执行与回滚均无报错。
* **交付物**：
  * 更新后的 `edoctor/ebpf_tracer.py`、`edoctor/healer_sandbox.py`；
  * 一份简短的 AI 使用笔记（记录你使用了哪些 Prompt 让 AI 完成了哪些修改，发给队友 3 汇总）。

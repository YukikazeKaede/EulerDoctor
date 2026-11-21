# 2026 全国大学生计算机系统能力大赛项目计划书（最终锁定版）

## 项目名称：《EulerDoctor（欧拉急诊室）：基于 eBPF 内核系统调用追踪与 AI 智能体的 openEuler 软件运行与环境故障自愈工具》

> [!IMPORTANT]
> **赛道精准卡位**：同时契合 **OS 应用开发赛道 6.(1)“系统软件调试工具 / 系统移植辅助工具”** 与 **6.(2)“充分利用 openEuler 特性开发原生智能应用程序”**。彻底避开千篇一律的“CPU/内存监控大屏”红海，聚焦 **“Linux/openEuler 下软件与服务运行闪退、缺动态库、权限/SELinux拦截、端口冲突、配置错误难以快速定位与修复”** 的真实工程痛点！

---

## 一、 为什么选这个项目？（与现有工具的硬核差异化）

评委如果问：*“Linux 上已经有 `strace` 了，openEuler 也有 `EulerCopilot` 了，你们的创新在哪？”* 可以用下表直接回答：

| 对比维度 | 传统调试工具 (`strace` / `ldd`) | openEuler 官方 `EulerCopilot` | **我们的《EulerDoctor》** |
| :--- | :--- | :--- | :--- |
| **底层采集原理** | 基于 `ptrace` 中断进程，被测软件**变慢 10~50 倍**，且一秒刷出几万行天书日志 | 无底层内核探针，靠用户手动复制终端报错文字去提问 | 基于 **`eBPF` 内核态探针**，仅拦截**返回负值错误码的异常系统调用**，性能损耗 `< 2%`，零废话精准抓现场 |
| **软件环境与依赖诊断** | 只告诉你 `libxxx.so: No such file`，不知道 openEuler 里对应叫什么包 | 通用大模型容易瞎编 Ubuntu 的 `apt install` 命令，在 openEuler 上报错 | 深度联动 **openEuler `dnf provides` 接口 + 跨发行版包名映射知识库 (RAG)**，精准定位欧拉原生 RPM 包 |
| **故障修复闭环** | 纯手动查资料、手动改环境，改坏了很难恢复 | 只给文字建议，不负责验证与回滚 | **AI 沙箱自愈执行器**：一键安装缺失库/建立兼容软链接/释放占用端口/调整权限，支持**操作快照一键无损回滚** |
| **多架构支持** | 仅看单机 | 服务端依赖重 | 原生支持 **openEuler x86_64 与 AArch64 (ARM64) 双架构**（利用团队 i9/i7 + Mac M4 交叉验证） |

---

## 二、 最终做出来的成品长什么样？（5 大可视模块）

成品包含 **“一个命令行极速诊断工具 (`edoctor`) + 一个现代化 Web 可视化急诊控制台”**：

1. **【一键托管诊断启动器】**
   * 用户在网页输入框（或命令行敲 `edoctor run ./报错程序`）启动任何一个在 openEuler 上闪退、卡死或启动失败的程序或后台服务（如 C/C++ 编译产物、Python/Java 服务、Web 服务器、数据库客户端等）。
2. **【eBPF 内核级“病因透视时间线”】**
   * 底层 `eBPF` 自动过滤掉成千上万次正常系统调用，只在界面上清晰列出**导致程序死亡的致命内核事件链**：
     * 🔍 **缺库/缺文件拦截**（拦截 `openat` 返回 `-ENOENT`：如找不到旧版 `.so` 动态库或缺失 `/etc/xxx.conf` 配置文件）
     * 🔒 **权限与安全机制拦截**（拦截 `openat/execve/bind` 返回 `-EACCES` / `-EPERM`：如非 root 绑定 1024 以下端口、日志目录只读不可写、脚本无执行权限）
     * 🌐 **网络与端口冲突拦截**（拦截 `bind` 返回 `-EADDRINUSE` 端口被占、`connect` 返回 `-ECONNREFUSED` 依赖的本地 Redis/MySQL 服务未启动）
     * 💥 **致命崩溃信号捕获**（拦截内核 `signal_deliver`：捕获 `SIGSEGV` 空指针段错误、`SIGABRT` 异常终止、`SIGKILL` 内存超限被杀）
3. **【openEuler 专属 AI 诊断专家（DeepSeek + 欧拉知识库 RAG）】**
   * 自动调用本地检索工具（查询 openEuler 的 `dnf` 仓库元数据、`ldconfig -p` 缓存、`ss -tulnp` 端口占用表）组装成结构化“病历单”发送给 **DeepSeek API**，几秒内输出大白话病因分析与分级修复处方。
4. **【安全沙箱一键自愈 & 时光机回滚】**
   * 点击 **【一键自动修复并重跑】**，系统自动在安全白名单内执行修复（如调用 `dnf` 补齐欧拉对应包、在隔离目录生成 `.so` 兼容软链接并通过 `LD_LIBRARY_PATH` 注入而不污染全局系统、清理僵尸占用端口、唤醒未启动的 `systemd` 依赖服务），随即自动重新拉起目标程序——**原本闪退的程序当场成功运行！**
   * 附带 **【一键回滚】** 按钮：所有修复动作均记录 JSON 事务日志，点一下即可恢复系统原貌。
5. **【答辩专用：5 大经典故障靶场（Chaos Lab）】**
   * 界面内置 5 个一键触发的真实故障靶场程序（① 动态链接库版本不匹配如缺旧版 `.so` 导致 C++ 程序闪退；② 端口被僵尸进程霸占导致 Web 服务启动失败；③ 配置文件路径缺失与日志目录权限被拒 `-EACCES`；④ 依赖的本地后端服务未启动导致 `-ECONNREFUSED` 崩溃；⑤ 非特权进程非法绑定低位端口 `-EPERM`），答辩现场点哪个修哪个，直观展示自愈闭环！

```mermaid
flowchart TD
    subgraph Target["待诊断的目标程序 (报错软件 / 启动失败服务)"]
        App["故障进程 (闪退 / 缺库 / 权限拒绝 / 端口冲突)"]
    end

    subgraph Kernel["openEuler 内核态 (eBPF 零侵入取证层)"]
        TP1["sys_enter / sys_exit_openat (文件与动态库缺失追踪)"]
        TP2["sys_exit_bind / sys_exit_connect (端口冲突与依赖断连追踪)"]
        TP3["sched_process_exit & signal_deliver (崩溃退出码与信号捕获)"]
        Perf["BPF RingBuffer / PerfBuffer (仅上报错误事件，过滤99%噪音)"]
        App -. "触发系统调用" .-> TP1 & TP2 & TP3
        TP1 & TP2 & TP3 --> Perf
    end

    subgraph Engine["用户态诊断与自愈核心 (Python + FastAPI)"]
        Filter["错误上下文聚合器 (关联 PID / 命令行 / 终端 stderr)"]
        Probe["openEuler 环境探针 (dnf provides / ldconfig / ss / rpm)"]
        RAG["跨发行版映射知识库 (常见缺失库与 openEuler RPM 映射表)"]
        LLM["DeepSeek AI 诊断智能体 (生成病因报告 + 安全修复脚本)"]
        Sandbox["事务型安全自愈执行器 (LD_LIBRARY_PATH 隔离修复 + 一键回滚)"]
        Perf --> Filter --> Probe
        Probe & RAG --> LLM
        LLM --> Sandbox
    end

    subgraph UI["双端交互层"]
        Web["Web 可视化急诊大屏 (内置5大故障靶场 + 实时调用链展示)"]
        CLI["edoctor 命令行极速工具"]
        LLM <--> Web & CLI
        Web & CLI -- "用户确认执行 / 一键回滚" --> Sandbox
    end

    Sandbox -- "修复环境并自动重启验证" --> App
```

---

## 三、 针对三人新手团队的技术选型（AI 写代码成功率最高组合）

统一采用 **Python 全栈 + 轻量网页前端**（AI 生成 Python 代码准确率最高、最好调试）：

1. **内核 eBPF 层**：**`Python + BCC` (`python3-bpfcc`)** —— openEuler 官方软件源一条命令直接安装，只需在 Python 字符串里嵌几十行 C 探针模板，就能直接拿到内核报错的文件名、错误码和进程号。
2. **AI 与知识库层**：**Python `openai` SDK（直接连 DeepSeek 官方 API，零本地显存开销） + 本地 JSON/向量映射表**（整理常见缺失 `.so` 库名、错误码与 openEuler 软件包对照表）。
3. **后端与命令行层**：**Python `FastAPI` + `Typer`**（同时驱动网页后端接口和命令行工具）。
4. **前端界面层**：**单页 `HTML + Vue3 + TailwindCSS + ECharts`**（无需繁琐打包，浏览器直接刷新即可调试）。

---

## 四、 三人三机硬件部署与角色分工

| 成员与电脑配置 | 系统部署方式 | 负责的核心模块（让 AI 辅助完成） |
| :--- | :--- | :--- |
| **你（1号机 · 队长）**<br>`i9-14900HX / 16G / 100G` | Windows 宿主机 + VMware 跑 **openEuler (`x86_64`)** | **【内核取证与自愈引擎】**<br>1. 负责用 `Python + BCC` 编写拦截失败系统调用（`openat`/`bind`/`connect`/信号）的 eBPF 脚本；<br>2. 编写安全修复执行器（自动软链接、调 `dnf`、记回滚日志）。 |
| **队友 2（2号机）**<br>`i7-13900HX / 16G / 100G` | Windows 宿主机 + VMware 跑 **openEuler (`x86_64`)** | **【AI 诊断大脑与故障靶场】**<br>1. 负责对接 **DeepSeek API**，设计提示词（Prompt）让 AI 输出标准 JSON 诊断处方；<br>2. 整理《常见缺失库与 openEuler RPM 包名映射知识库》；<br>3. 编写 5 个用于测试和答辩演示的“经典故障靶场小程序”并测算性能数据。 |
| **队友 3（3号机）**<br>`MacBook M4 / 16G` | macOS 本机开发前端 + 装免费 **UTM / VMware Fusion** 跑 **openEuler (`aarch64` ARM版)** | **【可视化大屏 + 跨架构验证 + 文档统稿】**<br>1. 主力开发 **Web 可视化急诊室界面**（故障按钮、eBPF 报错时间线、AI 诊断卡片、一键修复动画）；<br>2. **大赛加分王牌**：在 Mac M4 的 ARM 虚拟机里跑通全套项目，拿到 **“x86_64 + AArch64 双架构原生兼容”** 实测截图与数据；<br>3. 负责 GitLab 每周规范记录、架构图美化与 AI 工具使用披露文档。 |

---

## 五、 10 周推进时间表

* **第 1 周（环境破冰周）**：配通宿主机远程连接 openEuler 虚拟机；在比赛 GitLab 建仓，上传立项设计文档；跑通第一个 30 行的 eBPF Demo（打印指定进程所有打开失败的文件名与错误码）。
* **第 2 ~ 3 周（eBPF 取证核心周）**：完成 `edoctor` 核心采集器——给它任何一个命令（如 `./bad_app`），准确抓出该进程及其子进程所有失败的 `openat`、`bind/connect` 和退出信号，过滤掉无关系统噪音。
* **第 4 ~ 5 周（openEuler 环境探针与 AI 接入周）**：打通 Python 自动查询 `dnf provides` 与本地映射知识库，接入 DeepSeek API，实现“运行报错程序 $\rightarrow$ 3 秒后终端自动打印中文病因与修复命令”。
* **第 6 ~ 7 周（安全自愈沙箱与 5 大故障靶场周）**：实现“一键隔离修复 + 一键回滚”逻辑；把 5 个典型故障靶场全部做成稳定复现、一键修好的闭环。
* **第 8 周（Web 急诊大屏联调周）**：前后端合并，点网页上的故障靶场按钮，大屏实时滚动 eBPF 捕获红字 $\rightarrow$ 弹出 AI 诊断卡片 $\rightarrow$ 点修复后程序成功运行。
* **第 9 周（Mac M4 ARM64 双架构验证与性能压测周）**：在 MacBook M4 的 `openEuler aarch64` 上测试通过；对比 `strace` 与 `eBPF` 工具在耗时、CPU 占用上的显著优势。
* **第 10 周（RPM 打包、文档合规审查与答辩演练周）**：打包成标准 `euler-doctor-1.0.rpm`，补齐大赛要求的 **《AI 辅助编程工具使用说明章节》**，录制演示视频。

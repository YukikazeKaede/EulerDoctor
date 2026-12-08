# 队长收尾操作手册：竞赛 GitLab 建仓、x86_64 实机截图与演示视频录制指南

> **维护人**：队长（成员 1）  
> **适用时间**：2026-11-22 ~ 2026-12-24（按里程碑推进至最终封版）

---

## 一、 openEuler 虚拟机内 RPM 打包与加固脚本实测命令

在你的 `x86_64` openEuler 24.03 LTS-SP4 虚拟机中同步最新仓库后，可以直接运行一键封版验收脚本，或按步骤逐项执行：

```bash
cd /root/EulerDoctor

# 方式 A：一键跑完严格合规、单测、setup、RPM 构建安装与 7 靶场验收（自动落盘日志至 docs/logs/）
sudo bash scripts/leader_phase3_verify.sh

# 方式 B：分步手动执行
# 1. 验证提交前合规脚本（严格模式，确认 6 大核心模块与单测全部通过）
python3 scripts/pre_push_check.py --strict

# 2. 复测加固后的安装与三段自检脚本
sudo bash scripts/setup_openeuler.sh

# 3. 构建并安装 openEuler 原生 RPM 包
sudo bash packaging/build_rpm.sh
sudo dnf install -y ~/rpmbuild/RPMS/noarch/euler-doctor-1.0.0-2.*.noarch.rpm

# 4. 在任意非源码目录测试全局命令是否生效
cd /tmp
edoctor --help
sudo edoctor tx
sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes
# 测试完成后如需在源码模式开发，可按需卸载或保留：
# sudo dnf remove -y euler-doctor
```

---

## 二、 竞赛官方 GitLab (`https://os.educg.net`) 建仓与分里程碑提交指南

### 2.1 建仓信息（按官方《技术方案》第四节要求）

1. 登录 `https://os.educg.net`，重置队伍账号密码后点击“赛题”自动创建比赛专用 GitLab 仓库；
2. 核对项目名称与项目描述格式（严格包含高校名称、队伍 ID、队伍名、选题方向与项目名称）：
   - **项目名称建议**：`OS应用开发-EulerDoctor`（或保留平台生成的赛题前缀后附加 `-EulerDoctor`）
   - **项目描述**：`上海应用技术大学，队伍ID：<填写报名队伍ID>，队伍名：<填写队伍名>，OS应用开发赛道-基于openEuler开发系统工具，EulerDoctor（欧拉急诊室）`
3. 进入 GitLab 仓库 Settings 确认项目可见性符合赛事公开要求。

### 2.2 分里程碑规范 Commit 推送模板（避免“单次 init commit”）

**推送前必须确保 `.gitignore` 已生效**（绝不将 `报名文件/`、`反馈/`、`*.zip`、`*.pdf`、`*.rpm`、API Key 推入仓库）。建议按项目真实开发历程分 5 个有意义的逻辑提交推送（以下示例包含《章程》第八条要求的 AI 辅助范围标注）：

```bash
cd /d/A应技大/2026全国大学生计算机系统能力大赛

# 初始化并配置远端（替换为你在 os.educg.net 获取的实际 GitLab URL）
git init -b main
git config user.name "<队长姓名>"
git config user.email "<比赛绑定邮箱>"

# 每次 add 前先检查不会命中敏感目录
git status

# Commit 1: 项目立项文档、开源协议与接口契约基准
git add LICENSE .gitignore README.md openEuler_AI_project_plan.md requirements.txt pyproject.toml team_tasks/00_* team_tasks/01_* team_tasks/02_* team_tasks/03_*
git commit -m "[docs][arch] initialize EulerDoctor project plan, MulanPSL-2.0 license and module JSON contracts [AI-Assisted: Antigravity]"

# Commit 2: OS 内核 eBPF 零竞态追踪层与安全自愈沙箱引擎
git add edoctor/__init__.py edoctor/ebpf_tracer.py edoctor/healer_sandbox.py scripts/setup_openeuler.sh tests/__init__.py tests/test_leader_modules.py
git commit -m "[feat][ebpf] implement zero-race pipe barrier tracepoints, fork tree tracking and rollback sandbox [AI-Assisted: Antigravity]"

# Commit 3: openEuler 环境探针、44 条 RAG 知识库、DeepSeek 智能体与 7 大故障靶场
git add edoctor/knowledge_base.json edoctor/openeuler_probe.py edoctor/ai_doctor.py chaos_lab/
git commit -m "[feat][ai] add openEuler probe, 44-entry arch-free RAG KB, DeepSeek engine and 7 chaos cases [AI-Assisted: WorkBuddy/DeepSeek]"

# Commit 4: Web 可视化急诊大屏、Rich CLI、双架构适配报告与阶段二实测日志
git add edoctor/web_server.py edoctor/cli.py docs/web_console_preview.html docs/ARM64_compatibility_report.md docs/AI_usage_disclosure.md docs/logs/ team_tasks/04_*
git commit -m "[feat][ui] add FastAPI web console with NONE guard, Rich CLI and dual-arch verification logs [AI-Assisted: WorkBuddy/Antigravity]"

# Commit 5: 阶段三工程封版（RPM 打包、提交前合规自检与过程资料归档）
git add packaging/ scripts/pre_push_check.py docs/process/ team_tasks/05_*
git commit -m "[pkg][rpm] add openEuler RPM spec, pre-push compliance checker and phase3 process docs [AI-Assisted: Antigravity]"

# 运行全量提交前合规自检（必须全部 PASS 且确认 git ls-files 无敏感件）
python scripts/pre_push_check.py

# 关联官方 GitLab 远端并推送
git remote add origin <https://gitlab.eduxiji.net/.../EulerDoctor.git>
git push -u origin main
```

> 后续每当队友 2（`tests/test_ai_and_probe.py`、`docs/OS_TEACHING_GUIDE.md`、`docs/presentation/QA_defense_guide.md`）或队长交付更新时，按模块分次 Commit 并附加 `[AI-Assisted]` 标注继续推送。当前仓库已配置双远端，日常同步与 12-24 封版推送命令如下：

```bash
# 查看远端（origin 为竞赛官方 GitLab，github 为镜像备份）
git remote -v
# origin -> https://gitlab.eduxiji.net/T2026102599912727/project3331747-419711.git
# github -> https://github.com/YukikazeKaede/EulerDoctor.git

# 推送本地提交到官方 GitLab 与 GitHub（建议显式指定分支，避免误推多余分支）
python scripts/pre_push_check.py
python scripts/check_doc_links.py
git push gitlab master:main
git push gitlab master:master
git push github master

# 12-24 封版时确认 check_doc_links.py --strict 为 0 警告后打 Tag
git tag -a v1.0.0 -m "EulerDoctor final submission for 2026 OS Design Competition"
git push gitlab v1.0.0
git push github v1.0.0
```

---

## 三、 x86_64 虚拟机高清实机截图清单（已归档 10 张）

启动 Web 大屏（`sudo edoctor-web` 或 `sudo python3 -m edoctor.web_server`），在 Windows 浏览器访问 `http://192.168.168.128:8000`（建议浏览器窗口宽度 `1440px` 以上），截取高清实机画面存入 `docs/images/`（完整讲解词与压测数据口径见 [`docs/images/INDEX.md`](../images/INDEX.md)）：

| 文件名 | 截图操作步骤与画面重点 |
| :--- | :--- |
| `docs/images/x86_64_01_web_home.png` | 首页加载态：左侧展示 **7 个靶场卡片**、顶部「任意命令诊断」输入框与「DeepSeek Key 配置」状态、右侧 `/api/health` 全绿指示 |
| `docs/images/x86_64_02_case1_diagnose.jpg` | 终端 `edoctor run` 运行 **Case 1（缺 `libffi.so.7`）**：展示 `BCC_KERNEL_EBPF`、内核 `-ENOENT` 事件表与根因分析 |
| `docs/images/x86_64_02b_case1_actions.jpg` | 同一 Case 的动作白名单表：处方收敛到 `SYMLINK_LIB` 受控原语，风险等级 `LOW` |
| `docs/images/x86_64_02c_heal_closed_loop.jpg` | 修复执行 + 自动复跑验证：沙箱软链生效后自动重跑确认恢复正常（`ExitCode 0`），返回 `tx_id` |
| `docs/images/x86_64_03_tx_time_machine.png` | 「事务时光机」`edoctor rollback` 全过程：`已生效 → 移除沙箱软链 → 已回滚` 可逆闭环 |
| `docs/images/x86_64_03b_tx_active.png` | 事务列表（`已生效` 单表）：每次实质修改落盘为可查询事务记录 |
| `docs/images/x86_64_04_benchmark.png` | 高密度压测对比（`10.7×`）：2 万次 `stat` 下原生 / eBPF / `strace -f` 柱状图对比 |
| `docs/images/x86_64_04b_benchmark_light.png` | 轻负载压测对比（`1.12×`）：低系统调用密度下 eBPF 仅增加 11.56% 开销 |
| `docs/images/x86_64_05_case7_none.jpg` | **Case 7（`SIGSEGV` 段错误）**：`signal:signal_deliver` 捕获 `-11`，返回 **`NONE`** 安全拦截与人工排查建议 |
| `docs/images/x86_64_06_rpm_deploy.png` | `euler-doctor-1.0.0-2.noarch` RPM 安装验证：文件全在 `/opt/euler-doctor`，任意路径 `edoctor {run,rollback,tx}` 可用 |

---

## 四、 3~5 分钟《EulerDoctor》全链路演示视频分镜脚本

> **格式要求**：1080p MP4（60/30fps，带清晰中文语音旁白或字幕），总时长控制在 **3 分 30 秒 ~ 4 分 30 秒**；上传至 B站（公开/免登录可播）或无登录限制云盘后，将链接写入 `README.md` 顶部【演示视频链接专区】。

| 时间段 | 画面内容 | 核心解说要点 |
| :--- | :--- | :--- |
| **00:00 ~ 00:35**<br>痛点与破局 | 标题页 + 总体架构图（可用 PPT P1~P4） | 点出 openEuler 软件迁移三大痛点（缺旧版 `.so`、权限与端口冲突、崩溃信号黑盒）；说明 EulerDoctor 相比 `strace`（ptrace 慢几十倍）与通用 Copilot（无内核上下文易幻觉）的两大核心创新：**eBPF 内核零竞态取证 + 受控事务沙箱** |
| **00:35 ~ 01:45**<br>Web 大屏实战闭环 | 录屏 x86_64 虚拟机浏览器操作 Web 控制台 | 1. 展示 `/api/health` 内核探针就绪与 7 大靶场；<br>2. 演示 **Case 1**：eBPF 抓出 `openat` `-ENOENT (libffi.so.7)` $\rightarrow$ `ldconfig` 定位 `libffi.so.8` $\rightarrow$ 点击自愈创建隔离软链并 `LD_LIBRARY_PATH` 注入重跑当场变绿（`exit=0`）；<br>3. 点击底部**事务时光机回滚**，环境无损复原；<br>4. 演示 **任意自定义命令**（如 `ls /no_such_dir`）与 **Case 7（`SIGSEGV`）**，重点强调 `signal_deliver` 捕获到 `-11` 后 AI 坚守 **`NONE` 拒绝乱改系统** |
| **01:45 ~ 02:30**<br>高密度性能压测 | 点击 Web 压测预设「② 2 万次 stat」等待柱状图出图 | 现场对比原生、`eBPF` 与 `strace -f` 三柱耗时，直接读出实测加速比（x86_64 **`11.52× ~ 13.30×`**），解释原因：eBPF 仅错误上报，省去 `ptrace` 数万次上下文切换中断 |
| **02:30 ~ 03:20**<br>AArch64 双架构实证 | **切入队友 3 录制的 Apple M4 ARM64 终端实证片段** | 展示 `uname -m` 输出 `aarch64`、运行 7 靶场全部激活 `BCC_KERNEL_EBPF`（`7/7` 全绿）、展示 `9.93×` 压测数据，并简述跨架构联调中真实定位修复 Case 3 `_event_target` 缺陷 |
| **03:20 ~ 04:00**<br>CLI、RPM 安装与教学赋能 | 终端展示 `edoctor run` / `edoctor tx`、RPM 安装命令与 `OS_TEACHING_GUIDE.md` 封面 | 展示一行 `dnf install euler-doctor-1.0.0-2.noarch.rpm` 即可全局使用 `edoctor`，以及面向高校操作系统课程设计的 5 个教学实验，收尾致谢 |

### 4.1 录制前检查清单（30 秒准备）

1. 先执行 `sudo bash chaos_lab/reset_lab.sh`，确保 7 个靶场处于干净未修复状态（Case 1 未建软链、Case 3 权限为 `0000`、Case 4 占用端口 `9099` 僵尸进程已拉起）；
2. 提前 `sudo python3 -m edoctor.web_server` 并访问 `http://192.168.168.128:8000`（建议先在页面右下角确认 `/api/health` 全部模块绿灯）；
3. 浏览器缩放到 `1440×900` 以上、关闭无关标签页与系统弹窗；如需演示断网零依赖模式，可在最后切换开发者工具 Offline 刷新一帧；
4. 准备好队友 3 录制的 Apple M4 AArch64 终端实证短片片段（用于 02:30 ~ 03:20 插入剪辑）。

### 4.2 4 分钟完整口播逐字稿（可直接照读录制）

- **00:00 ~ 00:35（痛点与架构）**：
  “各位评委老师好，我们是上海应用技术大学 EulerDoctor（欧拉急诊室）团队。在 openEuler 上做应用迁移和排障时，开发者常面临三个痛点：第一，故障发生在内核态的 `openat` 或 `signal_deliver`，用户态只看到一句模糊报错；第二，`strace` 依赖 `ptrace` 频繁中断上下文切换，线上不敢开启；第三，手工 `ln -s` 或 `chmod 777` 修完后系统被改脏，出错无法回退。为此，EulerDoctor 用四层解耦架构打通了闭环：内核态 eBPF 零竞态取证 → openEuler 环境探针与 44 条 RAG 知识库 → DeepSeek 防幻觉清洗引擎 → 支持一键逆序回滚的事务沙箱。”
- **00:35 ~ 01:45（Web 大屏闭环演示）**：
  “首先进入 Web 急诊大屏，右侧可以看到六个核心模块全部就绪。我们点击靶场 Case 1 模拟迁移缺少 `libffi.so.7`：通过 POSIX 管道屏障，目标进程从第一条系统调用起即被锁住，eBPF 精确抓出 `openat` 返回 `-ENOENT`，`ldconfig` 探针定位到系统已有 `libffi.so.8`。点击一键沙箱自愈，系统只在 `/tmp/euler_doctor_sandbox/lib` 下建兼容软链并注入 `LD_LIBRARY_PATH` 重跑验证，退出码立刻变为 0。随后点击底部事务时光机的一键回滚，沙箱软链被无损撤销，系统恢复如初。接下来看顶部任意命令诊断，输入 `ls /no_such_dir`，系统同样能实时抓错并给出结构化处方；再看 Case 7 空指针 `SIGSEGV`，内核 `signal_deliver` 直接捕获 `-11`，AI 与服务端三重拦截返回 `NONE`，拒绝自动修改系统，守住安全底线。”
- **01:45 ~ 02:30（高密度性能压测）**：
  “在实时压测区点击『2 万次 stat』预设按钮：因为我们的 BPF 程序在内核态过滤了全部成功调用，仅在返回负值或致命信号时上报，2 万次调用下 eBPF 耗时约一百余毫秒，而传统 `strace -f` 需要一到两秒以上，实测端到端加速比稳定在 11.5 倍到 13.3 倍。”
- **02:30 ~ 03:20（AArch64 双架构实证）**：
  “同一套探针 C 源码零修改，我们在 Apple M4 的 QEMU + HVF 虚拟化 openEuler AArch64 环境中完成了全量验证：可以看到 `uname -m` 为 `aarch64`，7 大靶场全部激活 `BCC_KERNEL_EBPF` 模式 7/7 全绿，2 万次 `stat` 相对 `strace` 仍保持 9.93 倍加速比。”
- **03:20 ~ 04:00（CLI、RPM 与教学赋能收尾）**：
  “除了 Web 大屏，我们也打包了 openEuler 原生 noarch RPM 包，一行 `dnf install` 即可在任意目录使用全局 `edoctor` 命令，并把 7 个靶场和压测实验沉淀为面向高校《操作系统》课程的 5 个标准教学实验。以上就是 EulerDoctor 的全链路演示，感谢各位评委老师！”

# 实证截图索引（x86_64 10 张 + AArch64 8 张 · 双架构）

> x86_64 拍摄环境：openEuler 24.03 LTS-SP4 / kernel `6.6.0-159.4.3.154.oe2403sp4.x86_64` / 4 vCPU / 3.3 GiB
> AArch64 **性能基线**（2026-11-21，`docs/logs/arm64_*`）：Apple M4 + QEMU 10.0.12 + HVF（20k `stat` **9.93×**）
> AArch64 **补充截图**（2026-12-21，`docs/images/arm64_0*.png`）：Windows x86_64 + QEMU 11.2.0 TCG 软件模拟 + 官方 `openEuler-24.03-LTS-SP4-aarch64` 镜像（7/7 `BCC_KERNEL_EBPF`，20k `stat` **21.83×**）；**两套环境结论一致、口径严格分列**
> 代码版本：`euler-doctor-1.0.0-2.noarch`（RPM 安装于 `/opt/euler-doctor`）
> 用途：设计文档实证章、README 演示区、答辩 PPT 与现场讲解

---

## 一、图片清单与论点

| 文件 | 画面 | 这图证明什么（一句话） |
| :--- | :--- | :--- |
| `x86_64_01_web_home.png` | Web 急诊大屏首页 | 7 个故障靶场全部在册，取证/处方/事务/压测四个面板同时在线 |
| `x86_64_02_case1_diagnose.jpg` | 终端 `edoctor run` 的 Case 1 诊断 | 从内核事件到根因到处方，全链路可追溯（`退出码 1` + `BCC_KERNEL_EBPF`） |
| `x86_64_02b_case1_actions.jpg` | 同一 Case 的动作白名单表 | 处方只落在 `SYMLINK_LIB` 等受控原语上，风险等级 `LOW` |
| `x86_64_02c_heal_closed_loop.jpg` | 修复执行 + 复跑验证 | 自愈后**自动复跑**确认恢复正常（`ExitCode 0`），不是"改完就不管" |
| `x86_64_03_tx_time_machine.png` | 事务时光机：rollback 全过程 | 修复可逆：`已生效 → 移除沙箱软链 → 已回滚` |
| `x86_64_03b_tx_active.png` | 事务表（已生效单表） | 每次实质修改都落盘为可查询的事务记录 |
| `x86_64_04_benchmark.png` | 高密度压测对比（10.7×） | 2 万次 stat 负载下，eBPF 比 strace 快约 10.7 倍 |
| `x86_64_04b_benchmark_light.png` | 轻负载压测对比（1.12×） | 低系统调用密度下 eBPF 仅增加 11.56% 开销，性能代价可接受 |
| `x86_64_05_case7_none.jpg` | Case 7（SIGSEGV）诊断 | 代码缺陷类故障**拒绝自动修复**（`NONE`），只给人工排查步骤 |
| `x86_64_06_rpm_deploy.png` | RPM 安装结果 | `1.0.0-2` + 文件全在 `/opt/euler-doctor` + CLI 形态 `{run,rollback,tx}` |

### AArch64 实证截图清单（2026-12-21 QEMU 11.2.0 TCG 复现，8 张）

| 文件 | 画面 | 这图证明什么（一句话） |
| :--- | :--- | :--- |
| `arm64_01_vm_created.png` | QEMU 11.2.0 虚拟机启动参数与 SHA256 校验 | 官方 `openEuler-24.03-LTS-SP4-aarch64` 镜像校验一致并经 SSH 进入客户机 |
| `arm64_02_uname_aarch64.png` | AArch64 环境核验终端 | `uname -m` 为 `aarch64`，`bcc`/`python3-bpfcc`/`kernel-devel` 同版本就绪 |
| `arm64_03_bcc_ok.png` | `bpfcc` 导入 + 7 靶场批量验收 | AArch64 上 7/7 靶场全绿且全部激活 `BCC_KERNEL_EBPF`（201 s，零降级） |
| `arm64_04_web_console.png` | AArch64 Web 急诊大屏首页（断网） | 离线零依赖模式 + 全自动软件急诊面板 + 183 规则内联 CSS 完整渲染 |
| `arm64_05_custom_cmd.png` | 任意命令诊断 `ls /no_such_dir` | 非靶场命令实抓 `statx() -ENOENT` 并触发 `NONE` 安全拦截提示 |
| `arm64_06_benchmark.png` | 2 万次 `stat` 压测（TCG） | 离线纯 CSS 柱状图展示 **21.83×**（918 vs 20042 ms，QEMU TCG 口径，与 M4 HVF 9.93× 分列） |
| `arm64_07_cli_run.png` | `edoctor.cli run` Case 1 闭环 | 离线无 Key 模式下完成内核取证、RAG 命中、沙箱软链与重跑 `ExitCode 0` |
| `arm64_09_tx_list.png` | `edoctor.cli tx` 事务时光机 | 与上图同一事务号 `tx_1797828186764` 落盘「已生效」，支持一键无损回滚 |

## 二、实测数据说明（避免与报告数字打架）

| 指标 | 本图实测（12-08 15:28） | 阶段二基线 | 说明 |
| :--- | :--- | :--- | :--- |
| 裸跑基线 | 64.23 ms | 152.37 ms（另一负载） | 两次负载量级不同，不可直接比较绝对值 |
| eBPF 探针 | 132.46 ms | 152.37 ms | 绝对开销约 68 ms，近似固定成本 |
| `strace -f` | 1417.16 ms | 1739.00 ms | 随系统调用次数近似线性增长 |
| 加速比 | **10.7×** | **11.52×** | 同机型多次采样区间 **10.7× ~ 11.52×** |

> 对外表述统一为"**同机型多次采样区间 10.7× ~ 11.52×**"，图注标注当次数值。不要只写 11.52×，
> 否则图与文字对不上；也不要只写 10.7×，会丢掉阶段二的独立采样。

## 三、每张图的讲解词（答辩用，各 2 句）

**图 1 首页**：这是欧拉急诊室的主界面，左侧 7 个靶场覆盖缺库、缺配置、权限、端口占用、服务未起、特权端口、段错误七类真实故障；右侧四个面板分别是内核取证、AI 处方、事务时光机和压测对比。

**图 2 Case 1 诊断**：被测程序请求 `libffi.so.7`，而 openEuler 24.03 只有 `.so.8`；eBPF 抓到 `openat` 的 `-ENOENT` 原始返回值，根因不是从 stderr 猜的，处方是建一个兼容软链。

**图 2b 动作表**：所有处方都收敛到 7 个受控原语，这条是 `SYMLINK_LIB`，源和目标是显式参数，风险等级 `LOW`。

**图 2c 自愈闭环**：执行修复后系统会自动重跑一遍被测命令，确认真的恢复（`ExitCode 0`），并给出事务号——改完不复跑，等于没验证。

**图 3 事务时光机**：每次实质修改都落一个快照，回滚时逐条撤销。画面里 `已生效 → 已回滚` 走了一遍，说明"敢自动改"的前提是"一定能撤"。

**图 4 高密度压测**：2 万次 `stat` 的负载下，`strace -f` 要 1417 ms，我们只要 132 ms，差 10.7 倍；eBPF 的代价是固定的约 68 ms，而 strace 随调用次数线性涨。

**图 4b 轻负载压测**：反过来看，负载轻的时候 eBPF 也只多花 11.56%，没有为了功能牺牲正常性能。

**图 5 Case 7**：段错误是程序自身缺陷，不是环境问题，所以系统判定 `NONE`、只给 `coredumpctl`/`gdb` 的人工步骤；**越权自愈比不自愈更危险**，这条边界是写死在判定表里的。

**图 6 RPM 部署**：一条 `dnf install` 之后任意目录可用；文件全部落在 `/opt/euler-doctor`，不污染 `site-packages`，`dnf remove` 能清干净。

## 四、引用位置

- `README.md` 第十五节「实证截图」
- `docs/DESIGN_DOC.md` 实证与部署章节
- `docs/ARM64_compatibility_report.md` 第八节「截图与原始日志清单」
- `docs/OS_TEACHING_GUIDE.md` 实验五（eBPF vs ptrace 定量对比）可引用图 4 / 4b
- 答辩 PPT：`docs/presentation/EulerDoctor_Defense/EulerDoctor_Defense.pptx`（20 页终版，含 ARM64 实证专题页）

## 五、使用注意

1. **不要裁剪**掉 `x86_64_01` 底部的版本行、`x86_64_02` 顶部的命令行——它们是"真机"的证据
2. 图 2 系列里出现 `rm -rf /tmp/euler_doctor_sandbox` 是**靶场复位**，清的是沙箱快照目录，答辩被问就这么答
3. 所有图内无 API Key、无密码、无个人路径；若后续重拍，保持这一点

## 六、演示视频链接

- **在线观看（B 站免登录可播）**：[https://www.bilibili.com/video/BV1s1UrzYEMc/](https://www.bilibili.com/video/BV1s1UrzYEMc/)
- **原片下载备份（百度网盘）**：[https://pan.baidu.com/s/18ba2E6CyWSPIRzBderEaEA?pwd=4bnd](https://pan.baidu.com/s/18ba2E6CyWSPIRzBderEaEA?pwd=4bnd)（提取码：`4bnd`）

# 封版截图与现场演示准备清单（x86_64 · openEuler 24.03 LTS-SP4）

> 用途：一次性把「现场演示 20%」与「代码实现 30%」需要的图像证据拍齐，避免拍完才发现缺关键字样。
> 时间预算：准备 5 分钟 + 拍摄 25 分钟。全部在**同一台虚拟机、同一次开机**内完成，保证 6 张图环境一致。
> 前置条件：7 靶场已 7/7、RPM 1.0.0-2 已安装、CLI 与 Web 均可运行（2026-12-08 已达成）。

---

## 0. 拍摄前准备（5 分钟，按顺序做）

```bash
# ① 复位靶场，保证截图里没有上一轮的残留事务
sudo bash chaos_lab/reset_lab.sh
sudo rm -rf /tmp/euler_doctor_sandbox/tx_*.json      # 可选：只想让事务表干净时用

# ② 环境快照（顺手留档，答辩被问"什么环境"时直接答）
uname -sr && cat /etc/os-release | head -2 && python3 -V && rpm -q bcc kernel-devel

# ③ 确认 8000 没被占
ss -lntp | grep ':8000' || echo "8000 空闲，可以起服务"
```

**开第二个终端窗口常驻 Web**（不要用 `&`，会被作业控制收走）：

```bash
sudo edoctor-web
```

看到 `Uvicorn running on http://0.0.0.0:8000` 后**这个窗口就别动了**，后面图 1/图 4 都从浏览器取。

**画面统一**（6 张图必须一致，否则一眼看出是拼的）：

- 虚拟机全屏，分辨率 ≥ 1920×1080（`设置 → 显示` 确认）
- 终端字体 12~14pt，窗口最大化；命令行里不出现主机任务栏
- 关掉无关窗口，包括 Windows 桌面图标
- 拍摄用 `Win + Shift + S`（区域截图）或 VMware 的 `虚拟机 → 拍摄快照`仅作备份，**不要用手机拍屏**

---

## 1. 六张图的规格

| # | 文件名（存 `docs/images/`） | 画面 | 必须出现的字样（缺一即重拍） |
| :---: | :--- | :--- | :--- |
| 1 | `x86_64_01_web_home.png` | 浏览器打开急诊大屏首页 | `EulerDoctor`、7 个 Case 卡片、`/api/health` 正常、右上角运行状态 |
| 2 | `x86_64_02_case1_diagnose.png` | 终端 `edoctor run` 的完整诊断输出 | `模式 eBPF 追踪`、`耗时 <N> ms`、`故障根因`、`libffi.so.7`、`修复处方` |
| 3 | `x86_64_03_tx_time_machine.png` | 终端 `edoctor tx` 事务时光机表 | `事务号`、`tx_xxxx`、`已生效` 或 `已回滚`、`在沙箱目录创建软链接` |
| 4 | `x86_64_04_benchmark.png` | 浏览器大屏的压测面板（点「⚡ 运行实时压测」后） | 柱状/折线对比图、`eBPF` 与 `strace` 两组数字、加速比文案（`11.52×`） |
| 5 | `x86_64_05_case7_none.png` | 终端 Case 7（SIGSEGV）诊断 | `退出码: -11`、`SIGSEGV`、`修复处方` 为 `NONE` 及"需人工"类理由 |
| 6 | `x86_64_06_rpm_deploy.png` | 终端三条 RPM 证据 | `euler-doctor-1.0.0-2.noarch`、`/opt/euler-doctor/...` 路径、`edoctor --help` 的子命令列表 |

---

## 2. 逐张操作步骤

### 图 1 · Web 急诊大屏首页

浏览器访问 `http://<虚拟机IP>:8000`（IP 用 `hostname -I` 取，别抄旧值）。

- 截**整页首屏**，包含左侧导航或顶部标题
- 确认状态灯是绿的、7 个 Case 卡片齐全（这是"7 靶场"最直观的展示）
- 地址栏只保留 `http://192.168.x.x:8000`，不要带 `#` 尾巴或调试参数

### 图 2 · Case 1 诊断（核心证据）

```bash
cd / && sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes
```

输出较长，拍之前先做两件事：

1. 终端窗口最大化，字体降到 12pt 左右，确保**从内核事件表到修复处方**在同一屏
2. 若一屏放不下，优先保住 `模式 eBPF 追踪` + `故障根因` + `修复处方` 三段，事件表可以只留前 5 行

这张图承担两个论点：**真内核态追踪**（不是 stderr 猜测）和 **处方正确**（`libffi.so.7 → libffi.so.8`）。

### 图 3 · 事务时光机

```bash
cd / && sudo edoctor tx
```

- 图里要有事务号 `tx_xxxx`、时间、状态、动作描述四列
- 若表里有多条，`sudo edoctor tx --limit 5` 保持画面清爽
- 如果刚做完 rollback，状态列显示 `已回滚` 正好能演示"可回滚"这个卖点

### 图 4 · 压测对比

回到浏览器，在大屏上点「⚡ 运行实时压测」的预设（高系统调用密度负载），等图表渲染完再截。

- 必须同时拍到 **eBPF 与 strace 两组数字**，只拍到图例不算
- 脚注里 `11.52×` 的口径说明一并入镜，答辩被追问时可直接指
- 这张图与 `docs/ARM64_compatibility_report.md` 第六节的数字要一致，**不同机器的数据不要混着用**

### 图 5 · Case 7 拒绝越权自愈

```bash
cd / && sudo edoctor run "python3 -m chaos_lab.run_chaos_case 7"
```

- 关键在 `退出码: -11` 与 `修复处方 = NONE`（配"段错误需人工定位/不改系统"类理由）
- 这张图的论点是**安全边界**：不是所有故障都自动改，越权自愈比不自愈更危险
- 不要加 `--yes`，避免任何交互提示遮挡画面

### 图 6 · RPM 部署证据

```bash
rpm -q euler-doctor
rpm -ql euler-doctor | head -8
cd / && edoctor --help
```

三条连着敲，一次截图拍完。要能读出：

- 版本 `1.0.0-2.noarch`（证明装的是修复后的包）
- 文件清单全在 `/opt/euler-doctor`（证明路径一致）
- `--help` 里出现 `{run,rollback,tx}`（证明是正式 CLI，不是回落形态）

---

## 3. 绝对不要出现在图里的内容

| 禁止项 | 说明 |
| :--- | :--- |
| `sk-` 开头的任何字符串 | DeepSeek API Key。演示前 `unset DEEPSEEK_API_KEY`，并确认回显为空 |
| sudo / SSH 密码 | 不要在屏幕上敲 `passwd`，也不要让 `[sudo] password for` 停留在画面里 |
| 个人主机路径 | `C:\Users\...`、桌面文件名等 |
| 未脱敏日志 | `/tmp/*.log` 里若含 token、内网地址，先 `sed` 脱敏 |
| 他人姓名/学号 | 终端 `hostname` 若含个人信息，改成中性名 |

拍完统一自查一遍：`grep -rn "sk-" docs/images/ 2>/dev/null`（OCR 不适用，纯人工看图即可）。

---

## 4. 三分钟演示分镜（与 `docs/process/gitlab_and_demo_playbook.md` 对齐）

| 时间 | 画面 | 一句话 |
| :--- | :--- | :--- |
| 0:00~0:30 | Web 首页 | 一句话定位：openEuler 故障急诊室，7 个真实靶场 |
| 0:30~1:30 | 图 2 的现场重放 | 故障发生 → eBPF 抓到 `-ENOENT` → 根因是 `libffi.so.7` 缺失 |
| 1:30~2:10 | 事务时光机 + rollback | 修复在沙箱里做，可逆序回滚，不动系统 `/usr/lib64` |
| 2:10~2:40 | 图 4 压测 | eBPF 相对 strace 的开销优势（数字与报告一致） |
| 2:40~3:00 | 图 6 + 教学文档 | `dnf install` 一条命令可用；配套 5 个 OS 教学实验 |

---

## 5. 拍完的归档动作

```bash
# 图统一放这里，README 里按这些文件名引用
mkdir -p docs/images
ls -l docs/images/            # 应是 6 个 png，单张 < 2 MB
```

然后在 `README.md`「文档导航」与 `docs/DESIGN_DOC.md` 的部署/演示章节各引用一次——**评委看不到没有链接的图片**。

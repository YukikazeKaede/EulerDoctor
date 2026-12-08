# 虚拟机封版验收操作手册（openEuler 24.03 LTS-SP4）

> 目标：在**最新主干 + 队友 2 合并版**代码上，拿到"7 靶场 7/7 + 全 `BCC_KERNEL_EBPF`"与"RPM 安装可用"两份证据。
> 前置：Windows 工作区里已有 `EulerDoctor_VM_sync_20261207.zip`（MD5 以对话中最后给出的那一串为准；每次重打包都会变，不要抄旧值）。
> 铁律：**不要覆盖 `/root/EulerDoctor` 或 `~/phase2/EulerDoctor` 旧副本**，解到新目录 `~/ed3`，否则验证的是旧代码。

---

## 第 0 步 先分清"两个终端"（最容易踩的坑）

这台机器上同时有两个终端，命令**不能混着敲**：

| 终端 | 长得什么样 | 只能敲什么 |
| :--- | :--- | :--- |
| **Windows（Git Bash / PowerShell）** | 提示符像 `m1397@PC MINGW64 /d/...` 或 `PS D:\...>` | `scp` 传文件、`python -m http.server` |
| **虚拟机（openEuler）** | 提示符像 `[student@localhost ed3]$` | `sudo bash ...`、`md5sum`、`unzip`、`dnf` |

三条硬判据：

1. 在 VM 里敲 `scp "D:/工作/..."` → 必然 `No such file or directory`，因为 VM 里没有 D 盘。
2. 在 VM 里敲 `cd /root/...` 用 `student` 身份 → `Permission denied`，`&&` 会短路，后面那条命令**根本没跑**。
3. 如果一串命令敲完**屏幕上没有任何输出**，那就是没真正执行（或全被短路了），**不要当成"已经跑过"**。

正确的顺序永远是：**Windows 把包送进 VM → VM 里解压 → VM 里验收**。

---

## 第 1 步 把包传进虚拟机

> **IP 每次开机都可能变**（已见过 `192.168.108.130` / `192.168.100.130` / `192.168.108.131`，VMware NAT 的 DHCP 重新分配）。
> 动手前先在 VM 里 `hostname -I` 拿到当前地址，下文的 `<VM_IP>` 一律替换成它。

### 方式 A：scp（推荐）

Windows 的 **cmd**（注意 `cd` 必须带 `/d` 才能换盘符；先 `cd` 进去再用裸文件名，避免中文路径进参数）：

```cmd
cd /d "D:\工作\全国大学生计算机系统能力大赛"
scp EulerDoctor_VM_sync_20261207.zip student@<VM_IP>:/home/student/
```

Windows 的 Git Bash（同一件事，路径写法不同）：

```bash
cd "/d/工作/全国大学生计算机系统能力大赛"
scp EulerDoctor_VM_sync_20261207.zip student@<VM_IP>:/home/student/
```

- 首次连接会问 `yes/no` → 输入 `yes`；随后输入 `student` 的登录密码（输入时不显示字符）。
- 若提示 `scp: command not found`，用 PowerShell（系统自带 OpenSSH，路径为 `C:\WINDOWS\System32\OpenSSH\scp.exe`）。
- 若提示 `Connection refused` / `timed out`：先在 Windows 上验端口——
  `powershell -c "Test-NetConnection <VM_IP> -Port 22"`，`TcpTestSucceeded : True` 才可能传得通；
  不通就在 VM 里 `systemctl is-active sshd`，必要时 `sudo systemctl enable --now sshd`。

### 方式 B：HTTP（scp 不通时）

Windows（保持窗口开着）：

```bash
cd "/d/工作/全国大学生计算机系统能力大赛"
python -m http.server 8080
```

防火墙弹窗点"允许访问"。然后在 VM 里查宿主机在 vmnet 上的地址：

```bash
ip route | head -2
# 形如：default via 192.168.108.1 dev ens33   ← 这个 IP 就是 Windows 那一侧
```

用 `via` 后面的 IP 下载：

```bash
cd ~
curl -O http://192.168.108.1:8080/EulerDoctor_VM_sync_20261207.zip
```

### 方式 C：VMware 共享文件夹 / 拖拽

虚拟机设置 → 选项 → 共享文件夹 → 启用并添加 `D:\工作\全国大学生计算机系统能力大赛`，
VM 内挂载点通常为 `/mnt/hgfs/<共享名>`，直接 `cp` 出来。

---

## 第 2 步 校验并解压到新目录

```bash
cd ~
md5sum EulerDoctor_VM_sync_20261207.zip
# 必须等于对话中最后给出的 MD5（不一致 = 传输截断，重传）
ls -l EulerDoctor_VM_sync_20261207.zip     # 大小应在 330 KB 左右，明显偏小 = 没传完
```

> 提示：`scp` 从 Windows 传到 VM 是**在 Windows 终端里敲**的，VM 里只需要 `ls` 就能看到文件落到 `~/`。

一致再继续：

```bash
mkdir -p ~/ed3 && cd ~/ed3
unzip -o ~/EulerDoctor_VM_sync_20261207.zip
# 若提示 unzip 不存在：sudo dnf install -y unzip
```

**版本自检（关键，三条都要对）**：

```bash
pwd                                        # 必须是 /home/student/ed3
ls -l edoctor/cli.py edoctor/web_server.py
md5sum edoctor/ai_doctor.py
```

| 项 | 期望值 | 不符说明 |
| :--- | :--- | :--- |
| `edoctor/cli.py` | 21,639 B | 缺失 = 旧副本 |
| `edoctor/web_server.py` | 58,539 B | 11.5 KB = 旧副本 |
| `edoctor/ai_doctor.py` | md5 `1f532c6504e32c2fb1c998fe9113b4cc` | 不符 = 不是我合并后的版本 |

> 少敲一步就白跑两小时：**`pwd` 不在 `~/ed3` 说明你在旧目录里**，`ls` 看到的 21,639 B 也可能是别的副本。

### 一键跑完第 3~5 步（推荐）

版本自检过了之后，剩下三步可以交给脚本，它会把四条判定直接算出来：

```bash
cd ~/ed3
sudo bash scripts/vm_verify_p3.sh
```

脚本做四件事：版本三条硬校验 → 依赖自检 → `reset_lab` → 7 靶场 → 打印四条判定表并写 `/tmp/vm_verify_verdict.txt`。
要看清每一步的原始过程，仍可按第 3~5 步手工跑。

---

## 第 3 步 装环境

```bash
cd /home/student/ed3
sudo bash scripts/setup_openeuler.sh 2>&1 | tail -30
```

看到 `[4/4]` 段落结束即完成。再补 Python 依赖（脚本可能因镜像慢跳过）：

```bash
sudo pip3 install -q fastapi uvicorn rich openai \
  -i https://pypi.tuna.tsinghua.edu.cn/simple --trusted-host pypi.tuna.tsinghua.edu.cn
```

验证：

```bash
python3 -c "import bcc, fastapi, rich; print('deps ok')" \
  || python3 -c "import bpfcc, fastapi, rich; print('deps ok (bpfcc)')"
```

---

## 第 4 步 跑 7 靶场验收

> **务必先看 cwd**：`reset_lab.sh` 用的是相对路径，在 `/` 下执行会直接“找不到文件”，
> 靶场就仍停在上一轮自愈后的**已修复**状态，随后诊断会返回 `退出码 0 / 无需修复`，
> 看起来像功能失效（2026-12-08 实际踩过）。RPM 安装后统一用绝对路径：

```bash
sudo bash /opt/euler-doctor/chaos_lab/reset_lab.sh
sudo bash /opt/euler-doctor/chaos_lab/verify_all_cases.sh 2>&1 | tee /tmp/verify_p3.log
```

复位后自检一句，确认 Case 1 的软链确实被清掉：

```bash
sudo ls -l /tmp/euler_doctor_sandbox/lib/ 2>/dev/null || echo "沙箱 lib 已清空"
```

耗时约 2~4 分钟（7 个 Case 逐个起 eBPF 追踪）。跑完先看最后汇总行，再逐行核对上表。

---

## 第 5 步 判定标准（四条全中才算过）

| # | 检查项 | 合格 | 不合格的处理 |
| :---: | :--- | :--- | :--- |
| 1 | 7 行结果 | 全 `OK` | 见第 6 节 |
| 2 | `EBPF_MODE` 列 | 全部 `BCC_KERNEL_EBPF` | 出现 `FALLBACK_TRACE` → kernel-devel 与内核不匹配 |
| 3 | Case 3 的 `ACTION` | `CHMOD_FIX` | 若是 `SYMLINK_LIB`/`.so` 路径 → 代码不对，回头查 `ai_doctor.py` md5 |
| 4 | Case 7 的 `EXIT` | `-11` | 若是 `139`/`0` → 靶场或追踪器问题 |

---

## 第 6 步 三类常见失败与处置

**A. 全部 `FALLBACK_TRACE`**

```bash
uname -r                        # 6.6.0-159.4.3.154.oe2403sp4.x86_64
rpm -q kernel-devel             # 必须与 uname -r 完全一致
sudo dnf install -y kernel-devel-$(uname -r) bcc python3-bpfcc
```

装完 `sudo bash scripts/setup_openeuler.sh` 再跑一次。

**B. `ModuleNotFoundError: fastapi / rich`**

```bash
sudo pip3 install fastapi uvicorn rich openai -i https://pypi.tuna.tsinghua.edu.cn/simple
```

`web_server` / `cli` 导入失败不影响 7 靶场诊断（走 ai_doctor 主链路），但会影响后续 Web 截图与 RPM 验收，建议先补齐。

**C. Case 3 处方目标不对**

```bash
sudo python3 -m edoctor.ai_doctor --case 3 --json | python3 -m json.tool | head -60
```

看 `ai_diagnosis.repair_actions[0].params.path`：
- `/var/log/euler_app/run.log` → 正确
- 任何 `/tmp/euler_doctor_sandbox/...` 或 `*.so` → 代码版本不对，核 `ai_doctor.py` 的 md5

**D. 命令敲完没有任何输出 / 提示 `No such file or directory`**

几乎一定是"终端搞混了"（第 0 步）：

| 症状 | 原因 | 处理 |
| :--- | :--- | :--- |
| VM 里敲 `scp "D:/工作/..."` → `No such file` | 在 VM 里跑了 Windows 命令 | 回到 **Windows** 的 Git Bash 敲 `scp` |
| VM 里 `cd /root/EulerDoctor` 后什么都没发生 | `student` 无权限进 `/root`，`&&` 短路 | 用 `sudo -i` 变成 root 再 `cd`，或干脆解到 `~/ed3` |
| VM 里 `curl -O http://<VM_IP>:8000/...` 得到 404 | 那个 8000 端口服务的是 `~/phase2/EulerDoctor`（阶段二那份），里面没这个包 | 别用 8000 这个服务；走 scp，或在 Windows 另起 8080 |
| 一串命令敲完，屏幕一行输出都没有 | 没真正执行（粘贴未提交 / 全被短路） | 一行一行敲，**每行按回车看到输出再敲下一行** |

---

## 第 7 步 留证据

```bash
# 1) 命令输出的原始日志
cp /tmp/verify_p3.log /home/student/verify_p3_$(date +%m%d).log
# 2) 环境快照（补进 docs/logs 用）
{ uname -a; echo; cat /etc/os-release | head -2; echo; python3 -V; echo; rpm -q bcc python3-bpfcc kernel-devel; } | tee /home/student/env_p3.txt
```

把 `verify_p3.log` 的**最后 15 行**贴回对话，用于回填 `docs/reviews/ai_doctor_event_target_signoff.md` 第 7 节第 3 条。

---

## 第 8 步 紧接着做 RPM（不用等 7/7 完美，但建议先绿）

> **命令形态**：1.0.0 的正式 CLI 是 `edoctor.cli` 的子命令式 `run` / `rollback <tx_id>` / `tx`。
> 不要用 `edoctor --case 1 --heal` —— 那是 `ai_doctor` 的参数式入口，只在 `cli.py` 缺失时由外壳回落使用，
> 装好的包会直接报 `argument action: invalid choice: '1'`（2026-12-08 实测）。

```bash
sudo dnf install -y rpm-build rpmdevtools
bash packaging/build_rpm.sh                 # 注意：不要加 sudo
sudo dnf install -y ~/rpmbuild/RPMS/noarch/euler-doctor-*.rpm

cd /                                         # 关键：离开源码目录
edoctor --help                               # 子命令 run / rollback / tx
sudo edoctor tx                              # 事务表
sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes    # 追踪→诊断→自愈
sudo edoctor tx                              # 应出现刚产生的事务号 tx_xxxx
sudo edoctor rollback <tx_id>                # 用上一步的事务号回滚
sudo edoctor-web &                           # 后台跑，浏览器访问 :8000
rpm -q euler-doctor && rpm -ql euler-doctor   # 清单应全部在 /opt/euler-doctor
```

八条命令全过即算 RPM 验收通过。把整段输出存成 `/home/student/rpm_verify.log` 一并回传。

---

## 附：一步到位的懒人脚本（可选）

把下面存成 `/home/student/ed3/run_verify.sh`，`sudo bash run_verify.sh` 一次跑完第 2~4 步的校验与验收：

```bash
#!/usr/bin/env bash
set -uo pipefail
cd /home/student/ed3 || exit 1
echo "== 版本自检 =="
ls -l edoctor/cli.py edoctor/web_server.py
md5sum edoctor/ai_doctor.py
echo "== 依赖自检 =="
python3 -c "import fastapi, rich; print('py deps ok')" || echo "!! 缺 fastapi/rich，先 pip3 install"
echo "== 复位置场 =="
bash chaos_lab/reset_lab.sh
echo "== 7 靶场验收 =="
bash chaos_lab/verify_all_cases.sh 2>&1 | tee /tmp/verify_p3.log
echo "== 结果文件：/tmp/verify_p3.log =="
```

---

## 附：把虚拟机 IP 固定下来（演示前强烈建议）

**为什么必须做**：这台机器的 IP 由 VMware NAT 的 DHCP 分配，2026-12-08 一天之内就换过三次
（`192.168.108.130` → `.131` → `.132`）。IP 一变，浏览器 `ERR_CONNECTION_TIMED_OUT`、
`scp` 连不上、`curl` 全 404，现象看起来像"服务坏了"，实际只是地址变了。
答辩现场若要演示 Web 大屏，必须先把地址钉死。

### 方式 A：虚拟机内设静态 IP（推荐，5 分钟）

先看清现有参数，别抄错网关：

```bash
ip route | head -2                 # default via 192.168.108.2  ← 这就是网关
nmcli connection show              # 记下 NAME（通常 ens33 或 "Wired connection 1"）
```

然后改成静态（`<NAME>` 换成上一步看到的连接名，`192.168.108.150` 选一个未被占用的地址）：

```bash
sudo nmcli connection modify "<NAME>" \
     ipv4.method manual \
     ipv4.addresses 192.168.108.150/24 \
     ipv4.gateway 192.168.108.2 \
     ipv4.dns "223.5.5.5 192.168.108.2"
sudo nmcli connection up "<NAME>"
ip -4 addr show | grep 192.168          # 确认已是 192.168.108.150
ping -c 2 192.168.108.2                 # 网关通不通（通 = 能上网、能被 Windows 访问）
```

回退到 DHCP：

```bash
sudo nmcli connection modify "<NAME>" ipv4.method auto
sudo nmcli connection up "<NAME>"
```

### 方式 B：VMware 里绑定 MAC（不改虚拟机配置）

`编辑 → 虚拟网络编辑器 → VMnet8 → DHCP 设置`，或直接编辑
`C:/ProgramData/VMware/vmnetdhcp.conf`，为 MAC `00:0c:29:01:e5:0b` 增加一段
`host vm { hardware ethernet ...; fixed-address 192.168.108.150; }`，然后重启
`VMware DHCP Service`。适合不想动虚拟机网络配置的场合。

### 固定之后的日常检查（一条命令）

```bash
hostname -I | awk '{print "Web: http://"$1":8000"}'
```

把这条输出当成**唯一可信的访问地址**，README、截图、演示脚本里的 IP 一律以它为准。

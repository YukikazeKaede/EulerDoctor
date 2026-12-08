# RPM 打包与安装验收（openEuler 24.03 LTS-SP4）

本目录提供 openEuler 原生 RPM 打包能力，交付物是 **`euler-doctor-1.0.0-2.<dist>.noarch.rpm`**。
`noarch` 的含义：包内是纯 Python + Shell，不含编译产物，因此 **x86_64 与 AArch64 共用同一个包**。

## 一、构建（虚拟机内普通用户即可）

```bash
sudo dnf install -y rpm-build rpmdevtools
bash packaging/build_rpm.sh
# 产物：~/rpmbuild/RPMS/noarch/euler-doctor-1.0.0-2.oe2403sp4.noarch.rpm
```

构建脚本会做三件事：把 `edoctor/ chaos_lab/ LICENSE NOTICE README.md packaging/{edoctor,edoctor-web}`
打成一个干净的源码 tarball（剔除 `__pycache__`、`*.pyc`、交付 zip、日志）、投放到 `~/rpmbuild/SOURCES`、
再执行 `rpmbuild -bb`。

## 二、安装与验收（必须逐条过）

```bash
sudo dnf install -y ~/rpmbuild/RPMS/noarch/euler-doctor-*.rpm

cd /                      # 关键：离开源码目录，验证不依赖 cwd
edoctor --help            # ① 任意路径下可用；子命令为 run / rollback / tx
sudo edoctor tx           # ② 事务表可读（无事务时会提示暂无记录）
sudo edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes   # ③ 追踪→诊断→自愈闭环
sudo edoctor tx           # ④ 能看到刚产生的事务号 tx_xxxx
sudo edoctor rollback <tx_id>   # ⑤ 用上一步的事务号回滚
sudo edoctor-web &        # ⑥ 打开 http://<vm-ip>:8000 大屏可加载
rpm -q euler-doctor       # ⑦ 包已登记
rpm -ql euler-doctor      # ⑧ 文件清单全部落在 /opt/euler-doctor
```

> **命令形态说明（2026-12-08 更正）**：1.0.0 的正式 CLI 是 `edoctor.cli` 的子命令式
> （`run` / `rollback <tx_id>` / `tx`），与 `team_tasks/05` 任务书、答辩 playbook 一致。
> `--case 1 --heal`、`--cmd`、`--json` 属于 `edoctor.ai_doctor` 的参数式入口，**只在
> `edoctor.cli` 未合入时由外壳脚本回落使用**，对外文档不要再把它当作正式命令。

验收时把上述命令的**完整终端输出**贴进 `docs/DESIGN_DOC.md` 的"RPM 交付部署"章节与
`docs/process/` 的验收记录里（评审看的是证据，不是结论）。

## 三、包的内容与布局

| 路径 | 内容 |
| :--- | :--- |
| `/opt/euler-doctor/edoctor/` | 追踪器、探针、AI 引擎、RAG 知识库、Web 服务 |
| `/opt/euler-doctor/chaos_lab/` | 7 个故障靶场与验收脚本 |
| `/opt/euler-doctor/{LICENSE,NOTICE,README.md}` | 协议与门面文档 |
| `/usr/bin/edoctor` | CLI 外壳（优先 `edoctor.cli`，未合入时回落 `edoctor.ai_doctor`） |
| `/usr/bin/edoctor-web` | Web 大屏外壳（等价 `python3 -m edoctor.web_server`） |

**为什么不装进 `site-packages`**：① 避免与系统 Python 包管理器（dnf/rpm 管的文件）冲突；
② 便于整体卸载（`dnf remove` 一次清干净）；③ 与 `setup_openeuler.sh` 的源码部署方式保持同一套目录约定。

## 四、依赖说明（容易踩的坑）

| 依赖 | 说明 |
| :--- | :--- |
| `(bcc or python3-bpfcc)` | openEuler 上 BCC 的包名可能是 `bcc` 或 `python3-bpfcc`，模块名对应 `bcc` / `bpfcc`；用富依赖表达"二者其一"。若 `rpmbuild` 报富依赖语法错误（rpm < 4.13），改成 `Requires: bcc`。 |
| `python3-fastapi` / `python3-uvicorn` | 只在 Web 大屏需要，故用 `Recommends`；也可 `pip install fastapi uvicorn`。缺失时 CLI 与诊断链路仍然可用。 |
| `kernel-devel-$(uname -r)` | **不在 RPM 依赖里**：它必须与运行内核精确匹配，写死在 spec 里会导致换内核后装不上。由 `scripts/setup_openeuler.sh` 或用户按当前内核安装。 |

## 五、卸载与残留清理

```bash
sudo dnf remove -y euler-doctor
sudo rm -rf /tmp/euler_doctor_sandbox      # 事务沙箱与快照
```

## 六、常见问题

| 现象 | 原因 | 处置 |
| :--- | :--- | :--- |
| `edoctor: command not found` | 未装包或 PATH 异常 | `rpm -ql euler-doctor \| grep bin` 确认 `/usr/bin/edoctor` 存在 |
| `ModuleNotFoundError: No module named 'edoctor'`（装完立刻出现） | **2026-12-08 已修复的打包缺陷**：spec 把代码装到 `/usr/euler-doctor`，外壳脚本却把 `PYTHONPATH` 指到 `/opt/euler-doctor` | 升级到 `1.0.0-2` 即可；应急可 `export PYTHONPATH=/usr/euler-doctor` |
| `ModuleNotFoundError: edoctor`（手工拷贝运行） | 自己 `cp` 代码树时丢了 `PYTHONPATH` | 用外壳脚本而非直接 `python3 -m edoctor...`；或 `export PYTHONPATH=/opt/euler-doctor` |
| 运行时全是 `FALLBACK_TRACE` | 非 root / 缺 `kernel-devel` | `sudo edoctor run "..."`；`rpm -q kernel-devel` 与 `uname -r` 比对 |
| `dnf install` 报依赖缺失 | 源里没有 `bcc`/`python3-bpfcc` | 先 `sudo dnf install -y epel-release`（如适用）或改用 `--nodeps` 后手动装 BCC |
| Web 大屏 8000 打不开 | 防火墙 | `firewall-cmd --add-port=8000/tcp --permanent && firewall-cmd --reload` |

## 七、修复记录

| 日期 | 版本 | 问题 | 处置 |
| :--- | :--- | :--- | :--- |
| 2026-12-08 | 1.0.0-2 | `dnf install` 成功但 `edoctor` / `edoctor-web` 立即报 `ModuleNotFoundError: No module named 'edoctor'`。根因：`%install` 用 `%{_prefix}/euler-doctor`（=`/usr/euler-doctor`），而外壳脚本的 `EULER_DOCTOR_HOME` 默认 `/opt/euler-doctor`，文件与 `PYTHONPATH` 不在同一处。 | ① spec 统一装到 `/opt/euler-doctor`（与 05 任务书第 4 节、外壳脚本、本文第三节一致）；② 两个外壳脚本增加候选路径探测（`/opt` → `/usr/share` → `/usr/lib` → `/usr`），找不到时打印明确提示而不是让 Python 抛栈；③ Release 提到 2，避免 `dnf` 因同版本已装而跳过。 |

> 验收时要看的两个反面证据（已归档）：装完直接敲 `edoctor` 得到 `ModuleNotFoundError`；`rpm -ql euler-doctor` 里路径是 `/usr/euler-doctor`。修复后 `rpm -ql` 应全部落在 `/opt/euler-doctor`。

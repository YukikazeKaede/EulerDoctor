# 阶段三封版待办清单（单一事实源）

> **维护规则**：谁完成谁打勾，并在括号里补一句证据（命令输出摘要 / 文件路径 / 提交号）。
> **基准日期**：2026-12-05 　**提交截止**：2026-12-24
> **当前状态（12-08 19:45）**：**全部软件代码、安全边界加固、103 条无 root 自动化单测（队长 19 + 队友 2 64 + 队友 3 20）、P0/P1 合规基建及 P2 全部文本定稿均已完成**（`5f807d5` + AI 披露 v1.0 + 设计文档/README 统稿对齐）。**仅剩后期答辩环节**：演示视频录制与剪辑（`3.2` / `3.3`，需回填 `README.md` 播放链接）、QA 模拟演练（`3.5`）与封版 Tag `v1.0.0`（`3.6`）。

---

## P0 阻塞项（今天必须闭环）

| # | 事项 | Owner | 状态 | 证据 / 卡点 |
| :---: | :--- | :--- | :---: | :--- |
| 0.1 | 主干同步包落地并解压（`EulerDoctor_Phase3_Sync_For_Teammate2_20261205.zip`，`trunk/` = commit `4d3ffba`） | 队长 | ☑ | 12-05 已解包同步 51 个主干文件：`cli.py` 21,639 B、`web_server.py` 58,539 B、`AI_usage_disclosure.md` v0.7、`ARM64_compatibility_report.md` v0.7、`docs/logs/*`、`team_tasks/*` |
| 0.2 | 合入队友 2 阶段三交付（`ai_doctor.py` 用 diff 核，`tests/` 与 `docs/` 直接并入） | 队长 | ☑ | 已按主干基线合并：仅 ENOSPC `-28/-24` 增量 + `errnos` 签名兼容（见签收报告第 0 节）；50/50 单测全绿 |
| 0.3 | 真机跑 `sudo bash chaos_lab/verify_all_cases.sh`（7/7 且全 `BCC_KERNEL_EBPF`），结果回填签收报告 | 队长 | ☑ | **12-08 10:28 完成**：openEuler 24.03 LTS-SP4 / kernel 6.6.0-159，7 行全 OK、EBPF_MODE 全 `BCC_KERNEL_EBPF`、Case 3 `CHMOD_FIX`、Case 7 `-11`；证据 `docs/logs/x86_64_phase3/2026-12-08_verify_p3.md`，已回填签收报告 §7.3 与 §8 |
| 0.4 | `docs/AI_usage_disclosure.md` 按核对清单修正第七节 3~5 与 3.2 节 | 队长/统稿方 | ☑ | **12-08 完成**：已升级至 **v1.0 终稿**，并入 `docs/reviews/AI_disclosure_verification_v0.7.md` 5 处漏记与三方阶段三交互记录（13 条），移除文末旧复核提示 |

## P1 合规基础（12-08 前，硬性评分项）

| # | 事项 | Owner | 状态 | 证据 |
| :---: | :--- | :--- | :---: | :--- |
| 1.1 | `LICENSE`（**MulanPSL-2.0 双语全文**，按主干统一） | 队长/队友 2 | ☑ | 7,930 B，含 CC-BY-SA 文档声明头；`NOTICE`、`README`、`pyproject`、`spec` 已同步改口径 |
| 1.2 | `NOTICE`（代码/文档双协议 + 第三方依赖） | 队友 2 | ☑ | 根目录 |
| 1.3 | `.gitignore`（屏蔽 zip/pdf/报名/反馈/密钥/rpm 产物，保留 docs/logs 证据） | 队友 2 | ☑ | 根目录 |
| 1.4 | `requirements.txt` + `pyproject.toml`（包名 `euler-doctor`、入口 `edoctor = edoctor.cli:main`） | 队友 2 | ☑ | 已与主干合并（`license=MulanPSL-2.0`、`requires-python>=3.9`）；`pip wheel` 需在装好 setuptools 的机器复验 |
| 1.5 | `packaging/euler-doctor.spec` + 两个外壳脚本 + `build_rpm.sh` | 队友 2 | ☑ | 待 VM 执行 `rpmbuild -bb` 出包 |
| 1.6 | `docs/process/` 归档：主干 5 份 + `delivery_notes/` 6 份（00~05 统一以 `team_tasks/` 为唯一源） | 队友 2 | ☑ | `docs/process/README.md` 第三节 |
| 1.7 | `scripts/precommit_check.sh`（8 条封版命令封装） | 队友 2 | ☑ | 已升级 8 项检查：纳入 `packaging/edoctor*`/`spec` 纯 LF 扫描与 `check_doc_links.py`；`pre_push_check.py` 全绿 |
| 1.8 | `docs/GITLAB_SETUP.md`（建仓、提交计划、Release、Tag） | 队友 2 | ☑ | — |
| 1.9 | **VM 内实测 RPM**：`rpmbuild -bb` → `dnf install` → 任意路径 `edoctor --help` → `edoctor-web` 可开 | 队长 | ☑ | **12-08 完成**：`euler-doctor-1.0.0-2.noarch` 安装成功，`rpm -ql` 全部落在 `/opt/euler-doctor`，`cd / && edoctor --help` 显示 `{run,rollback,tx}`，`edoctor run`/`rollback`/`tx` 闭环通过，`edoctor-web` 本机 `HTTP=200` 且 `/api/health` 全模块 true（证据：`docs/images/x86_64_06_rpm_deploy.png`、`docs/images/INDEX.md`） |
| 1.10 | GitLab 建仓 + 首推（名称/描述按技术方案第四节） | 队长 | ☑ | 已推送至官方 GitLab (`gitlab.eduxiji.net/T2026102599912727/project3331747-419711`) `main` 与 `master` 分支（`21f296c` 及后续同步） |

## P2 文档封版（12-10 前）

| # | 事项 | Owner | 状态 | 说明 |
| :---: | :--- | :--- | :---: | :--- |
| 2.1 | `README.md` 终版（Mermaid 架构、双架构成绩表、演示视频专区） | 队友 3 | ☑ | 15 章终版完成：含架构图、双架构成绩、三种部署、§9 目录与 §10 的 103 条单测说明、第 15 章实证截图（仅留后期视频链接位） |
| 2.2 | `docs/DESIGN_DOC.md` 统稿（含 AI 披露独立章） | 队友 3 | ☑ | 15 章终稿完成：已刷新 5,598 行代码规模、§6.3 同沙箱清洗规则与 §11.1 全仓 103 条单测矩阵 |
| 2.3 | `docs/ARM64_compatibility_report.md` v0.8（限制项刷新为"已修复+单测锁定"） | 队友 3 | ☑ | 队友 3 已升级 v0.8，10 处 ARM64 证据路径全部落地 |
| 2.4 | `docs/OS_TEACHING_GUIDE.md` 纳入 README 导航 | 队友 3 | ☑ | 已纳入 README 导航；教学指南已同步 RPM 全局 CLI、103 条单测、实验五压测截图与 `DESIGN_DOC.md` 章号 |
| 2.5 | `tests/test_web_and_cli.py`（Web/CLI 无 root 测试） | 队友 3 | ☑ | 全仓共 **103** 条无 root 单测（队长 `test_leader_unit.py` 19 + 队友 2 `test_ai_and_probe.py` 64 + 队友 3 `test_web_and_cli.py` 20） |

## P3 答辩冲刺（12-11 ~ 12-20，12-21~24 冻结）

| # | 事项 | Owner | 状态 |
| :---: | :--- | :--- | :---: |
| 3.1 | x86_64 高清截图 6 类（`docs/images/x86_64_*`，实际 10 个文件含补充图） | 队长 | ☑ | 12-08 15:30 完成：首页 / 诊断 / 动作表 / 闭环 / 事务（生效+回滚）/ 压测（高密度 10.7× + 轻负载）/ Case7 NONE / RPM；清单与讲解词见 `docs/images/INDEX.md` |
| 3.2 | 3~5 分钟总演示视频（含 ARM64 片段）并上传免登录平台 | 队长 | ☐ |
| 3.3 | ARM64 30~45 秒终端实测短片 | 队友 3 | ☐ |
| 3.4 | 答辩 PPT 16~17 页（含 AI 披露页） | 队友 3 | ☑ | 17 页成品 `docs/presentation/EulerDoctor_Defense/EulerDoctor_Defense.pptx` 已入库（含 AI 披露页） |
| 3.5 | QA 模拟演练（用 `QA_defense_guide.md` 的 15 问，限时 3 分钟/题） | 全队 | ☐ |
| 3.6 | Tag `v1.0.0-rc1` → 冻结 → `v1.0.0` | 队长 | ☐ |

---

## 封版前最后一遍（12-20 执行）

```bash
bash scripts/precommit_check.sh                  # 必须 0 ERR，WARN 逐条闭环
git status --short                               # 确认无 zip/pdf/报名材料
git tag -a v1.0.0 -m "final submission"
```

对照 100 分评分项自查：代码 30（7 靶场 + 双架构 + RPM）、文档 30（DESIGN_DOC + README）、教学 10（`OS_TEACHING_GUIDE.md`）、工程规范 10（LICENSE + GitLab 提交历史 + 过程资料）、现场 20（视频 + 截图 + PPT + QA）。

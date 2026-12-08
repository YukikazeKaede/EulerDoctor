# 阶段三交付说明 · 队长（成员 1）

> **基线**：`fba22c0`（阶段三仓库合拢基准）  
> **维护人**：队长（成员 1）  
> **任务依据**：[`team_tasks/05_阶段三_封版交付与答辩冲刺_任务与协作规范.md`](../../team_tasks/05_阶段三_封版交付与答辩冲刺_任务与协作规范.md) §3.1  
> **文档协议**：CC-BY-SA 4.0（代码部分遵循根目录 [`LICENSE`](../../LICENSE) 中的 MulanPSL-2.0）

---

## 一、 阶段三队长交付清单

### 1.1 阶段三前期已完成并入仓的工程基建

| 文件 / 目录 | 作用 | 状态 |
| :--- | :--- | :--- |
| [`LICENSE`](../../LICENSE) | MulanPSL-2.0 开源代码协议 | ✅ 已入库 |
| [`.gitignore`](../../.gitignore) | 屏蔽敏感材料、`*.zip`、`*.pdf`、`*.rpm`、`.env`、缓存与杂项 | ✅ 已入库并加固 |
| [`pyproject.toml`](../../pyproject.toml) / [`requirements.txt`](../../requirements.txt) | 声明 `euler-doctor` 包元信息与 `edoctor = edoctor.cli:main` 全局入口 | ✅ 已入库 |
| [`packaging/euler-doctor.spec`](../../packaging/euler-doctor.spec) / [`packaging/build_rpm.sh`](../../packaging/build_rpm.sh) | openEuler 原生 `noarch` RPM Spec 与一键构建脚本 | ✅ 已升级 |
| [`scripts/setup_openeuler.sh`](../../scripts/setup_openeuler.sh) | minimal 镜像基础工具补全 + 20s 超时清华 PyPI 镜像回退 + 三段自检 | ✅ 已实测通过 |
| [`scripts/pre_push_check.py`](../../scripts/pre_push_check.py) | 跨平台无 root 提交前全量合规与隐私自检守门脚本 | ✅ 已加固 |
| [`docs/process/leader_design_sections.md`](leader_design_sections.md) | 架构、内核 eBPF、沙箱回滚、RPM 交付与双架构压测章节（已统稿入主设计文档） | ✅ 已合入 |
| [`.github/workflows/pre-push-check.yml`](../../.github/workflows/pre-push-check.yml) | GitHub Actions 提交前合规检查工作流 | ✅ 已补强 |

### 1.2 本轮阶段三收尾加固与新增产出

| 文件 | 变更类型 | 说明 |
| :--- | :--- | :--- |
| `edoctor/healer_sandbox.py` | 安全边界加固 | 1. `CHMOD_FIX` 与 `WRITE_CONF` 新增空路径与相对路径（`not os.path.isabs`）强制拦截，消除 `os.path.abspath("")` 误解析当前工作目录的隐患；<br>2. 备份文件名清洗 `re.sub(r"[^a-zA-Z0-9._-]", "_", ...)` 兼容跨平台测试；<br>3. 当全部动作被安全规则拦截且未产生有效回滚步骤时，直接返回 `status="BLOCKED"`、`tx_id=""`、`has_blocked_actions=True` 且**不落盘空 `tx_*.json` 事务文件**，与契约 D 及主设计文档状态机完全对齐；`apply_healing()` 同步忽略 `BLOCKED` 快照写入 |
| [`tests/test_leader_unit.py`](../../tests/test_leader_unit.py) | 新增单测套件 | 19 项跨平台无 root 自动化单元测试（零外部依赖，Windows/macOS/Linux 秒级全绿），覆盖 `ebpf_tracer` 与 `healer_sandbox` 全部核心分支、安全边界与回滚逻辑 |
| [`scripts/leader_phase3_verify.sh`](../../scripts/leader_phase3_verify.sh) | 新增验收脚本 | openEuler x86_64 虚拟机一键全量验收脚本（纯 LF）：串联 `--strict` 合规、文档断链、无 root 单测、`setup_openeuler.sh`、RPM 构建安装与 `/tmp` 全局 `edoctor` 命令验收、`test_leader_modules` 及 7 靶场复位实测，并落盘 logs |
| [`packaging/euler-doctor.spec`](../../packaging/euler-doctor.spec) & [`packaging/build_rpm.sh`](../../packaging/build_rpm.sh) | 交付升级 | RPM 包补充打入 `docs/DESIGN_DOC.md`（及若存在的 `docs/OS_TEACHING_GUIDE.md`），更新项目 `URL` 至官方 GitLab 仓库与 `%changelog` |
| [`.gitignore`](../../.gitignore) & [`scripts/pre_push_check.py`](../../scripts/pre_push_check.py) | 合规防线加固 | 屏蔽 `*报名文件/` 与误拉取的 `root@*` 临时文件；`pre_push_check.py` 增补 `tools/*.py` 编译检查与 `core.quotepath=false` 中文敏感文件名追踪扫描；CI 工作流补充 `check_doc_links.py`；清理根目录遗留 `git` 空文件与误 `scp` 副本 |
| [`docs/process/gitlab_and_demo_playbook.md`](gitlab_and_demo_playbook.md) & [`docs/process/README.md`](README.md) | 过程文档更新 | 补充一键验收命令、双远端同步流程、录制前检查清单与 **4 分钟演示视频完整口播逐字稿** |

---

## 二、 无 root 跨平台单测覆盖清单（`tests/test_leader_unit.py`）

全部 19 项用例仅依赖 Python 标准库（`unittest` / `unittest.mock` / `tempfile` / `posixpath`）：

| 模块 | 测试类 | 用例数 | 覆盖要点 |
| :--- | :--- | :---: | :--- |
| `edoctor/ebpf_tracer.py` | `EbpfTracerUnitTests` | 8 | `errno_name` 跨平台格式化；`_format_sock_target`（`AF_INET` / `AF_INET6` / `AF_UNIX` 文件与抽象套接字 / 未知族）；`_build_child_env` `LD_LIBRARY_PATH` 拼接；`_deduplicate_events`（`fs` 组去重、`execve` 127 过滤与 6 类降级还原）；`run_with_ebpf_trace` 空命令异常与真实子进程 `FALLBACK_TRACE` 契约 A 验证；`run_benchmark_vs_strace` 有/无 `strace` 计算口径 |
| `edoctor/healer_sandbox.py` | `HealerSandboxUnitTests` | 11 | 空/全 `NONE` 返回 `SKIPPED`；Case 6/7 零快照跳过；未知动作 `RM_RF`/`SHELL_EXEC` 返回 `BLOCKED`；`SYMLINK_LIB` 路径穿越拦截与软链回滚；`DNF_INSTALL` 注入拦截与已安装/新安装分支；`CHMOD_FIX` 空/相对/系统受保护路径拦截与权限还原；`KILL_PORT_PID` 22 端口/系统 PID 保护；`WRITE_CONF` 路径白名单拦截与新建删除/覆写备份还原；`START_MOCK_SERVICE` 特权端口拦截与回滚终止；`list_transactions` 与 `NOT_FOUND` 回滚 |

---

## 三、 供 `docs/AI_usage_disclosure.md` 归档的队长阶段三 AI 交互增量记录

> 注：严守文件所有权矩阵，本表暂存于队长交付说明中，供统稿人（队友 3）后续合入 `docs/AI_usage_disclosure.md`。

| 日期 | 成员 | 模块/文件 | Prompt 摘要 | AI 产出用途 | 人工修改要点 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-08 | 队长 | `edoctor/healer_sandbox.py`、`tests/test_leader_unit.py` | 加固 `CHMOD_FIX`/`WRITE_CONF` 空路径与相对路径校验、对齐全拦截 `BLOCKED` 状态返回，并编写无 root 跨平台单测 | 安全拦截计数分支补丁与 19 项 `unittest` 用例骨架 | 校准 Windows/Linux 跨平台 `errno` 与 `os.symlink` 差异，人工核查未破坏 `web_server.py` 与 `cli.py` 现有契约 D 兼容 |
| 2026-12-08 | 队长 | `scripts/leader_phase3_verify.sh`、`scripts/pre_push_check.py`、`packaging/` | 编写阶段三 x86_64 一键验收脚本、升级 RPM 文档打包列表并加固敏感文件扫描 | 脚本与合规检查增量代码 | 逐条核对 Git 远端与敏感目录规则，确保脚本纯 LF 且未引用未落盘路径 |

---

## 四、 剩余需队长真机/人工配合完成的终审项

1. **Git 双远端同步推送**：在本地确认后将提交推送至竞赛官方 GitLab（`origin`）与镜像仓库（`github`）；
2. **openEuler x86_64 虚拟机开机实测与截图**：启动 `192.168.168.128` 虚拟机后执行 `sudo bash scripts/leader_phase3_verify.sh`（自动产出并验证 RPM 安装、7 靶场与 `test_leader_modules`），并按 [`gitlab_and_demo_playbook.md`](gitlab_and_demo_playbook.md) 第三节截取 6 张 `docs/images/x86_64_*.png` 高清实机截图；
3. **演示视频录制与链接回填**：依据口播逐字稿录制 3~5 分钟高清全链路演示视频（嵌入队友 3 的 ARM64 短片），上传免登录平台后将链接交由队友 3 回填 `README.md`；
4. **全队最终封版汇总**：跟进队友 2 补齐 `docs/OS_TEACHING_GUIDE.md`、`tests/test_ai_and_probe.py` 与 `docs/presentation/QA_defense_guide.md` 后，跑通 `python3 scripts/check_doc_links.py --strict`（0 警告）并在 12-24 前打 `v1.0.0` Tag 封版。

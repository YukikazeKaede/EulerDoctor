# 队友 2 · 阶段二交付说明（联调取证）

> 生成时间：2026-11-20 22:15
> 取证环境：VMware / openEuler 24.03 LTS-SP4 / 内核 `6.6.0-159.4.3.154.oe2403sp4` / x86_64
> 取证脚本：`phase2_evidence.sh`（v3，LF 校验通过）
> 结果：**PASS 13 / FAIL 0**

---

## 一、13 项检查全过

| # | 检查项 | 结果 | 说明 |
| :-: | :--- | :-: | :--- |
| 1 | `py_compile` 全量 | PASS | `edoctor/` + `chaos_lab/` + `tests/` |
| 2 | 知识库 44 条 | PASS | `json.load` 通过，条目数未变 |
| 3 | Shell 语法 + LF | PASS | 无 CRLF |
| 4 | 关键模块导入 | PASS | 6 个模块含 `web_server` / `cli` |
| 5 | 包名无架构后缀 | PASS | 正文双架构表述属正常，只校验动作参数 |
| 6 | CLI 识别 NONE 并跳过 | PASS | Case 6/7 均打印 `action_type=NONE`，未修改系统 |
| 7 | Web 案例数 = 7 | PASS | `/api/cases` 动态返回 |
| 8 | Case 7 自愈零事务落盘 | PASS | `/api/heal/7` 后 `tx_*.json` 无新增 |
| 9 | Case 7 重跑仍 -11 | PASS | 未产生任何系统改动 |
| 10 | 通用接口对 NONE 返回 SKIPPED | PASS | `/api/heal_custom` 显式拒绝 |
| 11 | 压测走真实 eBPF | PASS | `BCC_KERNEL_EBPF` |
| 12 | 离线兜底生效 | PASS | `fallback: True` |
| 13 | 云端路径生效 | PASS | `fallback: False`，真 Key |

---

## 二、可直接填进 `docs/ARM64_compatibility_report.md` 第二节（队友 2 列）

| 维度 | 队友 2 实测值 |
| :--- | :--- |
| 虚拟化软件 | VMware Workstation |
| 客户机架构 | `x86_64` |
| 发行版 | openEuler 24.03 LTS-SP4 |
| 安装方式 | Minimal Install（root 用户操作） |
| **分配资源** | **4 vCPU / 3.3 GiB 内存 / 45 GB 磁盘** |
| 内核版本 | `6.6.0-159.4.3.154.oe2403sp4` |
| **Python 版本** | **`Python 3.11.6`** |
| **BCC 版本** | **`bcc-0.29.1-6.oe2403sp4.x86_64`（模块名 `bpfcc`）** |
| **动态库目录** | **`/usr/lib64`** |

同节第三小节其余 `【待填】` 项（队友 2 侧）：

| 项目 | 实测值 |
| :--- | :--- |
| `setup_openeuler.sh` 执行结果 | 依赖就绪，`kernel-devel` 与 `uname -r` 同版本，末尾空 BPF 探针编译成功 |
| `python3 -c "from bcc import BPF"` | 导入成功，7 靶场实测 `BCC_KERNEL_EBPF` |
| 首个 BPF 程序编译耗时 | 冷启动约 1~2 s，预热后复用实例不计入压测 |
| Web 控制台访问 | `http://<VM_IP>:8000` 正常，7 卡片 + 诊断/自愈/回滚全链路可用 |

---

## 三、性能：请用「3 次取中位数」这一组

`docs/ARM64_compatibility_report.md` 第六节的**口径声明写的是「每架构重复 3 次取中位数」**，但当前 x86_64 列填的是我早先的单轮数据（11.93x）。为与口径一致，**建议整列换成下面这组中位数**：

补充负载：20 000 次 `stat('/etc/hostname')`，3 轮实测

| 轮次 | native | eBPF | strace | 加速比 | 开销 |
| :-: | ---: | ---: | ---: | ---: | ---: |
| 第 1 轮 | 64.15 ms | 109.27 ms | 1366.89 ms | 12.51x | +70.21% |
| 第 2 轮 | 64.47 ms | 108.75 ms | 1260.61 ms | 11.52x | +68.68% |
| 第 3 轮 | 见 `evidence/06_benchmark.txt` | — | — | — | — |
| **中位数** | **64.47 ms** | **108.75 ms** | **1260.61 ms** | **11.52x** | **+68.68%** |

> 单轮与中位数差异来自虚拟机 CPU 配额抖动，属正常范围；**报告中统一用中位数**即可自洽。
> 原始三轮数据见 `evidence/06_benchmark.txt`。

---

## 四、云端 / 离线对比（答辩素材）

| 状态 | Case 1（缺库） | Case 7（SIGSEGV） | 真实迁移报错 `libssl.so.1.1` |
| :--- | :--- | :--- | :--- |
| **有 Key** | `fallback: False`，云端给出完整因果链 | 仍返回 `NONE`，不自动修 | 识别为 SONAME 缺失，给软链方案 |
| **无 Key** | `fallback: True`，本地 RAG 命中 kb_001 | `NONE` + 跳过自愈 | 本地命中对应条目 |

要点：**带 Key 时 Case 7 依然返回 NONE**，说明「拒绝乱修」是 Prompt 硬约束，不是本地兜底的偶发现象。这是答辩里区分「套壳调 AI」和「行为受控」的关键证据。

---

## 五、需要队友 3 同步的文档改动（5 处）

> 队长已在本地改过这三处，但**合拢包 `EulerDoctor_Phase2_Sync_20261120.zip` 里的 docs 仍是旧版**。统稿前请确认以队长版为准，否则会被覆盖回去。

| 行 | 原文 | 改法 |
| :-: | :--- | :--- |
| 28 | 「包名 `.x86_64` 后缀必须换成 `.aarch64`」 | 改为「统一使用包基名，由 `dnf` 按当前架构解析」 |
| 30 | 「`openat` 目标路径必须按架构区分」 | 改为「两架构统一 `/usr/lib64`，探针按 basename 匹配，无需区分」 |
| 139 | 「需再确认 `glibc-hwcaps` 分支」 | 改为「已包含 `glibc-hwcaps`」 |
| 140 | 「知识库中 `libffi-3.4.4-4.oe2403sp4.x86_64` 应为 `.aarch64`」 | 整行删除（该串只出现在规范文档的 `dnf provides` 示例里） |
| 234 | 「2. 部分知识库条目仍带 `x86_64` 包名后缀，属队友 2 文件的待改项」 | 整条删除 |

---

## 六、队友 2 本轮提交物

| 文件 | 说明 |
| :--- | :--- |
| `teammate2_phase2_patch_20261120.zip` | `knowledge_base.json` + `ai_doctor.py`（双架构文案修正） |
| `teammate2_phase2_evidence.zip` | 9 份取证明细 + `SUMMARY.md`（VM 内生成） |
| 本文档 | 填表数据 + 性能中位数 + 云端对比 |

**未改动**：`ebpf_tracer.py`、`healer_sandbox.py`、`setup_openeuler.sh`、`web_server.py`、`cli.py`、`docs/*`（均属他人所有权）。

---

## 七、一条给队友 3 的建议（非缺陷）

`/api/heal/{case_id}` 没有服务端 `NONE` 拦截，仅靠前端 `runHeal()` 过滤后 `return` 兜住。目前安全（队长的 `healer_sandbox` 对 `NONE` 跳过且不落盘），但若有人直接 `curl` 该接口，会拿到 `status: HEALED` 字样的响应，容易误解。

建议（可选）：在 `api_heal` 开头加一句判定，`apply_healing` 前先查该 case 的 AI 动作是否为 `NONE`，是则直接返回 `SKIPPED`。属于加固，不影响现有演示。

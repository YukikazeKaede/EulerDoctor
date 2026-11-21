# 队友2 阶段二取证汇总

采集时间: 2026-11-20 22:12:46
主机: x86_64 / 6.6.0-159.4.3.154.oe2403sp4.x86_64
资源: 4 vCPU / 3.3Gi 内存 / 45G 磁盘
Python: Python 3.11.6
BCC 包: bcc-0.29.1-6.oe2403sp4.x86_64

## 检查结果
- PASS: 13
- FAIL: 0

## 明细
[PASS] py_compile
[PASS] knowledge_base 44 条
[PASS] Shell 语法 + LF
[PASS] 关键模块导入
[PASS] 包名无架构后缀（正文双架构表述属正常）
[PASS] CLI 识别 NONE 并跳过
[PASS] Web 案例数 = 7
[PASS] Case7 自愈零事务落盘
[PASS] Case7 重跑仍为 -11（未被改动）
[PASS] 通用接口对 NONE 返回 SKIPPED
[PASS] 压测走真实 eBPF
[PASS] 离线兜底生效（fallback=True）
[PASS] 云端路径生效（fallback=False）

## 可直接填进 docs/ARM64_compatibility_report.md 第二节（队友 2 列）
| 分配资源 | 4 vCPU / 3.3Gi / 45G |
| Python 版本 | Python 3.11.6 |
| BCC 版本 | bcc-0.29.1-6.oe2403sp4.x86_64 |
| 动态库目录 | /usr/lib64 |

## 性能（20k stat 中位数）

中位数: native=64.47 ebpf=108.75 strace=1266.61 speedup=11.52 overhead=68.68

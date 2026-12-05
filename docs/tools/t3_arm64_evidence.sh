#!/usr/bin/env bash
# ==============================================================================
# 队友 3 · ARM64（AArch64）单次取证脚本
#
# 用途：在 openEuler 24.03 LTS aarch64 虚拟机上执行一次，产出
#       docs/ARM64_compatibility_report.md 第一/二/三/四/五/六/七节所需的全部数字，
#       并把原始输出落到 docs/logs/，供评审核查。
#
# 归属：本脚本为队友 3 新增文件（新增，不修改队长 scripts/ 下任何脚本）。
#       只读调用队长与队友 2 的模块，不修改他们的源码。
#
# 用法（在仓库根目录）：
#   sudo bash docs/tools/t3_arm64_evidence.sh
#
# 设计约束（刻意为之，请勿"优化"）：
#   1. 任何取不到的值一律打印 【待填】，绝不用经验值或默认值兜底；
#   2. 任一检查失败不中断后续步骤（要一次跑完拿到尽可能多的证据），
#      但最终以非零退出码标记"存在未采集项"；
#   3. 不写任何仓库既有文件，只在 docs/logs/ 下新建文本证据。
# ==============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="$REPO_ROOT/docs/logs"
ENV_LOG="$LOG_DIR/arm64_env.txt"
CASE_LOG="$LOG_DIR/arm64_case1_7.log"
BENCH_LOG="$LOG_DIR/arm64_bench.txt"
CASE_DIR="$LOG_DIR/arm64_cases"

PASS=0
FAIL=0
TODO=0

mkdir -p "$LOG_DIR" "$CASE_DIR"

say()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; }
todo() { TODO=$((TODO+1)); printf '\033[1;33m[待填]\033[0m %s\n' "$*"; }

cd "$REPO_ROOT" || { echo "无法进入仓库根目录"; exit 2; }

# ------------------------------------------------------------------ 0. 前置
say "0/9 前置检查"
echo "仓库根目录: $REPO_ROOT"
if [ "$(id -u)" -ne 0 ]; then
  bad "未以 root 运行（BCC 挂载与靶场注入需要 root）：请用 sudo bash $0"
fi
if [ "$(uname -m)" = "aarch64" ]; then
  ok "架构 = aarch64"
else
  bad "当前架构为 $(uname -m)，不是 aarch64 —— 本脚本产出的数据不能填进 AArch64 列"
fi

# ------------------------------------------------------------------ 1. 环境采集
say "1/9 环境采集 → $ENV_LOG"
{
  echo "== 采集时间 =="; date '+%Y-%m-%d %H:%M:%S'
  echo; echo "== 架构 / 内核 / 发行版 =="
  uname -m 2>/dev/null || echo "(uname 不可用)"
  uname -r 2>/dev/null || true
  cat /etc/openEuler-release 2>/dev/null || cat /etc/os-release 2>/dev/null || echo "(发行版信息不可读)"
  echo; echo "== 虚拟化平台 =="
  systemd-detect-virt 2>/dev/null || echo "(systemd-detect-virt 不可用)"
  echo; echo "== CPU / 内存 / 磁盘 =="
  nproc 2>/dev/null || echo "(nproc 不可用)"
  free -h 2>/dev/null | head -2
  df -h / | tail -1
  echo; echo "== Python =="
  python3 -V 2>&1
  echo; echo "== BCC 相关包 =="
  rpm -q bcc 2>&1
  rpm -q python3-bpfcc 2>&1
  rpm -q python3-bcc 2>&1 || true
  echo; echo "== 动态库目录 =="
  ldconfig -p 2>/dev/null | grep -E "libffi|libc\.so" | head -6 || echo "(ldconfig 无匹配)"
  echo; echo "== strace =="
  command -v strace || echo "(未安装 strace，第六节 strace 列将为空)"
} > "$ENV_LOG" 2>&1
if grep -q "openEuler" "$ENV_LOG"; then ok "环境信息已落盘"; else bad "环境信息采集异常，请查看 $ENV_LOG"; fi

KERNEL="$(uname -r 2>/dev/null)"
PORC="$(nproc 2>/dev/null)"
MEM="$(free -h 2>/dev/null | awk 'NR==2{print $2}')"
DISK="$(df -h / 2>/dev/null | awk 'NR==2{print $2}')"
PYV="$(python3 -V 2>&1 | awk '{print $2}')"
BCCV="$(rpm -q bcc 2>/dev/null)"
VIRT="$(systemd-detect-virt 2>/dev/null)"

# ------------------------------------------------------------------ 2. BCC 导入
say "2/9 BCC 导入自检"
# openEuler 24.03 的 Python 模块名是 bpfcc（python3-bpfcc 包），部分版本叫 bcc，
# 两个都试，避免把"模块名不同"误判成"环境不可用"。
BCC_MOD="$(python3 - <<'PY' 2>/dev/null
import importlib
for m in ("bcc", "bpfcc"):
    try:
        if hasattr(importlib.import_module(m), "BPF"):
            print(m)
            break
    except ImportError:
        pass
PY
)"
if [ -n "$BCC_MOD" ]; then
  echo "BCC OK via ${BCC_MOD}.BPF" | tee -a "$ENV_LOG"
  ok "BPF 模块导入成功（Python 模块名 = ${BCC_MOD}）"
else
  bad "BCC 导入失败 —— 后续靶场会降级为 FALLBACK_TRACE，请先修环境"
fi

# ------------------------------------------------------------------ 3. 靶场复位
say "3/9 靶场复位"
if bash chaos_lab/reset_lab.sh >> "$CASE_LOG" 2>&1; then ok "reset_lab.sh 完成"; else bad "reset_lab.sh 失败（见 $CASE_LOG）"; fi

# ------------------------------------------------------------------ 4. 队长单元测试
say "4/9 队长模块专项测试 tests/test_leader_modules.py"
if timeout 300 python3 -m tests.test_leader_modules > "$LOG_DIR/arm64_leader_tests.log" 2>&1; then
  ok "test_leader_modules 通过（日志 arm64_leader_tests.log）"
else
  bad "test_leader_modules 失败（日志 arm64_leader_tests.log）"
fi

# ------------------------------------------------------------------ 5. 7 靶场批量验收
say "5/9 7 靶场一键验收 verify_all_cases.sh"
if timeout 900 bash chaos_lab/verify_all_cases.sh > "$LOG_DIR/arm64_verify_all.log" 2>&1; then
  ok "verify_all_cases 全绿"
else
  bad "verify_all_cases 存在失败项（日志 arm64_verify_all.log）"
fi

# ------------------------------------------------------------------ 6. CLI 逐用例
say "6/9 CLI 逐用例诊断 + 自愈 + 重跑（1~7）→ $CASE_LOG"
: > "$CASE_LOG.cases"
for n in 1 2 3 4 5 6 7; do
  f="$CASE_DIR/case${n}.log"
  COLUMNS=200 timeout 240 python3 -m edoctor.cli run "python3 -m chaos_lab.run_chaos_case $n" --yes > "$f" 2>&1
  mode="$(grep -oE 'BCC_KERNEL_EBPF|FALLBACK_TRACE|FALLBACK[A-Z_]*' "$f" | head -1)"
  # errno 不能取"第一个匹配"——事件表里排在最前的是解释器启动期探测的噪音
  # （libtinfo.so.6 / pyvenv.cfg 等 -ENOENT）。也不能取正文里的措辞行。
  # 真正的致命事件是 eBPF 事件表的最后一行，直接按表格行格式取。
  row="$(grep -E '^ +[0-9]+ +[^ ]+ +[a-z_]+\(' "$f" | tail -1)"
  errno="$(printf '%s' "$row" | grep -oE '\-[A-Z]+ \(-?[0-9]+\)' | head -1)"
  target="$(printf '%s' "$row" | awk '{print $4}')"
  if [ -z "$errno" ]; then
    sig="$(grep -oE 'SIGSEGV|SIGABRT|SIGILL|SIGKILL|SIGBUS' "$f" | head -1)"
    if [ -n "$sig" ]; then
      ec="$(grep -oE '退出码 -?[0-9]+' "$f" | head -1 | grep -oE '\-?[0-9]+$')"
      errno="${sig} (exit=${ec:-?})"
      [ -z "$target" ] && target="(signal:signal_deliver)"
    fi
  fi
  if grep -q "修复成功" "$f"; then
    heal="✅ exit=0"
  elif grep -q "action_type=NONE" "$f"; then
    heal="✅ 跳过(NONE) 零残留"
  elif grep -qE "仍未通过|修复失败|执行失败" "$f"; then
    heal="❌ 未通过"
  else
    heal="【待填】"
  fi
  [ -z "$mode" ]  && mode="【待填】"
  [ -z "$errno" ] && errno="(未捕获 errno)"
  [ -z "$target" ] && target="(未捕获目标)"
  printf 'Case %d | mode=%-16s | target=%-38s | errno=%-22s | 自愈后=%s\n' "$n" "$mode" "$target" "$errno" "$heal" | tee -a "$CASE_LOG.cases"
  cat "$f" >> "$CASE_LOG"
  printf '\n\n' >> "$CASE_LOG"
done
if grep -q "【待填】" "$CASE_LOG.cases"; then bad "有 Case 的判定项未采集到，请看 $CASE_DIR/caseN.log"; else ok "7 个 Case 均有判定结果"; fi

say "6b/9 事务快照（应为 Case 1~5 有、Case 6/7 无）"
COLUMNS=200 python3 -m edoctor.cli tx > "$LOG_DIR/arm64_tx_list.log" 2>&1 && ok "cli tx 已落盘" || bad "cli tx 执行失败"

# ------------------------------------------------------------------ 7. 压测
say "7/9 压测（两组负载 × 3 轮取中位数）→ $BENCH_LOG"
python3 - "$BENCH_LOG" <<'PY' 2>&1 | tee -a "$BENCH_LOG"
import sys, statistics, json
from edoctor import ebpf_tracer

fn = getattr(ebpf_tracer, "run_benchmark_vs_strace", None)
if not callable(fn):
    print("【待填】队长 run_benchmark_vs_strace 不可调用，第六节 AArch64 列无法采集")
    sys.exit(3)

LOADS = {
    "A_case1":   ["python3", "-m", "chaos_lab.run_chaos_case", "1"],
    "B_stat20k": ["python3", "-c", "import os; [os.stat('/etc/hostname') for _ in range(20000)]"],
}

print(f"== 环境 == uname -m={__import__('platform').machine()}  strace={'OK' if __import__('shutil').which('strace') else 'MISSING'}")
out = {}
for name, argv in LOADS.items():
    rows = []
    for i in range(3):
        try:
            r = fn(argv)
        except Exception as exc:
            print(f"{name} 第{i+1}轮 异常: {type(exc).__name__}: {exc}")
            continue
        native = float(r.get("native_ms") or 0)
        ebpf = float(r.get("ebpf_ms") or 0)
        strace = float(r.get("strace_ms") or 0)
        sp = float(r.get("speedup_ratio") or 0)
        ov = float(r.get("ebpf_overhead_pct") or 0)
        rows.append((native, ebpf, strace, sp, ov))
        print(f"{name} 第{i+1}轮: native={native:.2f}ms ebpf={ebpf:.2f}ms strace={strace:.2f}ms "
              f"speedup={sp:.2f}x overhead={ov:.2f}% mode={r.get('ebpf_mode')}")
    if not rows:
        out[name] = None
        print(f"{name}: 【待填】（三轮均失败）")
        continue
    med = tuple(statistics.median([r[k] for r in rows]) for k in range(5))
    out[name] = med
    print(f"{name} 中位数: native={med[0]:.2f} ebpf={med[1]:.2f} strace={med[2]:.2f} "
          f"speedup={med[3]:.2f} overhead={med[4]:.2f}")

print("\n---- 可直接粘贴进第六节的 Markdown 行 ----")
def fmt(v):
    return "【待填】" if v is None else f"{v:.2f}"

a = out.get("A_case1"); b = out.get("B_stat20k")
if b:
    print(f"| 原生执行（基线） | `{fmt(b[0])}` ms | 【待填】 ms | `1.00x` | 无任何追踪 |")
    print(f"| EulerDoctor（eBPF 内核态过滤） | `{fmt(b[1])}` ms | 【待填】 ms | `+{b[4]:.2f}%` | 仅失败系统调用上报用户态（**eBPF 加速比 `{b[3]:.2f}` ×**） |")
    print(f"| 传统 `strace -f` | `{fmt(b[2])}` ms | 【待填】 ms | 慢 `{b[2]/b[0]:.1f}x` | ptrace 每次系统调用两次中断（相对原生） |")
else:
    print("| 原生执行（基线） | 【待填】 ms | 【待填】 ms | `1.00x` | 无任何追踪 |")
if a:
    print(f"\n(A 组 Case 1 短命令中位数: native={a[0]:.2f} ebpf={a[1]:.2f} strace={a[2]:.2f} "
          f"speedup={a[3]:.2f}x overhead={a[4]:.2f}%)")
sys.exit(0 if (a and b) else 3)
PY
if [ "${PIPESTATUS[0]}" = "0" ]; then ok "压测两组负载均采集完成"; else bad "压测存在未采集项（见 $BENCH_LOG）"; fi

# ------------------------------------------------------------------ 8. 汇总
say "8/9 汇总：可直接粘贴进文档的表格行"
cat <<EOF

---- 第二节「队友 3」列 ----
| 虚拟化软件 | ${VIRT:-【待填】} |
| 分配资源 | ${PORC:-?} vCPU / ${MEM:-?} 内存 / ${DISK:-?} 磁盘 |
| 内核版本 | \`${KERNEL:-【待填】}\` |
| Python 版本 | \`${PYV:-【待填】}\` |
| BCC 版本 | \`${BCCV:-【待填】}\` |

---- 第五节 7 靶场判定（逐行核对后填表）----
$(cat "$CASE_LOG.cases" 2>/dev/null || echo "【待填】")

---- 截图清单（仍需人工截图）----
  arm64_01_vm_created.png   虚拟机配置页（UTM 设置窗口）
  arm64_02_uname_aarch64.png uname -m 输出
  arm64_03_bcc_ok.png       from bcc import BPF 成功
  arm64_04_web_console.png  Web 大屏首页（7 张靶场卡片）
  arm64_05_custom_cmd.png   任意命令诊断结果
  arm64_06_benchmark.png    压测柱状图（建议点「② 2 万次 stat」预设）
  arm64_07_cli_run.png      CLI 彩色输出
  arm64_09_tx_list.png      事务时光机

EOF

# ------------------------------------------------------------------ 9. 结果
say "9/9 结果"
printf 'PASS %d / FAIL %d / 待填 %d\n' "$PASS" "$FAIL" "$TODO"
printf '证据目录: %s\n' "$LOG_DIR"
if [ "$FAIL" -gt 0 ] || [ "$TODO" -gt 0 ]; then
  echo "存在失败项或未采集项：按上面 [FAIL] / [待填] 提示处理后重跑本脚本。"
  exit 1
fi
echo "全部采集完成，可直接回填 docs/ARM64_compatibility_report.md。"
exit 0

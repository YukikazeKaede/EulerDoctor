#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor 阶段三 · 虚拟机一键验收
#   版本自检 → 依赖自检 → 复位靶场 → 7 靶场诊断 → 四条判定 → 归档证据
#
# 用法（在【虚拟机】里执行，不要在本机 Windows 上执行）：
#     sudo bash scripts/vm_verify_p3.sh
#     sudo bash scripts/vm_verify_p3.sh /home/student/ed3      # 指定源码根目录
#
# 产物：
#     /tmp/verify_p3.log           原始输出（贴回对话用最后 15 行）
#     /tmp/vm_verify_verdict.txt   四条判定的机器结论
#     /tmp/edoctor_verify/case_*.json  每个 Case 的完整诊断 JSON
# ==============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${1:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; NC=$'\033[0m'
LOG="/tmp/verify_p3.log"
VERDICT="/tmp/vm_verify_verdict.txt"

say()  { echo "${CYAN}== $* ==${NC}"; }
ok()   { echo "  ${GREEN}[OK]${NC} $*"; }
bad()  { echo "  ${RED}[FAIL]${NC} $*"; }
warn() { echo "  ${YELLOW}[WARN]${NC} $*"; }

if [[ ${EUID} -ne 0 ]]; then
    bad "需要 root（eBPF 追踪要 CAP_BPF）：sudo bash $0"
    exit 1
fi

if [[ ! -d "${ROOT}/edoctor" || ! -d "${ROOT}/chaos_lab" ]]; then
    bad "目录结构不对：${ROOT} 下找不到 edoctor/ 与 chaos_lab/"
    echo "     请把参数写成本脚本所在项目的根目录，例如： sudo bash $0 /home/student/ed3"
    exit 1
fi
cd "${ROOT}" || exit 1
: > "${VERDICT}"
echo "源码根目录: ${ROOT}"

# ------------------------------------------------------------------ 1. 版本自检
say "1/5 版本自检（确认跑的不是旧副本）"
VFAIL=0

check_size() {   # $1=相对路径  $2=期望字节  $3=说明
    local f="$1" want="$2" desc="$3" got
    if [[ ! -f "$f" ]]; then
        bad "缺文件 $f（${desc}）"; VFAIL=1; return
    fi
    got=$(stat -c%s "$f")
    if [[ "$got" == "$want" ]]; then
        ok "$f  ${got} B"
    else
        bad "$f  期望 ${want} B，实际 ${got} B —— ${desc}"; VFAIL=1
    fi
}
check_size edoctor/cli.py        21639 "cli.py 没同步进来 = 旧副本"
check_size edoctor/web_server.py 58539 "11.5 KB 说明是阶段二旧版"

AI_MD5_EXPECT="1f532c6504e32c2fb1c998fe9113b4cc"
AI_MD5_GOT=$(md5sum edoctor/ai_doctor.py 2>/dev/null | cut -d' ' -f1)
if [[ "${AI_MD5_GOT}" == "${AI_MD5_EXPECT}" ]]; then
    ok "edoctor/ai_doctor.py  md5 ${AI_MD5_GOT}"
else
    bad "edoctor/ai_doctor.py  md5 ${AI_MD5_GOT:-<缺失>}，期望 ${AI_MD5_EXPECT}"
    VFAIL=1
fi
echo "VERSION=$([[ $VFAIL -eq 0 ]] && echo PASS || echo FAIL)" >> "${VERDICT}"

if [[ $VFAIL -ne 0 ]]; then
    echo
    bad "版本不对，后续结果不能作为封版证据。请先确认解压到的是新包（见 docs/VM_VERIFY_RUNBOOK.md 第 2 步）。"
    exit 2
fi

# ------------------------------------------------------------------ 2. 依赖自检
say "2/5 Python 依赖"
if python3 -c "import fastapi, uvicorn, rich" >/dev/null 2>&1; then
    ok "fastapi / uvicorn / rich 可导入"
    DEP=1
else
    warn "缺 fastapi/uvicorn/rich —— 不影响 7 靶场诊断，但后面 Web 截图与 RPM 验收会受影响"
    echo "     补装：sudo pip3 install fastapi uvicorn rich openai -i https://pypi.tuna.tsinghua.edu.cn/simple"
    DEP=0
fi
if python3 -c "import bcc" >/dev/null 2>&1 || python3 -c "import bpfcc" >/dev/null 2>&1; then
    ok "BCC Python 绑定可导入"
else
    warn "找不到 bcc/bpfcc 模块 —— 7 靶场会退化为 FALLBACK_TRACE"
    echo "     修复：sudo dnf install -y kernel-devel-\$(uname -r) bcc python3-bpfcc"
fi
echo "DEPS=${DEP}" >> "${VERDICT}"

# ------------------------------------------------------------------ 3. 复位靶场
say "3/5 复位靶场现场"
if bash chaos_lab/reset_lab.sh >/tmp/reset_lab.log 2>&1; then
    ok "reset_lab.sh 完成（日志 /tmp/reset_lab.log）"
else
    warn "reset_lab.sh 返回非 0，末尾 5 行："
    tail -5 /tmp/reset_lab.log | sed 's/^/     /'
fi

# ------------------------------------------------------------------ 4. 跑 7 靶场
say "4/5 7 靶场诊断（约 2~4 分钟，请勿中断）"
bash chaos_lab/verify_all_cases.sh 2>&1 | tee "${LOG}"
VERIFY_RC=${PIPESTATUS[0]}
sed -i 's/\x1b\[[0-9;]*m//g' "${LOG}" 2>/dev/null || true

# ------------------------------------------------------------------ 5. 四条判定
say "5/5 判定"
python3 - "${VERDICT}" <<'PY'
import json, os, sys

base = "/tmp/edoctor_verify"
exp_exit = {1: 1, 2: 1, 3: 1, 4: 1, 5: 1, 6: 1, 7: -11}
exp_act = {1: "SYMLINK_LIB", 2: "WRITE_CONF", 3: "CHMOD_FIX",
           4: "KILL_PORT_PID", 5: "START_MOCK_SERVICE", 6: "NONE", 7: "NONE"}

rows, problems = [], []
for i in range(1, 8):
    p = os.path.join(base, "case_%d.json" % i)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        rows.append((i, "无输出", "-", "-", "-"))
        problems.append("Case %d 没有产生 JSON" % i)
        continue
    try:
        d = json.load(open(p, encoding="utf-8"))
    except Exception as e:
        rows.append((i, "解析失败", "-", "-", "-"))
        problems.append("Case %d JSON 解析失败: %s" % (i, e))
        continue
    t = d.get("initial_trace") or {}
    a = d.get("ai_diagnosis") or {}
    acts = a.get("repair_actions") or []
    first = str(acts[0].get("action_type")) if acts else "NONE"
    ec = t.get("exit_code")
    mode = str(t.get("ebpf_mode") or "-")
    nev = len(t.get("kernel_events") or [])
    rows.append((i, ec, mode, nev, first))
    if str(ec) != str(exp_exit[i]):
        problems.append("Case %d 退出码 %s，期望 %s" % (i, ec, exp_exit[i]))
    if first != exp_act[i]:
        problems.append("Case %d 动作 %s，期望 %s" % (i, first, exp_act[i]))

print("  CASE  EXIT   EBPF_MODE          EVENTS  ACTION")
for i, ec, mode, nev, act in rows:
    m = "BCC_KERNEL_EBPF" if mode.startswith("BCC_KERNEL_EBPF") else mode[:17]
    print("  %-4s  %-5s  %-17s  %-6s  %s" % (i, ec, m, nev, act))

c1 = len(problems) == 0
c2 = all(str(r[2]).startswith("BCC_KERNEL_EBPF") for r in rows) and len(rows) == 7
c3 = any(r[0] == 3 and r[4] == "CHMOD_FIX" for r in rows)
c4 = any(r[0] == 7 and str(r[1]) == "-11" for r in rows)

print()
print("  判定 1  7 靶场全对（退出码+首个动作）: %s" % ("PASS" if c1 else "FAIL"))
print("  判定 2  EBPF_MODE 全为 BCC_KERNEL_EBPF: %s" % ("PASS" if c2 else "FAIL"))
print("  判定 3  Case 3 动作为 CHMOD_FIX      : %s" % ("PASS" if c3 else "FAIL"))
print("  判定 4  Case 7 退出码为 -11          : %s" % ("PASS" if c4 else "FAIL"))
if problems:
    print()
    print("  问题明细：")
    for x in problems:
        print("    - " + x)

with open(sys.argv[1], "a", encoding="utf-8") as f:
    f.write("C1_ALL_CASES=%s\n" % ("PASS" if c1 else "FAIL"))
    f.write("C2_EBPF_ALL_BCC=%s\n" % ("PASS" if c2 else "FAIL"))
    f.write("C3_CASE3_CHMOD=%s\n" % ("PASS" if c3 else "FAIL"))
    f.write("C4_CASE7_SIGSEGV=%s\n" % ("PASS" if c4 else "FAIL"))
    f.write("OVERALL=%s\n" % ("PASS" if (c1 and c2 and c3 and c4) else "FAIL"))
sys.exit(0 if (c1 and c2 and c3 and c4) else 1)
PY
PYRC=$?

echo
if [[ $PYRC -eq 0 ]]; then
    echo "${GREEN}✅ 四条判定全过：可作为封版证据${NC}"
else
    echo "${RED}❌ 有条目不合格（原始输出见 ${LOG}）${NC}"
fi
if [[ $VERIFY_RC -ne 0 ]]; then
    echo "${YELLOW}   注：verify_all_cases.sh 自身返回 ${VERIFY_RC}${NC}"
fi
echo
echo "证据文件："
echo "  ${LOG}                    ← 贴回对话请给最后 15 行"
echo "  ${VERDICT}          ← 四条判定的机器结论"
echo "  /tmp/edoctor_verify/case_*.json   ← 单个 Case 完整诊断"
echo
echo "下一步：sudo dnf install -y rpm-build rpmdevtools && bash packaging/build_rpm.sh"
exit $PYRC

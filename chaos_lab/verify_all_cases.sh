#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor - 7 个故障靶场一键批量验收 (verify_all_cases)
#
# 逐个跑 Case 1~7，核对「退出码 / eBPF 模式 / 捕获事件数 / AI 首个修复动作」，
# 输出一张对齐的对照表；失败行会附带根因摘要与 RAG 命中项，便于定位。
#
# 用法：sudo bash chaos_lab/verify_all_cases.sh
# 日志：/tmp/edoctor_verify/case_<N>.json 与 case_<N>.err
# ==============================================================================
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; NC=$'\033[0m'
LOG_DIR="/tmp/edoctor_verify"

if [[ ${EUID} -ne 0 ]]; then
    echo "${RED}eBPF 追踪需要 root，请用：sudo bash $0${NC}"
    exit 1
fi

declare -A EXPECT_EXIT=( [1]=1 [2]=1 [3]=1 [4]=1 [5]=1 [6]=1 [7]=-11 )
declare -A EXPECT_ACTION=(
  [1]=SYMLINK_LIB [2]=WRITE_CONF [3]=CHMOD_FIX [4]=KILL_PORT_PID
  [5]=START_MOCK_SERVICE [6]=NONE [7]=NONE
)

mkdir -p "$LOG_DIR"
FAIL=0
BCC_OK=0
DETAIL=""

echo "============================================================"
echo "🧪 EulerDoctor 靶场批量验收 (Case 1~7)"
echo "   项目根目录: $(pwd)"
echo "   日志目录  : ${LOG_DIR}"
echo "============================================================"

# 表头用纯 ASCII，避免中文字符宽度把列挤歪
printf "%-5s %-6s %-17s %-7s %-20s %s\n" "CASE" "EXIT" "EBPF_MODE" "EVENTS" "ACTION" "RESULT"
echo "--------------------------------------------------------------------------"

for i in 1 2 3 4 5 6 7; do
    json_file="${LOG_DIR}/case_${i}.json"
    err_file="${LOG_DIR}/case_${i}.err"
    python3 -m edoctor.ai_doctor --case "$i" --json > "$json_file" 2> "$err_file"

    if [[ ! -s "$json_file" ]]; then
        printf "%-5s %-6s %-17s %-7s %-20s " "$i" "N/A" "-" "-" "-"
        printf "${RED}%s${NC}\n" "运行失败(无输出)"
        DETAIL+="  Case $i 无输出，stderr 末尾：\n$(tail -4 "$err_file" | sed 's/^/      /')\n"
        FAIL=$((FAIL+1))
        continue
    fi

    parsed="$(python3 - "$json_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as e:
    print("\x1f".join(["ERR", "parse", "0", "ERR", "-", str(e)[:60]])); raise SystemExit
t = d.get("initial_trace") or {}
a = d.get("ai_diagnosis") or {}
acts = a.get("repair_actions") or []
first = str(acts[0].get("action_type")) if acts else "NONE"
evs = t.get("kernel_events") or []
rag = ",".join(str(x.get("id")) for x in (d.get("openeuler_probe") or {}).get("rag_matches") or []) or "-"
root = " ".join(str(a.get("root_cause") or "").split())[:90]
print("\x1f".join([str(t.get("exit_code")), str(t.get("ebpf_mode") or ""),
                   str(len(evs)), first, rag, root]))
PY
)"

    IFS=$'\x1f' read -r exit_code mode nev first_act rag_ids root_cause <<< "$parsed"

    if [[ "$exit_code" == "ERR" ]]; then
        printf "%-5s %-6s %-17s %-7s %-20s " "$i" "ERR" "-" "-" "-"
        printf "${RED}%s${NC}\n" "JSON 解析失败"
        FAIL=$((FAIL+1)); continue
    fi

    verdict=""; color="$GREEN"; reason=""
    if [[ "$exit_code" != "${EXPECT_EXIT[$i]}" ]]; then
        verdict="FAIL"; color="$RED"
        reason="退出码应为 ${EXPECT_EXIT[$i]}，实际 ${exit_code}"
        FAIL=$((FAIL+1))
    elif [[ "$first_act" != "${EXPECT_ACTION[$i]}" ]]; then
        verdict="FAIL"; color="$RED"
        reason="动作应为 ${EXPECT_ACTION[$i]}，实际 ${first_act}；RAG 命中 ${rag_ids}"
        FAIL=$((FAIL+1))
    elif [[ "$mode" != BCC_KERNEL_EBPF* ]]; then
        verdict="WARN"; color="$YELLOW"
        reason="未挂上 BCC，走降级通道：${mode:0:60}"
    elif [[ "$nev" -lt 1 ]]; then
        verdict="WARN"; color="$YELLOW"
        reason="未捕获到内核事件"
    else
        verdict="OK"
        BCC_OK=$((BCC_OK+1))
    fi

    [[ "$mode" == BCC_KERNEL_EBPF* ]] && mode_show="BCC_KERNEL_EBPF" || mode_show="${mode:0:17}"

    printf "%-5s %-6s %-17s %-7s %-20s " "$i" "$exit_code" "$mode_show" "$nev" "$first_act"
    printf "${color}%s${NC}\n" "$verdict"

    if [[ -n "$reason" ]]; then
        DETAIL+="  Case $i: ${reason}\n        根因: ${root_cause}\n"
    fi
done

echo "--------------------------------------------------------------------------"
echo "预期：1~6 退出码 1，7 退出码 -11（SIGSEGV 被信号杀死）"
echo "      1=SYMLINK_LIB 2=WRITE_CONF 3=CHMOD_FIX 4=KILL_PORT_PID 5=START_MOCK_SERVICE 6/7=NONE"
echo "============================================================"

if [[ -n "$DETAIL" ]]; then
    echo "问题明细："
    printf "%b" "$DETAIL"
    echo "============================================================"
fi

if [[ $FAIL -eq 0 ]]; then
    if [[ $BCC_OK -eq 7 ]]; then
        echo "${GREEN}✅ 全部 7 个靶场通过，且 eBPF 内核态追踪真实生效${NC}"
    else
        echo "${YELLOW}⚠️  退出码与动作全部正确，但有 $((7-BCC_OK)) 个未挂上 eBPF${NC}"
        echo "${YELLOW}   排查：sudo bash scripts/setup_openeuler.sh 看末尾 BPF 编译自检${NC}"
    fi
    exit 0
else
    echo "${RED}❌ 有 ${FAIL} 个靶场不符合预期${NC}"
    echo "   原始 JSON 已保存到 ${LOG_DIR}/case_<N>.json，可直接查看 kernel_events"
    exit 1
fi

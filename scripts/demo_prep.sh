#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor 演示/截图前的现场准备（openEuler 虚拟机，需 root）
#
# 用法： sudo bash scripts/demo_prep.sh
#
# 做三件事：① 复位靶场并清空历史事务（截图画面干净）
#           ② 打印环境快照（答辩被问"什么环境"直接念）
#           ③ 检查 8000 端口与依赖，并打印拍摄清单
# 注意：本脚本**不启动 Web 服务** —— 必须另开一个终端窗口前台跑 `sudo edoctor-web`，
#       用 `&` 放后台会在作业控制里被收走（2026-12-08 实测）。
# ==============================================================================
set -uo pipefail

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; NC=$'\033[0m'
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ ${EUID} -ne 0 ]]; then
    echo "${RED}需要 root：sudo bash $0${NC}"
    exit 1
fi
cd "${ROOT}" || exit 1

echo "${CYAN}== 1/4 环境快照 ==${NC}"
uname -sr
head -2 /etc/os-release
python3 -V
rpm -q bcc kernel-devel 2>/dev/null || echo "  (bcc / kernel-devel 未装，eBPF 会降级)"
rpm -q euler-doctor 2>/dev/null || echo "  (未安装 euler-doctor RPM，将走源码目录运行)"

echo
echo "${CYAN}== 2/4 复位靶场 ==${NC}"
if bash chaos_lab/reset_lab.sh >/tmp/demo_prep_reset.log 2>&1; then
    echo "  ${GREEN}reset_lab.sh 完成${NC}（日志 /tmp/demo_prep_reset.log）"
else
    echo "  ${YELLOW}reset_lab.sh 返回非 0${NC}，末尾 5 行："
    tail -5 /tmp/demo_prep_reset.log | sed 's/^/     /'
fi

echo
echo "${CYAN}== 3/4 清理历史事务（只影响沙箱快照，不动系统文件）==${NC}"
TX_COUNT=$(ls /tmp/euler_doctor_sandbox/tx_*.json 2>/dev/null | wc -l)
if [[ "${TX_COUNT}" -gt 0 ]]; then
    echo "  发现 ${TX_COUNT} 条历史事务，删除以保持截图画面干净"
    rm -f /tmp/euler_doctor_sandbox/tx_*.json
    echo "  ${GREEN}已清理${NC}"
else
    echo "  ${GREEN}无历史事务${NC}"
fi

echo
echo "${CYAN}== 4/4 端口与依赖检查 ==${NC}"
if ss -lntp 2>/dev/null | grep -q ':8000'; then
    echo "  ${YELLOW}8000 已被占用${NC}（可能是上一次的 edoctor-web 或阶段二的 http.server）："
    ss -lntp | grep ':8000' | sed 's/^/     /'
    echo "     释放：sudo kill -9 <上面显示的 pid>"
else
    echo "  ${GREEN}8000 空闲，可以起 Web${NC}"
fi
python3 -c "import fastapi, uvicorn" >/dev/null 2>&1 \
    && echo "  ${GREEN}fastapi / uvicorn 可导入${NC}" \
    || echo "  ${YELLOW}缺 fastapi/uvicorn，Web 起不来：sudo dnf install -y python3-fastapi python3-uvicorn${NC}"

cat <<'CHECKLIST'

------------------------------------------------------------------
 接下来（另开一个终端窗口，保持前台运行）：
     sudo edoctor-web
 然后按 docs/SCREENSHOT_AND_DEMO_CHECKLIST.md 拍 6 张：
     1 x86_64_01_web_home.png          浏览器首页，7 个 Case 卡片
     2 x86_64_02_case1_diagnose.png    edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes
     3 x86_64_03_tx_time_machine.png   edoctor tx
     4 x86_64_04_benchmark.png         大屏点「运行实时压测」
     5 x86_64_05_case7_none.png        edoctor run "python3 -m chaos_lab.run_chaos_case 7"
     6 x86_64_06_rpm_deploy.png        rpm -q / rpm -ql | head / edoctor --help
 拍完统一存 docs/images/，并在 README「文档导航」引用。
------------------------------------------------------------------
CHECKLIST

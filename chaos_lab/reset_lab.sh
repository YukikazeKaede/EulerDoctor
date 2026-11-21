#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor - 故障靶场一键复位 (reset_lab)
#
# 作用：把靶场恢复成"带故障"的初始状态，便于反复演示 / 连续答辩。
#   Case 1  : 删除沙箱兼容软链 libffi.so.7
#   Case 2  : 删除 /etc/euler_app/server.conf
#   Case 3  : 把 /var/log/euler_app/run.log 权限改回 0000
#   Case 4  : 杀掉霸占 9099 的僵尸进程
#   Case 5  : 停掉 6380 的模拟服务
#   Case 6  : 清除 case6 修复标记
#   全部     : 清理 /tmp/euler_doctor_* 事务快照与标记文件
#
# 用法：sudo bash chaos_lab/reset_lab.sh
# ==============================================================================
set -uo pipefail

SANDBOX="/tmp/euler_doctor_sandbox"
LOG_FILE="/var/log/euler_app/run.log"
CONF="/etc/euler_app/server.conf"

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; NC=$'\033[0m'
info() { echo "  · $*"; }
ok()   { echo "  ${GREEN}✓${NC} $*"; }
warn() { echo "  ${YELLOW}!${NC} $*"; }

if [[ ${EUID} -ne 0 ]]; then
    echo "${RED}请用 root 运行：sudo bash $0${NC}"
    exit 1
fi

echo "============================================================"
echo "🧹 EulerDoctor 靶场复位"
echo "============================================================"

# ---- Case 4 / 5 / 6 的后台进程 ----
echo "▶ 停止靶场残留进程"
for f in /tmp/euler_doctor_zombie_9099.pid /tmp/euler_doctor_mock_6380.pid /tmp/euler_doctor_mock_*.pid; do
    [[ -e "$f" ]] || continue
    pid="$(tr -dc '0-9' < "$f" 2>/dev/null)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
        sleep 0.2
        kill -9 "${pid}" 2>/dev/null || true
        ok "已终止 $(basename "$f") 对应进程 PID ${pid}"
    else
        info "$(basename "$f") 里的进程已不存在"
    fi
    rm -f "$f"
done

# 兜底：用 ss 找 9099/6380 的监听者（防止 pid 文件丢失）
if command -v ss >/dev/null 2>&1; then
    for port in 9099 6380; do
        line="$(ss -tulnp 2>/dev/null | grep ":${port} " || true)"
        [[ -z "$line" ]] && continue
        for pid in $(echo "$line" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
            if [[ "$pid" -gt 1 ]] && [[ "$pid" != "$$" ]]; then
                kill -9 "$pid" 2>/dev/null && ok "清理端口 ${port} 占用进程 PID ${pid}"
            fi
        done
    done
fi

# ---- Case 1：沙箱软链 ----
echo "▶ 复位 Case 1 沙箱动态库"
if [[ -d "${SANDBOX}/lib" ]]; then
    shopt -s nullglob
    links=("${SANDBOX}/lib"/*.so*)
    if [[ ${#links[@]} -gt 0 ]]; then
        for l in "${links[@]}"; do
            [[ -L "$l" ]] && rm -f "$l" && ok "已移除软链 $(basename "$l")"
        done
    else
        info "沙箱 lib 目录无软链，无需处理"
    fi
    shopt -u nullglob
else
    info "沙箱目录尚未创建（首次运行靶场时会自动创建）"
fi

# ---- Case 2：配置文件 ----
echo "▶ 复位 Case 2 配置文件"
if [[ -f "$CONF" ]]; then
    rm -f "$CONF"
    ok "已删除 ${CONF}"
else
    info "${CONF} 不存在，无需处理"
fi
if [[ -d "/etc/euler_app" ]] && [[ -z "$(ls -A /etc/euler_app 2>/dev/null)" ]]; then
    rmdir "/etc/euler_app" 2>/dev/null && info "已删除空目录 /etc/euler_app"
fi

# ---- Case 3：日志文件权限 ----
echo "▶ 复位 Case 3 日志权限"
mkdir -p "$(dirname "$LOG_FILE")"
if [[ ! -f "$LOG_FILE" ]]; then
    echo "init" > "$LOG_FILE"
    info "已重建 ${LOG_FILE}"
fi
chmod 000 "$LOG_FILE" 2>/dev/null && ok "已将 ${LOG_FILE} 权限置为 0000（故障态）"

# ---- 事务标记与快照 ----
echo "▶ 清理事务快照与修复标记"
if [[ -d "$SANDBOX" ]]; then
    count=$(ls -1 "$SANDBOX"/tx_*.json 2>/dev/null | wc -l)
    rm -f "$SANDBOX"/tx_*.json "$SANDBOX"/case*_fixed "$SANDBOX"/rollback_journal.json
    ok "已清理 ${count} 个事务快照与全部 case*_fixed 标记"
else
    info "沙箱目录不存在，跳过"
fi

echo "============================================================"
echo "✅ 靶场已复位，可以直接开始演示"
echo "   Case 1: sudo python3 -m edoctor.ai_doctor --case 1"
echo "   Case 7: sudo python3 -m edoctor.ai_doctor --case 7"
echo "============================================================"

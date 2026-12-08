#!/usr/bin/env bash
# ==============================================================================
# 队友 3 · ARM64 实机演示"一条命令"脚本（用于录制 30~70 秒终端短片）
#
# 设计目标：
#   评委/录制者只需在 macOS 终端里执行本脚本一次，画面依次出现
#     aarch64 → openEuler 版本 → BCC 可用 → 7 靶场 7/7 全绿
#   全程不剪辑、不切屏，"aarch64" 与 "7/7" 出现在同一段连续画面里。
#
# 前置条件（均为本机既有环境，无需额外安装）：
#   1. ~/EulerDoctor-VM/disk.qcow2 对应的 QEMU 虚拟机已在运行（start_vm.sh）
#   2. ~/EulerDoctor-VM/id_ed25519 存在且 SSH 端口转发为 127.0.0.1:2222
#   3. 虚拟机内 ~/EulerDoctor 为最新代码（可在脚本末尾用 --sync 触发同步）
#
# 用法：
#   bash docs/tools/arm64_demo_oneliner.sh
#   bash docs/tools/arm64_demo_oneliner.sh --no-pause   # 录屏用，末尾不停留
#
# 注意：脚本只读取虚拟机状态，除靶场复位外不修改系统文件。
# ==============================================================================
set -uo pipefail

VM_DIR="${HOME}/EulerDoctor-VM"
KEY="${VM_DIR}/id_ed25519"
SSH_PORT=2222
SSH_HOST="student@127.0.0.1"
PAUSE_SEC=8

for arg in "$@"; do
    case "$arg" in
        --no-pause) PAUSE_SEC=2 ;;
    esac
done

if [[ ! -f "$KEY" ]]; then
    echo "找不到 SSH 私钥：$KEY" >&2
    echo "请先执行 ~/EulerDoctor-VM/start_vm.sh 启动虚拟机。" >&2
    exit 1
fi

chmod 600 "$KEY" 2>/dev/null || true

SSH_OPTS=(-i "$KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10
          -o LogLevel=ERROR)

# ---- 连通性预检：虚拟机没起来时直接说清楚，不要录一半黑屏 ----
if ! ssh "${SSH_OPTS[@]}" "$SSH_HOST" true 2>/dev/null; then
    echo "SSH 连不上 ${SSH_HOST}:${SSH_PORT}" >&2
    echo "排查顺序：pgrep -f qemu-system → ~/EulerDoctor-VM/start_vm.sh → 看 console.sock" >&2
    exit 1
fi

clear
cat <<'BANNER'

  ============================================================
   EulerDoctor (欧拉急诊室) · ARM64 实机验证
   2026 全国大学生计算机系统能力大赛 · 操作系统设计赛
  ============================================================

  Host : Apple M4 / QEMU + HVF / openEuler 24.03 LTS-SP4 (aarch64)

BANNER
sleep 2

# ---- 一次 SSH 会话内跑完全部步骤，保证画面连续 ----
exec ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s <<REMOTE
set -uo pipefail
cd ~/EulerDoctor || { echo "虚拟机内找不到 ~/EulerDoctor"; exit 1; }

echo "┌─ [1/4] 架构确认 ─────────────────────────────────────────"
printf '  \$ uname -m\n  '
uname -m
printf '  \$ cat /etc/openEuler-release\n  '
cat /etc/openEuler-release
echo "└──────────────────────────────────────────────────────────"
echo
sleep 2

echo "┌─ [2/4] eBPF 运行时 ──────────────────────────────────────"
printf '  \$ python3 -c "import bpfcc; print(bpfcc.__name__, \"OK\")"\n  '
python3 -c 'import bpfcc; print("bpfcc", "OK")'
echo "└──────────────────────────────────────────────────────────"
echo
sleep 2

echo "┌─ [3/4] 故障靶场复位 ─────────────────────────────────────"
sudo bash chaos_lab/reset_lab.sh 2>&1 | tail -6
echo "└──────────────────────────────────────────────────────────"
echo
sleep 1

echo "┌─ [4/4] 7 个靶场批量验收 ─────────────────────────────────"
sudo bash chaos_lab/verify_all_cases.sh
echo "└──────────────────────────────────────────────────────────"
echo
sleep ${PAUSE_SEC}
echo "[演示结束] 架构：\$(uname -m) · 7 靶场结果见上表"
REMOTE

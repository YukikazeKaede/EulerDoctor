#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor（欧拉急诊室）- 一键自动启动程序
# 用法：bash start.sh [选项]
#       ./start.sh --bg              # 后台运行
#       ./start.sh --status          # 查看运行状态
#       ./start.sh --stop            # 停止服务
#       ./start.sh --enable-autostart# 注册开机自启
# ==============================================================================
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[错误] 当前系统未检测到 python3，请先执行: sudo dnf install -y python3" >&2
    exit 1
fi

NEED_ROOT=1
if [ "$#" -gt 0 ]; then
    for arg in "$@"; do
        case "$arg" in
            -h|--help)
                NEED_ROOT=0
                break
                ;;
        esac
    done
    if [ "$#" -eq 1 ] && [ "${1:-}" = "--status" ]; then
        NEED_ROOT=0
    fi
fi

if [ "$NEED_ROOT" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    echo "[EulerDoctor] 启动需要管理员权限（用于挂载 eBPF 探针与自动配置端口），请输入当前用户密码："
    if command -v sudo >/dev/null 2>&1; then
        exec sudo env \
            "EULER_DOCTOR_HOST=${EULER_DOCTOR_HOST:-}" \
            "EULER_DOCTOR_PORT=${EULER_DOCTOR_PORT:-}" \
            "DEEPSEEK_API_KEY=${DEEPSEEK_API_KEY:-}" \
            "ED_ORIG_USER=${USER:-}" \
            "ED_DISPLAY=${DISPLAY:-}" \
            "ED_WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-}" \
            "ED_XAUTH=${XAUTHORITY:-}" \
            "ED_XDG_RUNTIME=${XDG_RUNTIME_DIR:-}" \
            python3 "$ROOT/scripts/auto_start.py" "$@"
    else
        echo "[错误] 未找到 sudo 命令，请先切换到 root 用户（su -）后再运行 bash start.sh" >&2
        exit 1
    fi
fi

exec python3 "$ROOT/scripts/auto_start.py" "$@"

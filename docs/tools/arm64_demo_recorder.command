#!/bin/bash
# ==============================================================================
# ARM64 实证短片 · 录制用包装脚本
#
# 用途：本文件本身不产生画面内容，只负责"把终端调整成适合录制的外观"：
#   1) 把终端窗口撑到接近整个屏幕，避免录到桌面与其他窗口内容
#   2) 先停留 10 秒，留出操作者启动录屏的窗口期，让视频从完整 banner 开始
#   3) 调用一条命令演示脚本，跑完后打印退出码并停留数秒，便于收尾
#
# 与 arm64_demo_oneliner.sh 的分工：
#   arm64_demo_oneliner.sh  —— 演示内容（架构/版本/eBPF/复位/7 靶场）
#   本脚本                  —— 录制外观（窗口尺寸、等待期、退出码收尾）
#
# 用法（macOS 终端，虚拟机需已在运行）：
#   bash docs/tools/arm64_demo_recorder.command
# 然后另开一个终端窗口执行录屏（或提前开始录制），建议：
#   screencapture -x -v -V 95 ~/Desktop/arm64_raw.mov
# 录完后转 mp4：
#   avconvert --preset PresetHighestQuality --source ~/Desktop/arm64_raw.mov \
#             --output docs/presentation/video/arm64_evidence.mp4 --replace
# ==============================================================================

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"

# xterm 控制序列：请求 75 行 × 245 列，让窗口铺满整屏
printf '\033[8;75;245t'
sleep 1

clear
echo
echo "  EulerDoctor (欧拉急诊室) · ARM64 实机验证"
echo "  演示即将开始，请稍候 ..."
echo

# 留出录制启动窗口期：这段画面是无害的等待提示
sleep 10

cd "${ROOT}" || { echo "找不到项目根目录：${ROOT}"; sleep 10; exit 1; }

bash "${ROOT}/docs/tools/arm64_demo_oneliner.sh"
rc=$?

echo
echo "================================================================"
echo "  演示退出码：${rc}   （0 = 全部通过）"
echo "  结束时间：$(date '+%H:%M:%S')"
echo "================================================================"
sleep 8

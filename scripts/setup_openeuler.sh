#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor（欧拉急诊室）- openEuler 24.03 LTS 一键环境配置与三段自检脚本
# 适用架构：x86_64 & AArch64 (ARM64)
# 用法：cd /root/EulerDoctor && sudo bash scripts/setup_openeuler.sh
# ==============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}" || exit 1

if [[ ${EUID} -ne 0 ]]; then
    echo "⚠️  请使用 root 或 sudo 运行：sudo bash scripts/setup_openeuler.sh"
    exit 1
fi

KVER="$(uname -r)"
ARCH="$(uname -m)"

echo "======================================================================"
echo "🩺 EulerDoctor openEuler 环境安装与自检"
echo "======================================================================"

echo "[1/4] 系统架构与内核版本检测"
echo "  - 硬件架构: ${ARCH}"
echo "  - 内核版本: ${KVER}"
if [[ -f /etc/openEuler-release ]]; then
    echo "  - 发行版本: $(cat /etc/openEuler-release)"
elif [[ -f /etc/os-release ]]; then
    grep PRETTY_NAME /etc/os-release || true
fi

echo ""
echo "[2/4] 安装内核头文件、BCC/eBPF 工具链与 minimal 镜像基础工具"
dnf makecache --timer >/dev/null 2>&1 || true

# 优先精确匹配当前运行内核版本，避免小版本错位导致 BCC 编译失败
if ! dnf install -y "kernel-devel-${KVER}" "kernel-headers-${KVER}" >/dev/null 2>&1; then
    echo "  ⚠️ 仓库未命中精确版本 kernel-devel-${KVER}，回退安装默认 kernel-devel / kernel-headers..."
    dnf install -y kernel-devel kernel-headers || true
fi

# 补全 minimal qcow2/ISO 镜像常缺失的基础命令（tar/gzip/free/df/ip/lsof/find/which）与 BCC 工具链
dnf install -y \
    tar gzip procps-ng util-linux coreutils iproute lsof findutils which \
    bcc bcc-tools strace python3-pip git || true

# openEuler 24.03 中 Python BCC 包名通常为 python3-bpfcc，部分源为 python3-bcc
if ! dnf install -y python3-bpfcc >/dev/null 2>&1; then
    dnf install -y python3-bcc || true
fi

echo ""
echo "[3/4] 安装 Python 运行时依赖（含 20s 超时控制与清华 PyPI 镜像自动回退）"
install_py_deps() {
    local pkg_args=()
    if [[ -f "${PROJECT_ROOT}/requirements.txt" ]]; then
        pkg_args=(-r "${PROJECT_ROOT}/requirements.txt")
    else
        pkg_args=(fastapi uvicorn pydantic openai rich)
    fi

    local common_flags=(--no-input --default-timeout=20 --retries 2)
    local tsinghua_url="https://pypi.tuna.tsinghua.edu.cn/simple"

    echo "  - 尝试从默认源安装 Python 依赖..."
    if python3 -m pip install "${common_flags[@]}" "${pkg_args[@]}" >/dev/null 2>&1 \
        || python3 -m pip install --break-system-packages "${common_flags[@]}" "${pkg_args[@]}" >/dev/null 2>&1; then
        echo "  ✅ 默认源 Python 依赖安装成功"
        return 0
    fi

    echo "  ⚠️ 默认 PyPI 源连接超时或不可达，自动切换清华源 (${tsinghua_url})..."
    if python3 -m pip install -i "${tsinghua_url}" --trusted-host pypi.tuna.tsinghua.edu.cn "${common_flags[@]}" "${pkg_args[@]}" \
        || python3 -m pip install --break-system-packages -i "${tsinghua_url}" --trusted-host pypi.tuna.tsinghua.edu.cn "${common_flags[@]}" "${pkg_args[@]}"; then
        echo "  ✅ 清华 PyPI 镜像源 Python 依赖安装成功"
        return 0
    fi

    echo "  ❌ Python 依赖安装失败，请检查网络或手动执行: pip3 install -i ${tsinghua_url} -r requirements.txt"
    return 1
}

install_py_deps || exit 1

echo ""
echo "[4/4] 三段环境自检（BCC 模块 / 内核头文件 / BPF 空探针与核心模块导入）"
python3 - <<'PY'
import glob
import os
import sys

print("  (1) 检查 BCC / bpfcc Python 模块导入...")
BPF = None
mod_used = ""
for mod_name in ("bcc", "bpfcc"):
    try:
        mod = __import__(mod_name, fromlist=["BPF"])
        BPF = getattr(mod, "BPF")
        mod_used = mod_name
        break
    except ImportError:
        pass

if BPF is None:
    print("  ❌ 无法导入 bcc 或 bpfcc，请检查 python3-bpfcc / python3-bcc 安装")
    sys.exit(1)
print(f"  ✅ 成功导入 {mod_used}.BPF")

print("  (2) 检查内核头文件构建目录...")
kver = os.uname().release
build_dir = f"/lib/modules/{kver}/build"
if os.path.exists(build_dir):
    print(f"  ✅ 内核头文件就绪: {build_dir} -> {os.path.realpath(build_dir)}")
else:
    cands = sorted(glob.glob("/usr/src/kernels/*"), reverse=True)
    print(f"  ⚠️ {build_dir} 缺失，已检测到 /usr/src/kernels 候选: {cands}")
    print("     提示: ebpf_tracer.py 运行时会自动通过 _ensure_kernel_headers() 尝试兜底挂载")

print("  (3) 编译最小化 BPF Tracepoint 探针并校验 EulerDoctor 全模块导入...")
try:
    b = BPF(text="TRACEPOINT_PROBE(syscalls, sys_enter_getpid) { return 0; }")
    b.cleanup()
    print("  ✅ 最小化 BPF 探针编译与加载成功")
except Exception as exc:
    print(f"  ❌ BPF 探针编译失败: {exc}")
    sys.exit(1)

modules = [
    "edoctor.ebpf_tracer",
    "edoctor.healer_sandbox",
    "edoctor.openeuler_probe",
    "edoctor.ai_doctor",
    "edoctor.web_server",
    "edoctor.cli",
    "chaos_lab.run_chaos_case",
]
for m in modules:
    __import__(m)
print(f"  ✅ 全部 {len(modules)} 个核心模块导入通过")
PY

echo ""
echo "======================================================================"
echo "✅ openEuler 环境配置与自检完成！"
echo "   下一步建议："
echo "   1. 运行队长模块专项自测: sudo python3 -m tests.test_leader_modules"
echo "   2. 运行 7 靶场批量验收:   sudo bash chaos_lab/verify_all_cases.sh"
echo "   3. 启动 Web 可视化大屏:   sudo python3 -m edoctor.web_server"
echo "======================================================================"

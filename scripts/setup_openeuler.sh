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
    echo "[WARN] 请使用 root 或 sudo 运行：sudo bash scripts/setup_openeuler.sh"
    exit 1
fi

KVER="$(uname -r)"
ARCH="$(uname -m)"

# 避免 VMware/校园网环境中 IPv6 悬挂、debuginfo/source 拖慢或慢速镜像卡死，实时输出 dnf 进度
DNF_OPTS=(
    -y
    --disablerepo=*debuginfo*,*source*
    --setopt=timeout=15
    --setopt=retries=2
    --setopt=ip_resolve=4
    --setopt=minrate=4096
    --setopt=metadata_expire=never
    --setopt=optional_metadata_types=
)

_clear_dnf_locks() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop packagekit dnf-makecache.service >/dev/null 2>&1 || true
    fi
    local lock_file raw_pid cmdline
    for lock_file in /var/cache/dnf/metadata_lock.pid /var/run/dnf.pid /run/dnf.pid; do
        [[ -f "${lock_file}" ]] || continue
        raw_pid="$(tr -d '[:space:]' < "${lock_file}" 2>/dev/null || true)"
        [[ "${raw_pid}" =~ ^[0-9]+$ ]] || continue
        if [[ "${raw_pid}" -gt 1 && "${raw_pid}" -ne $$ && -r "/proc/${raw_pid}/cmdline" ]]; then
            cmdline="$(tr '\0' ' ' < "/proc/${raw_pid}/cmdline" 2>/dev/null || true)"
            if [[ "${cmdline}" == *makecache* ]]; then
                echo "[INFO] 清理卡在后台元数据同步的残留进程 (PID ${raw_pid})..."
                kill "${raw_pid}" 2>/dev/null || true
                sleep 0.5
                kill -9 "${raw_pid}" 2>/dev/null || true
            fi
        fi
    done
}

_detect_fast_mirror() {
    command -v curl >/dev/null 2>&1 || return 0
    local repo_ver=""
    local rf
    for rf in /etc/yum.repos.d/*.repo; do
        [[ -f "${rf}" ]] || continue
        repo_ver="$(grep -Eo 'openEuler-[0-9.]+-LTS(-SP[0-9]+)?' "${rf}" 2>/dev/null | head -n 1 || true)"
        [[ -n "${repo_ver}" ]] && break
    done
    [[ -n "${repo_ver}" ]] || return 0

    if curl -fsI --connect-timeout 2 --max-time 3 "https://repo.openeuler.org/${repo_ver}/OS/${ARCH}/repodata/repomd.xml" >/dev/null 2>&1; then
        return 0
    fi

    local cand mirror_base=""
    for cand in \
        "https://mirrors.aliyun.com/openeuler" \
        "https://mirrors.huaweicloud.com/openeuler" \
        "https://mirrors.tuna.tsinghua.edu.cn/openeuler" \
        "https://mirrors.ustc.edu.cn/openeuler" \
        "https://mirrors.nju.edu.cn/openeuler"; do
        if curl -fsI --connect-timeout 2 --max-time 3 "${cand}/${repo_ver}/OS/${ARCH}/repodata/repomd.xml" >/dev/null 2>&1; then
            mirror_base="${cand}"
            break
        fi
    done
    if [[ -n "${mirror_base}" ]]; then
        echo "[INFO] 官方源响应缓慢，自动切换国内高速镜像: ${mirror_base}"
        DNF_OPTS+=(
            --setopt=OS.metalink=
            "--setopt=OS.baseurl=${mirror_base}/${repo_ver}/OS/${ARCH}/"
            --setopt=everything.metalink=
            "--setopt=everything.baseurl=${mirror_base}/${repo_ver}/everything/${ARCH}/"
            --setopt=update.metalink=
            "--setopt=update.baseurl=${mirror_base}/${repo_ver}/update/${ARCH}/"
            --setopt=EPOL.metalink=
            "--setopt=EPOL.baseurl=${mirror_base}/${repo_ver}/EPOL/main/${ARCH}/"
        )
    fi
}

has_py_bcc() {
    python3 -c "import bcc" >/dev/null 2>&1 || python3 -c "import bpfcc" >/dev/null 2>&1
}

echo "======================================================================"
echo "[EulerDoctor] openEuler 环境安装与自检"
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
echo "  (首次在全新系统上运行 dnf 需同步仓库元数据并下载 kernel-devel/bcc，通常耗时 1~3 分钟，以下实时显示进度)"
_clear_dnf_locks
_detect_fast_mirror

# 2.1 优先精确匹配当前运行内核版本，避免小版本错位导致 BCC 编译失败
if [[ -d "/lib/modules/${KVER}/build/include" ]]; then
    echo "  [OK] 已检测到匹配当前内核的头文件目录: /lib/modules/${KVER}/build"
else
    echo "  - [2.1] 安装精确匹配的内核头文件 kernel-devel-${KVER}..."
    if ! dnf install "${DNF_OPTS[@]}" "kernel-devel-${KVER}"; then
        echo "  [WARN] 仓库未命中精确版本 kernel-devel-${KVER}，回退安装默认 kernel-devel..."
        dnf install "${DNF_OPTS[@]}" kernel-devel || true
    fi
fi

# 2.2 补全 minimal qcow2/ISO 镜像常缺失的基础命令（tar/gzip/free/df/ip/lsof/find/which）与 BCC 工具链
BASE_PKGS=(
    kernel-headers
    tar gzip procps-ng util-linux coreutils iproute lsof findutils which
    bcc bcc-tools strace python3-pip git
)
if ! has_py_bcc; then
    BASE_PKGS+=(python3-bpfcc)
fi

MISSING_PKGS=()
for pkg in "${BASE_PKGS[@]}"; do
    if ! rpm -q "${pkg}" >/dev/null 2>&1; then
        MISSING_PKGS+=("${pkg}")
    fi
done

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    echo "  - [2.2] 安装缺失的系统工具与 BCC 依赖 (${#MISSING_PKGS[@]} 个): ${MISSING_PKGS[*]}"
    dnf install "${DNF_OPTS[@]}" --setopt=strict=0 "${MISSING_PKGS[@]}" || true
else
    echo "  [OK] 基础系统工具与 BCC 组件已全部就绪"
fi

# 2.3 openEuler 24.03 中 Python BCC 包名通常为 python3-bpfcc，部分源为 python3-bcc
if has_py_bcc; then
    echo "  [OK] Python BCC 绑定模块已就绪"
else
    echo "  - [2.3] 回退尝试安装 python3-bcc..."
    dnf install "${DNF_OPTS[@]}" python3-bcc || true
fi

echo ""
echo "[3/4] 安装 Python 运行时依赖（优先清华 PyPI 镜像，含 15s 超时与官方源自动回退）"
install_py_deps() {
    if python3 -c "import fastapi, uvicorn, pydantic, rich, openai" >/dev/null 2>&1; then
        echo "  [OK] Python 运行时依赖 (fastapi/uvicorn/pydantic/rich/openai) 已全部就绪"
        return 0
    fi

    if ! python3 -m pip --version >/dev/null 2>&1; then
        echo "  [ERR] 未检测到 python3-pip，请先确保 dnf 可正常安装 python3-pip"
        return 1
    fi

    local pkg_args=()
    if [[ -f "${PROJECT_ROOT}/requirements.txt" ]]; then
        pkg_args=(-r "${PROJECT_ROOT}/requirements.txt")
    else
        pkg_args=(fastapi uvicorn pydantic openai rich)
    fi

    local common_flags=(--no-input --default-timeout=15 --retries 2)
    local pip_help=""
    pip_help="$(python3 -m pip install --help 2>/dev/null || true)"
    if [[ "${pip_help}" == *"--break-system-packages"* ]]; then
        common_flags+=(--break-system-packages)
    fi

    local tsinghua_url="https://pypi.tuna.tsinghua.edu.cn/simple"
    local aliyun_url="https://mirrors.aliyun.com/pypi/simple"

    if [[ -n "${PIP_INDEX_URL:-}" ]]; then
        echo "  - 检测到自定义 PIP_INDEX_URL=${PIP_INDEX_URL}，优先使用该源安装..."
        if python3 -m pip install "${common_flags[@]}" "${pkg_args[@]}"; then
            echo "  [OK] 自定义 PyPI 源 Python 依赖安装成功"
            return 0
        fi
    fi

    echo "  - 优先从清华 PyPI 镜像源安装 Python 依赖 (${tsinghua_url})..."
    if python3 -m pip install -i "${tsinghua_url}" --trusted-host pypi.tuna.tsinghua.edu.cn "${common_flags[@]}" "${pkg_args[@]}"; then
        echo "  [OK] 清华 PyPI 镜像源 Python 依赖安装成功"
        return 0
    fi

    echo "  [WARN] 清华 PyPI 镜像源不可达，切换阿里云 PyPI 镜像源 (${aliyun_url})..."
    if python3 -m pip install -i "${aliyun_url}" --trusted-host mirrors.aliyun.com "${common_flags[@]}" "${pkg_args[@]}"; then
        echo "  [OK] 阿里云 PyPI 镜像源 Python 依赖安装成功"
        return 0
    fi

    echo "  [WARN] 国内 PyPI 镜像均不可达，自动回退官方默认源..."
    if python3 -m pip install "${common_flags[@]}" "${pkg_args[@]}"; then
        echo "  [OK] 默认 PyPI 源 Python 依赖安装成功"
        return 0
    fi

    echo "  [ERR] Python 依赖安装失败，请检查网络或手动执行: pip3 install -i ${tsinghua_url} -r requirements.txt"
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
    print("  [ERR] 无法导入 bcc 或 bpfcc，请检查 python3-bpfcc / python3-bcc 安装")
    sys.exit(1)
print(f"  [OK] 成功导入 {mod_used}.BPF")

print("  (2) 检查内核头文件构建目录...")
try:
    from edoctor.ebpf_tracer import _ensure_kernel_headers

    _ensure_kernel_headers()
except Exception:
    pass

kver = os.uname().release
build_dir = f"/lib/modules/{kver}/build"
if os.path.exists(build_dir):
    print(f"  [OK] 内核头文件就绪: {build_dir} -> {os.path.realpath(build_dir)}")
else:
    cands = sorted(glob.glob("/usr/src/kernels/*"), reverse=True)
    print(f"  [WARN] {build_dir} 缺失，已检测到 /usr/src/kernels 候选: {cands}")
    print("     提示: ebpf_tracer.py 运行时会自动通过 _ensure_kernel_headers() 尝试兜底挂载")

print("  (3) 编译最小化 BPF Tracepoint 探针并校验 EulerDoctor 全模块导入...")
try:
    b = BPF(text="TRACEPOINT_PROBE(syscalls, sys_enter_getpid) { return 0; }")
    b.cleanup()
    print("  [OK] 最小化 BPF 探针编译与加载成功")
except Exception as exc:
    print(f"  [ERR] BPF 探针编译失败: {exc}")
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
print(f"  [OK] 全部 {len(modules)} 个核心模块导入通过")
PY

echo ""
echo "======================================================================"
echo "[OK] openEuler 环境配置与自检完成！"
echo "   下一步建议："
echo "   1. 运行队长模块专项自测: sudo python3 -m tests.test_leader_modules"
echo "   2. 运行 7 靶场批量验收:   sudo bash chaos_lab/verify_all_cases.sh"
echo "   3. 启动 Web 可视化大屏:   sudo python3 -m edoctor.web_server"
echo "======================================================================"

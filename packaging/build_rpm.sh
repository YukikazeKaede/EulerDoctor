#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor（欧拉急诊室）- openEuler 原生 RPM 一键构建脚本
# 适用架构：x86_64 & AArch64 (生成 noarch.rpm)
# 用法：cd /root/EulerDoctor && sudo bash packaging/build_rpm.sh
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}"

PKG_NAME="euler-doctor"
PKG_VER="1.0.0"
STAGE_NAME="${PKG_NAME}-${PKG_VER}"

echo "======================================================================"
echo "📦 EulerDoctor openEuler RPM 构建脚本"
echo "======================================================================"

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "⚠️ 未检测到 rpmbuild，尝试通过 dnf 安装 rpm-build..."
    if [[ ${EUID} -eq 0 ]]; then
        dnf install -y rpm-build
    else
        echo "❌ 请使用 root/sudo 执行或先安装 rpm-build: sudo dnf install -y rpm-build"
        exit 1
    fi
fi

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

RPM_TOPDIR="${WORK_TMP}/rpmbuild"
STAGE_DIR="${WORK_TMP}/${STAGE_NAME}"
mkdir -p "${RPM_TOPDIR}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
mkdir -p "${STAGE_DIR}/docs"

echo "[1/4] 收集干净源码树至临时目录（自动排除敏感件与临时产物）..."
cp -a LICENSE README.md requirements.txt pyproject.toml "${STAGE_DIR}/"
cp -a edoctor chaos_lab scripts tests "${STAGE_DIR}/"
if [[ -f docs/DESIGN_DOC.md ]]; then
    cp -a docs/DESIGN_DOC.md "${STAGE_DIR}/docs/"
fi
if [[ -f docs/OS_TEACHING_GUIDE.md ]]; then
    cp -a docs/OS_TEACHING_GUIDE.md "${STAGE_DIR}/docs/"
fi
if [[ -f docs/ARM64_compatibility_report.md ]]; then
    cp -a docs/ARM64_compatibility_report.md "${STAGE_DIR}/docs/"
fi
if [[ -f docs/AI_usage_disclosure.md ]]; then
    cp -a docs/AI_usage_disclosure.md "${STAGE_DIR}/docs/"
fi

# 清理 __pycache__ 与编译缓存
find "${STAGE_DIR}" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
find "${STAGE_DIR}" -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete 2>/dev/null || true

echo "[2/4] 生成源码归档 ${STAGE_NAME}.tar.gz..."
tar -czf "${RPM_TOPDIR}/SOURCES/${STAGE_NAME}.tar.gz" -C "${WORK_TMP}" "${STAGE_NAME}"
cp -a packaging/euler-doctor.spec "${RPM_TOPDIR}/SPECS/euler-doctor.spec"

echo "[3/4] 调用 rpmbuild 构建 noarch RPM..."
rpmbuild -bb --define "_topdir ${RPM_TOPDIR}" "${RPM_TOPDIR}/SPECS/euler-doctor.spec"

echo "[4/4] 归档构建产物至 dist/..."
mkdir -p "${PROJECT_ROOT}/dist"
find "${RPM_TOPDIR}/RPMS" -type f -name "*.rpm" -exec cp -vf {} "${PROJECT_ROOT}/dist/" \;

echo ""
echo "======================================================================"
echo "✅ RPM 构建成功！产物位于 dist/："
ls -lh "${PROJECT_ROOT}/dist/"*.rpm
echo ""
echo "下一步一键安装与验收命令："
echo "  sudo dnf install -y dist/euler-doctor-*.noarch.rpm"
echo "  edoctor --help"
echo "  sudo edoctor tx"
echo "  sudo edoctor run \"python3 -m chaos_lab.run_chaos_case 1\""
echo "======================================================================"

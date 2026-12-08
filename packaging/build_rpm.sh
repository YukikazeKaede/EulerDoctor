#!/usr/bin/env bash
# ============================================================================
# EulerDoctor RPM 一键打包脚本（在 openEuler 虚拟机上以普通用户执行即可，
# rpmbuild 不需要 root；只有安装阶段才需要 sudo）
#
# 用法：
#   bash packaging/build_rpm.sh
#   sudo dnf install -y ~/rpmbuild/RPMS/noarch/euler-doctor-1.0.0-2.*.noarch.rpm
#
# 产物：~/rpmbuild/RPMS/noarch/euler-doctor-1.0.0-2.<dist>.noarch.rpm
# 说明：.rpm 二进制包上传到 GitLab Release，不提交进源码树（见 .gitignore）。
# ============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="euler-doctor"
VERSION="$(awk '/^Version:/ {print $2}' "$ROOT/packaging/${NAME}.spec")"
TOPDIR="${HOME}/rpmbuild"

echo "============================================================"
echo " EulerDoctor RPM 构建"
echo "   源码根目录 : $ROOT"
echo "   版本       : $VERSION"
echo "   构建根     : $TOPDIR"
echo "============================================================"

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "[错误] 未找到 rpmbuild，请先安装：sudo dnf install -y rpm-build rpmdevtools" >&2
    exit 1
fi

# 1) 准备源码树（只带走运行所需文件，排除缓存、日志、交付包与密钥）
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
SRC_DIR="${STAGE}/${NAME}-${VERSION}"
mkdir -p "$SRC_DIR"
cp -a "$ROOT/edoctor" "$ROOT/chaos_lab" "$SRC_DIR/"
cp -a "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/README.md" "$SRC_DIR/"
cp -a "$ROOT/requirements.txt" "$ROOT/pyproject.toml" "$SRC_DIR/"
mkdir -p "$SRC_DIR/docs"
for docf in DESIGN_DOC.md OS_TEACHING_GUIDE.md ARM64_compatibility_report.md AI_usage_disclosure.md; do
    if [[ -f "$ROOT/docs/$docf" ]]; then
        cp -a "$ROOT/docs/$docf" "$SRC_DIR/docs/"
    fi
done
mkdir -p "$SRC_DIR/packaging"
cp -a "$ROOT/packaging/edoctor" "$ROOT/packaging/edoctor-web" "$SRC_DIR/packaging/"
find "$SRC_DIR" -name '__pycache__' -type d -prune -exec rm -rf {} +
find "$SRC_DIR" -name '*.pyc' -delete

# 2) 投放到 rpmbuild 的 SOURCES
mkdir -p "$TOPDIR/SOURCES" "$TOPDIR/BUILD" "$TOPDIR/RPMS" "$TOPDIR/SRPMS" "$TOPDIR/BUILDROOT"
tar -C "$STAGE" -czf "$TOPDIR/SOURCES/${NAME}-${VERSION}.tar.gz" "${NAME}-${VERSION}"

# 3) 构建二进制包（noarch，只依赖 Python 与系统工具，不需要编译）
rpmbuild -bb "$ROOT/packaging/${NAME}.spec" \
    --define "_topdir $TOPDIR" \
    --define "_sourcedir $TOPDIR/SOURCES" \
    --define "_builddir $TOPDIR/BUILD" \
    --define "_rpmdir $TOPDIR/RPMS" \
    --define "_srcrpmdir $TOPDIR/SRPMS" \
    --define "_buildrootdir $TOPDIR/BUILDROOT"

RPM_PATH="$(find "$TOPDIR/RPMS" -name "${NAME}-${VERSION}-*.rpm" -type f | head -1)"
echo
echo "============================================================"
echo " 构建成功：$RPM_PATH"
echo "------------------------------------------------------------"
echo " 安装与验收："
echo "   sudo dnf install -y \"$RPM_PATH\""
echo "   cd / && edoctor --help            # 任意路径可用（子命令 run/rollback/tx）"
echo "   cd / && sudo edoctor tx           # 查看事务时光机"
echo "   cd / && sudo edoctor run \"python3 -m chaos_lab.run_chaos_case 1\" --yes   # 诊断+自愈"
echo "   sudo edoctor-web                  # 打开 http://<ip>:8000"
echo "   rpm -q euler-doctor && rpm -ql euler-doctor"
echo " 卸载：sudo dnf remove -y euler-doctor"
echo "============================================================"

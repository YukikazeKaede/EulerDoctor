#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor（欧拉急诊室）- 阶段三 x86_64 队长一键全量验收与 RPM 取证脚本
# 用法：cd /root/EulerDoctor && sudo bash scripts/leader_phase3_verify.sh
# ==============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_ROOT}" || exit 1

if [[ ${EUID} -ne 0 ]]; then
    echo "⚠️ 请使用 root 或 sudo 运行：sudo bash scripts/leader_phase3_verify.sh"
    exit 1
fi

mkdir -p docs/logs
MAIN_LOG="docs/logs/x86_64_phase3_verify.log"
RPM_LOG="docs/logs/x86_64_rpm_verify.log"
: > "${MAIN_LOG}"
: > "${RPM_LOG}"

FAIL_COUNT=0
PASS_COUNT=0

run_step() {
    local title="$1"
    shift
    echo "" | tee -a "${MAIN_LOG}"
    echo "======================================================================" | tee -a "${MAIN_LOG}"
    echo "▶ ${title}" | tee -a "${MAIN_LOG}"
    echo "======================================================================" | tee -a "${MAIN_LOG}"
    if "$@" 2>&1 | tee -a "${MAIN_LOG}"; then
        echo "[PASS] ${title}" | tee -a "${MAIN_LOG}"
        PASS_COUNT=$((PASS_COUNT + 1))
        return 0
    else
        echo "[FAIL] ${title}" | tee -a "${MAIN_LOG}"
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return 1
    fi
}

echo "EulerDoctor Phase 3 x86_64 Verification @ $(date '+%Y-%m-%d %H:%M:%S')" | tee -a "${MAIN_LOG}"
echo "Host: $(uname -a)" | tee -a "${MAIN_LOG}"

run_step "1. 提交前合规严格检查 (pre_push_check.py --strict)" \
    python3 scripts/pre_push_check.py --strict

run_step "2. 文档引用完整性检查 (check_doc_links.py)" \
    python3 scripts/check_doc_links.py

run_step "3. 无 root 自动化单元测试 (unittest discover)" \
    python3 -m unittest discover -s tests -p "test_*.py" -v

run_step "4. 一键环境部署与三段自检 (setup_openeuler.sh)" \
    bash scripts/setup_openeuler.sh

verify_rpm_flow() {
    {
        echo "=== RPM Build & Global CLI Verification @ $(date '+%Y-%m-%d %H:%M:%S') ==="
        bash packaging/build_rpm.sh
        local rpm_file
        rpm_file="$(ls -1t "${HOME}"/rpmbuild/RPMS/noarch/euler-doctor-*.noarch.rpm dist/euler-doctor-*.noarch.rpm 2>/dev/null | head -n 1)"
        if [[ -z "${rpm_file}" ]]; then
            echo "❌ 未找到生成的 noarch.rpm 产物"
            return 1
        fi
        if rpm -q euler-doctor >/dev/null 2>&1; then
            dnf reinstall -y "${rpm_file}"
        else
            dnf install -y --allowerasing "${rpm_file}"
        fi
        (
            cd /tmp || exit 1
            echo "--- which edoctor & edoctor-web ---"
            which edoctor edoctor-web
            echo "--- edoctor --help ---"
            edoctor --help
            echo "--- edoctor tx ---"
            edoctor tx
            echo "--- edoctor run case 1 --yes ---"
            edoctor run "python3 -m chaos_lab.run_chaos_case 1" --yes
            echo "--- edoctor rollback case_1 (if any) ---"
            edoctor rollback case_1 || true
        )
    } 2>&1 | tee -a "${RPM_LOG}"
    return "${PIPESTATUS[0]}"
}

run_step "5. RPM 构建安装与全局 edoctor 命令验收" verify_rpm_flow

run_step "6. 队长核心模块专项测试 (tests.test_leader_modules)" \
    python3 -m tests.test_leader_modules

run_step "7. 7 大故障靶场复位与全量验收 (verify_all_cases.sh)" \
    bash -c "bash chaos_lab/reset_lab.sh && bash chaos_lab/verify_all_cases.sh"

echo "" | tee -a "${MAIN_LOG}"
echo "======================================================================" | tee -a "${MAIN_LOG}"
echo "📊 验收汇总：PASS=${PASS_COUNT} / FAIL=${FAIL_COUNT}" | tee -a "${MAIN_LOG}"
echo "   主日志: ${MAIN_LOG}" | tee -a "${MAIN_LOG}"
echo "   RPM 日志: ${RPM_LOG}" | tee -a "${RPM_LOG}"
echo "======================================================================" | tee -a "${MAIN_LOG}"

if [[ ${FAIL_COUNT} -ne 0 ]]; then
    exit 1
fi
exit 0

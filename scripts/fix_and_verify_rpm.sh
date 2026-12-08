#!/usr/bin/env bash
# ==============================================================================
# EulerDoctor · RPM 安装路径缺陷修复与七条验收（一键）
#
# 背景（2026-12-08）：1.0.0-1 把代码装到 /usr/euler-doctor，外壳脚本却把
# PYTHONPATH 指到 /opt/euler-doctor，装完立刻 ModuleNotFoundError。
# 本脚本完成：预检补丁 → 清旧产物 → 重打 → 升级 → 路径校验 → 命令验收 → Web。
#
# 用法（在 openEuler 虚拟机、源码根目录执行）：
#     cd ~/ed3
#     bash scripts/fix_and_verify_rpm.sh
#
# 失败会在相应步骤停下并打印原因；全部通过则打印一张 PASS/FAIL 汇总表。
# ==============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; CYAN=$'\033[36m'; NC=$'\033[0m'
PASS=0; FAIL=0

say()  { echo; echo "${CYAN}== $* ==${NC}"; }
ok()   { echo "  ${GREEN}[PASS]${NC} $*"; PASS=$((PASS+1)); }
bad()  { echo "  ${RED}[FAIL]${NC} $*"; FAIL=$((FAIL+1)); }
warn() { echo "  ${YELLOW}[WARN]${NC} $*"; }

cd "${ROOT}" || { echo "源码根目录不可进入: ${ROOT}"; exit 1; }
echo "源码根目录: $(pwd)"

# --------------------------------------------------------------- 0. 预检补丁
say "0/7 预检：packaging/ 是否已是修复版"
SPEC="packaging/euler-doctor.spec"
[[ -f "${SPEC}" ]] || { bad "找不到 ${SPEC}"; exit 2; }
if ! grep -Eq '^Release:[[:space:]]*2' "${SPEC}"; then
    bad "Release 不是 2 —— packaging/ 还是旧版，补丁没解压到这个目录"
    echo "     先把 phase3_rpm_fix_20261208.zip 解压到 $(pwd) 再重跑本脚本"
    exit 2
fi
if ! grep -q '/opt/euler-doctor' "${SPEC}"; then
    bad "spec 里没有 /opt/euler-doctor —— 补丁未生效"
    exit 2
fi
if grep -q '%{_prefix}/euler-doctor' "${SPEC}"; then
    bad "spec 里仍有 %{_prefix}/euler-doctor 残留（会装到 /usr）"
    exit 2
fi
ok "Release 2 + 安装前缀 /opt/euler-doctor，补丁已生效"

# 预先在前台要一次 sudo 密码，避免后面后台 sudo 卡在密码提示上
say "0b/7 sudo 授权"
if sudo -n true 2>/dev/null; then
    ok "sudo 已授权（凭据有效，无需再输密码）"
else
    echo "  [INFO] 下面会要求输入 sudo 密码（回车后屏幕不显示是正常的）"
    if sudo true; then ok "sudo 已授权"; else bad "sudo 授权失败"; exit 2; fi
fi

# --------------------------------------------------------------- 1. 清旧产物
say "1/7 清理旧 RPM 产物（避免 head -1 取到 1.0.0-1）"
if compgen -G "${HOME}/rpmbuild/RPMS/noarch/euler-doctor-*.rpm" >/dev/null; then
    rm -f "${HOME}"/rpmbuild/RPMS/noarch/euler-doctor-*.rpm
    ok "已删除旧包"
else
    ok "无旧包需要清理"
fi

# --------------------------------------------------------------- 2. 构建
say "2/7 rpmbuild -bb"
if bash packaging/build_rpm.sh > /tmp/build_rpm.log 2>&1; then
    ok "构建成功（日志 /tmp/build_rpm.log）"
    grep -E '构建成功|Wrote:' /tmp/build_rpm.log | tail -3 | sed 's/^/     /'
else
    bad "构建失败，末尾 12 行："
    tail -12 /tmp/build_rpm.log | sed 's/^/     /'
    exit 3
fi

RPM="$(ls "${HOME}"/rpmbuild/RPMS/noarch/euler-doctor-1.0.0-2*.rpm 2>/dev/null | head -1)"
if [[ -z "${RPM}" ]]; then
    bad "没有产出 1.0.0-2 的 RPM，实际目录内容："
    ls -l "${HOME}"/rpmbuild/RPMS/noarch/ 2>/dev/null | sed 's/^/     /'
    exit 4
fi
ok "产物 $(basename "${RPM}")  ($(stat -c%s "${RPM}") B)"

# --------------------------------------------------------------- 3. 升级
say "3/7 升级安装（不是 install，避免同版本跳过）"
sudo dnf upgrade -y "${RPM}" 2>&1 | tail -8 | sed 's/^/     /'

VER="$(rpm -q euler-doctor 2>/dev/null || true)"
case "${VER}" in
    *1.0.0-2*) ok "已安装 ${VER}" ;;
    *)         bad "版本仍为 ${VER:-未安装}"; exit 5 ;;
esac

# --------------------------------------------------------------- 4. 路径校验
say "4/7 文件清单必须落在 /opt/euler-doctor"
STRAY="$(rpm -ql euler-doctor \
        | grep -vE '^/opt/euler-doctor(/|$)' \
        | grep -vE '^/usr/bin/edoctor(-web)?$' \
        | grep -vE '^/usr/share/(doc|licenses)/' || true)"
if [[ -z "${STRAY}" ]]; then
    ok "无越界路径"
else
    bad "存在越界路径："
    echo "${STRAY}" | sed 's/^/     /'
fi
echo "     清单前 8 行："; rpm -ql euler-doctor | head -8 | sed 's/^/       /'

if [[ -d /usr/euler-doctor ]]; then
    warn "旧安装路径 /usr/euler-doctor 仍存在，清理中"
    sudo rm -rf /usr/euler-doctor
    [[ -d /usr/euler-doctor ]] && bad "清理失败，请手工 sudo rm -rf /usr/euler-doctor" || ok "旧路径已清理"
else
    ok "旧安装路径 /usr/euler-doctor 已不存在"
fi

# --------------------------------------------------------------- 5~6. 命令验收
say "5/7 任意路径可用（cd / 后执行）"
OUT="$( (cd / && edoctor --help) 2>&1 )"; RC=$?
if [[ ${RC} -eq 0 ]]; then ok "edoctor --help (rc=0)"; echo "${OUT}" | head -6 | sed 's/^/     /'
else bad "edoctor --help (rc=${RC})"; echo "${OUT}" | tail -10 | sed 's/^/     /'; fi

say "6/7 自愈闭环（Case 1 → heal → rollback）"
OUT="$( sudo edoctor --case 1 --heal 2>&1 )"; RC=$?
if [[ ${RC} -eq 0 ]]; then ok "edoctor --case 1 --heal (rc=0)"; echo "${OUT}" | tail -8 | sed 's/^/     /'
else bad "edoctor --case 1 --heal (rc=${RC})"; echo "${OUT}" | tail -12 | sed 's/^/     /'; fi

OUT="$( sudo edoctor --case 1 --rollback 2>&1 )"; RC=$?
if [[ ${RC} -eq 0 ]]; then ok "edoctor --case 1 --rollback (rc=0)"; echo "${OUT}" | tail -6 | sed 's/^/     /'
else bad "edoctor --case 1 --rollback (rc=${RC})"; echo "${OUT}" | tail -10 | sed 's/^/     /'; fi

# --------------------------------------------------------------- 7. Web 大屏
say "7/7 Web 大屏 :8000"
sudo edoctor-web > /tmp/edoctor_web.log 2>&1 &
WEB_PID=$!
CODE=""
for _ in 1 2 3 4 5 6 7 8; do
    sleep 1
    CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8000/ || true)"
    [[ "${CODE}" == "200" ]] && break
done
if [[ "${CODE}" == "200" ]]; then
    ok "本机 HTTP=200，服务在后台运行（PID ${WEB_PID}）"
    echo "     浏览器访问 http://\$(hostname -I | awk '{print \$1}'):8000"
    echo "     停止：sudo kill ${WEB_PID}"
else
    bad "本机 HTTP=${CODE:-无响应}"
    tail -10 /tmp/edoctor_web.log | sed 's/^/     /'
fi

# --------------------------------------------------------------- 汇总
echo
echo "================================================================"
echo " 汇总：PASS ${PASS}   FAIL ${FAIL}"
if [[ ${FAIL} -eq 0 ]]; then
    echo " ${GREEN}✅ RPM 交付验收全部通过${NC}"
else
    echo " ${RED}❌ 有 ${FAIL} 项未通过，见上方 [FAIL] 明细${NC}"
fi
echo "================================================================"
echo " 把本屏输出整屏贴回即可（重点是 PASS/FAIL 汇总与 5~7 项）"
exit $(( FAIL > 0 ? 1 : 0 ))

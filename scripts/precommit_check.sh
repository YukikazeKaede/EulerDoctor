#!/usr/bin/env bash
# ============================================================================
# EulerDoctor 封版验收脚本（对应《05 任务书》§5.2 的 7 条必跑命令）
#
# 用法：
#   bash scripts/precommit_check.sh              # 静态检查（无需 root）
#   bash scripts/precommit_check.sh --with-vm    # 额外跑靶场真机验收（需 root + openEuler）
#
# 退出码：0 = 通过（可能有 WARN）；1 = 有 ERR，禁止推送。
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

WITH_VM=0
[[ "${1:-}" == "--with-vm" ]] && WITH_VM=1

PASS=0
WARN=0
ERR=0
declare -a WARN_MSGS=()
declare -a ERR_MSGS=()

ok()   { PASS=$((PASS+1)); printf '  \033[32m[PASS]\033[0m %s\n' "$1"; }
warn() { WARN=$((WARN+1)); WARN_MSGS+=("$1"); printf '  \033[33m[WARN]\033[0m %s\n' "$1"; }
fail() { ERR=$((ERR+1)); ERR_MSGS+=("$1"); printf '  \033[31m[ERR ]\033[0m %s\n' "$1"; }

section() { printf '\n\033[1m%s\033[0m\n' "$1"; }

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || PY=python

echo "============================================================"
echo " EulerDoctor 封版验收"
echo "   仓库根 : $ROOT"
echo "   Python : $($PY -V 2>&1)"
echo "============================================================"

# ---------------------------------------------------------------- 1. 语法编译
section "[1/8] 全量 Python 语法编译检查"
if $PY -m py_compile edoctor/*.py chaos_lab/*.py tests/*.py 2>/tmp/edoctor_compile.err; then
    ok "edoctor/ chaos_lab/ tests/ 全部通过 py_compile"
else
    fail "py_compile 失败：$(tail -3 /tmp/edoctor_compile.err | tr '\n' ' ')"
fi

# ---------------------------------------------------------------- 2. 知识库
section "[2/8] 知识库 JSON 合法性与条数（44 条）"
if $PY - <<'PY'
import json, re, sys
kb = json.load(open('edoctor/knowledge_base.json', encoding='utf-8'))
assert isinstance(kb, list), '知识库必须是 JSON 数组'
assert len(kb) == 44, f'条数应为 44，实际 {len(kb)}'
ids = [e['id'] for e in kb]
assert ids == [f'kb_{i:03d}' for i in range(1, 45)], 'id 必须连续 kb_001~kb_044'
bad = [e['id'] for e in kb if re.search(r'[._-](x86_64|aarch64)\b', json.dumps(e, ensure_ascii=False), re.I)]
assert not bad, f'存在架构后缀：{bad}'
print('KB OK: 44')
PY
then ok "44 条、id 连续、无架构后缀"; else fail "知识库校验失败"; fi

# ---------------------------------------------------------------- 3. Shell/LF
section "[3/8] Shell 语法与纯 LF 换行检查（严禁 CRLF）"
SHELL_ERR=0
# packaging/edoctor 与 packaging/edoctor-web 没有 .sh 后缀，但会被安装成
# /usr/bin/edoctor(-web) 并由 bash 执行；euler-doctor.spec 由 rpmbuild 逐行解析。
# 三个文件一旦带 CRLF，在 openEuler 上分别是 "bad interpreter" 与 spec 解析失败，
# 而它们都不在 *_/*.sh 的 glob 里，所以单独点名。
PACKAGING_EXEC=()
for f in packaging/edoctor packaging/edoctor-web; do
    [[ -f "$f" ]] && PACKAGING_EXEC+=("$f")
done
shopt -s nullglob
for f in *.sh scripts/*.sh chaos_lab/*.sh docs/tools/*.sh packaging/*.sh "${PACKAGING_EXEC[@]}"; do
    [[ -f "$f" ]] || continue
    bash -n "$f" || { SHELL_ERR=1; fail "bash -n 失败: $f"; }
done
shopt -u nullglob
if $PY - <<'PY'
import glob, os
targets = [f for f in glob.glob('**/*.sh', recursive=True) if '__pycache__' not in f]
# 无 .sh 后缀、但同样必须为纯 LF 的交付物
targets += [p for p in ('packaging/edoctor', 'packaging/edoctor-web',
                        'packaging/euler-doctor.spec') if os.path.isfile(p)]
bad = [f for f in targets if b'\r' in open(f, 'rb').read()]
assert not bad, f'存在 CRLF 换行符: {bad}'
print('LF OK (%d files)' % len(targets))
PY
then
    [[ $SHELL_ERR -eq 0 ]] && ok "全部 .sh 语法通过且为纯 LF"
else
    fail "存在 CRLF 换行符的 .sh 文件（Windows 编辑器另存为会引入）"
fi

# ---------------------------------------------------------------- 4. 接口导入
section "[4/8] 关键接口全量导出检查"
MISSING=()
BROKEN=()
for mod in ebpf_tracer healer_sandbox openeuler_probe ai_doctor web_server cli; do
    if [[ ! -f "edoctor/${mod}.py" ]]; then
        MISSING+=("edoctor/${mod}.py")
    elif ! $PY -c "from edoctor import $mod" >/dev/null 2>&1; then
        BROKEN+=("${mod}")
    fi
done
if [[ ${#MISSING[@]} -eq 0 && ${#BROKEN[@]} -eq 0 ]]; then
    ok "ebpf_tracer / healer_sandbox / openeuler_probe / ai_doctor / web_server / cli 全部可导入"
else
    [[ ${#MISSING[@]} -gt 0 ]] && warn "尚未交付的模块：${MISSING[*]}"
    [[ ${#BROKEN[@]} -gt 0 ]] && warn "导入失败（多为缺第三方依赖，如 fastapi/uvicorn）：${BROKEN[*]}"
fi

# ---------------------------------------------------------------- 5. 靶场验收
section "[5/8] 7 靶场真机验收（需 root + openEuler 虚拟机）"
if [[ $WITH_VM -eq 1 ]]; then
    if [[ ${EUID:-0} -ne 0 ]]; then
        fail "--with-vm 需要 root：sudo bash scripts/precommit_check.sh --with-vm"
    elif bash chaos_lab/verify_all_cases.sh; then
        ok "7 靶场全部通过"
    else
        fail "verify_all_cases.sh 未全绿（含 FALLBACK_TRACE 也算失败）"
    fi
else
    warn "已跳过（加 --with-vm 在 openEuler 虚机内执行）"
fi

# ---------------------------------------------------------------- 6. 单元测试
section "[6/8] 全量无 root 自动化单元测试"
if $PY -m unittest discover -s tests -p "test_*.py" 2>/tmp/edoctor_unit.err; then
    N=$(grep -oE 'Ran [0-9]+ tests' /tmp/edoctor_unit.err | grep -oE '[0-9]+' | head -1)
    ok "单元测试全绿（Ran ${N:-?} tests）"
else
    fail "单元测试失败：$(grep -E 'FAILED|ERROR' /tmp/edoctor_unit.err | tail -2 | tr '\n' ' ')"
fi

# ---------------------------------------------------------------- 7. 合规扫描
section "[7/8] 仓库级安全与交付合规扫描"
if $PY - <<'PY'
import glob, os, re
SKIP_DIRS = ('__pycache__', '.git/', '报名文件', '反馈', 'dist_', 'rpmbuild',
             'docs/process')   # 过程性资料为冻结归档，其中的“待补：/【待本次”属历史记录原文
TASK_BOOK = re.compile(r'(^|[\\/])0[0-9]_.*\.md$')
hits = []
for p in glob.glob('**/*', recursive=True):
    p_norm = p.replace('\\', '/')
    if any(s in p_norm for s in SKIP_DIRS) or TASK_BOOK.search(p_norm):
        continue
    if not os.path.isfile(p_norm):
        continue
    try:
        txt = open(p_norm, encoding='utf-8').read()
    except Exception:
        continue          # 二进制 / 非 utf-8 文件直接跳过
    if re.search(r'sk-[A-Za-z0-9_-]{12,}', txt):
        hits.append(('API_KEY', p))
    if p_norm.endswith('.md') and ('【待本次' in txt or '待补：' in txt):
        hits.append(('PLACEHOLDER', p))
    if re.search(r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', txt):
        hits.append(('PRIVATE_KEY', p))
assert not hits, f'合规扫描失败: {hits}'
print('SECURITY & COMPLIANCE SCAN OK')
PY
then ok "零密钥、零私钥、零待填占位（过程性归档按历史原文豁免）"; else fail "存在密钥/私钥/占位符，禁止推送"; fi

# 附加：禁止入库的赛制材料与打包产物（已被 .gitignore 屏蔽，仅提示）
BIG_ARTIFACTS=$(ls -1 *.zip *.pdf 2>/dev/null | wc -l | tr -d ' ')
[[ "$BIG_ARTIFACTS" -gt 0 ]] && warn "根目录有 ${BIG_ARTIFACTS} 个 zip/pdf 交付物（已由 .gitignore 屏蔽，勿手工 git add -f）"

# ---------------------------------------------------------------- 8. 文档引用
section "[8/8] 文档引用完整性（防止 README/文档指向不存在的文件）"
if [[ ! -f scripts/check_doc_links.py ]]; then
    warn "scripts/check_doc_links.py 不存在，跳过文档断链检查"
elif $PY scripts/check_doc_links.py >/tmp/edoctor_doclinks.out 2>&1; then
    ok "$(grep -E 'OK|硬断链' /tmp/edoctor_doclinks.out | tail -1)"
else
    # 断链只告警不阻断：文档可能先引用后补文件，但封版前必须清零
    warn "文档存在硬断链：$(tail -3 /tmp/edoctor_doclinks.out | tr '\n' ' ')"
fi

# ---------------------------------------------------------------- 汇总
echo
echo "============================================================"
printf " PASS %d   WARN %d   ERR %d\n" "$PASS" "$WARN" "$ERR"
if [[ $ERR -gt 0 ]]; then
    printf "\033[31m 封版未通过：禁止 git push\033[0m\n"
    for m in "${ERR_MSGS[@]}"; do echo "   - $m"; done
    echo "============================================================"
    exit 1
fi
if [[ $WARN -gt 0 ]]; then
    printf "\033[33m 有条件通过：以下项需在封版前闭环\033[0m\n"
    for m in "${WARN_MSGS[@]}"; do echo "   - $m"; done
fi
printf "\033[32m 封版检查通过\033[0m\n"
echo "============================================================"
exit 0

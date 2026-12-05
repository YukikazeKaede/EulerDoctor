#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
文档引用完整性检查：扫描 README.md 与 docs/**/*.md 中出现的仓库内路径，
逐条校验目标是否存在，防止评委按图索骥时点到空链接。

分级策略（避免"别人还没交付"被误报成自己的错）：
  ERROR —— 引用目标不存在，必须修（自己负责的文件、已声明入仓的资产）
  WARN  —— 属于其他队员的在途交付物（队长截图、队友 2 教学文档），
           按阶段三分工尚未产出，记录待办但不判失败

用法：python3 scripts/check_doc_links.py [--strict]
      --strict 时 WARN 也算失败（封版当天用）
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

PREFIXES = ("docs/", "edoctor/", "chaos_lab/", "scripts/", "tests/",
            "packaging/", "team_tasks/", "tools/")

# 其他队员负责、阶段三尚未产出的在途交付物（WARN 而非 ERROR）
PENDING_PATTERNS = (
    "docs/images/x86_64_",       # 队长：x86_64 实机截图
    "docs/images/arm64_",        # 无 GUI 的 M4 环境未产出 UI 截图，以终端证据替代
    "docs/OS_TEACHING_GUIDE.md",  # 队友 2：教学实验指导书
    "docs/presentation/QA_defense_guide.md",  # 队友 2：答辩高频 QA 手册
    "tests/test_ai_and_probe.py",  # 队友 2：无 root 单测
)


def normalize(ref: str):
    """去掉 Markdown 锚点、代码符号与行号，只留仓库相对路径。"""
    ref = ref.strip()
    ref = ref.split("#")[0].strip()
    ref = ref.split("::")[0].strip()          # edoctor/ai_doctor.py::_event_target
    ref = re.sub(r":\d+(-\d+)?$", "", ref)    # file.py:12 行号写法
    return ref


def is_placeholder(ref: str) -> bool:
    """通配、目录、占位符（caseN、01~03、<name>、$VAR 等）不参与校验。"""
    if any(ch in ref for ch in "*?{}$<"):
        return True
    if "~" in ref or "..." in ref or ref.endswith("/"):
        return True
    if re.search(r"caseN\b|_[a-z]N\b", ref):   # caseN.log 之类示例写法
        return True
    return False


def collect(md: pathlib.Path):
    text = md.read_text(encoding="utf-8", errors="ignore")
    cands = re.findall(r"`([^`\n]+)`", text) + re.findall(r"\]\(([^)\n]+)\)", text)
    for c in cands:
        ref = normalize(c)
        if not ref.startswith(PREFIXES) or is_placeholder(ref):
            continue
        yield ref


def is_pending(ref: str) -> bool:
    return any(ref.startswith(p) for p in PENDING_PATTERNS)


def main() -> int:
    strict = "--strict" in sys.argv
    mds = [ROOT / "README.md"] + sorted((ROOT / "docs").rglob("*.md"))
    errors, warns, checked = [], [], 0

    for md in mds:
        if not md.exists():
            continue
        rel_dir = md.parent.relative_to(ROOT)
        for ref in sorted(set(collect(md))):
            # 文档内相对自己目录的写法（如 process/README.md 里写 xxx.md）
            targets = [ROOT / ref]
            if rel_dir != pathlib.Path("."):
                targets.append(rel_dir / ref)
            checked += 1
            if any(t.exists() for t in targets):
                continue
            (warns if is_pending(ref) else errors).append((str(md.relative_to(ROOT)), ref))

    if warns:
        print(f"⚠ 在途交付物引用 {len(warns)} 处（他人分工，未判失败）:")
        for src, ref in warns:
            print(f"   {src}  ->  {ref}")
    if errors:
        print(f"✗ 断链 {len(errors)} 处（共检查 {checked} 条唯一引用）:")
        for src, ref in errors:
            print(f"   {src}  ->  {ref}  (不存在)")
        return 1
    if warns and strict:
        print("✗ --strict 模式下在途交付物同样视为失败")
        return 1
    print(f"✓ 文档引用完整性 OK：{len([m for m in mds if m.exists()])} 份文档，"
          f"{checked} 条唯一引用；硬断链 0，在途 {len(warns)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

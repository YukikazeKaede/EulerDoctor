#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor（欧拉急诊室）- 跨平台提交前全量合规与工程自检脚本
支持在 Windows / macOS / openEuler 上无 root 运行，用于向竞赛 GitLab 推送前的最终守门。

用法：
  python3 scripts/pre_push_check.py           # 标准检查（允许本机未装 fastapi/rich 时发出 WARN）
  python3 scripts/pre_push_check.py --strict  # 严格模式（要求 6 大核心模块全部可导入）
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def check_py_compile() -> None:
    patterns = ("edoctor/*.py", "chaos_lab/*.py", "tests/*.py", "scripts/*.py", "tools/*.py")
    py_files = sorted(
        {
            os.path.relpath(p, PROJECT_ROOT)
            for pat in patterns
            for p in glob.glob(os.path.join(PROJECT_ROOT, pat))
        }
    )
    assert py_files, "未发现待编译的 Python 源文件"
    for rel in py_files:
        py_compile.compile(os.path.join(PROJECT_ROOT, rel), doraise=True)
    print(f"[PASS] py_compile: {len(py_files)} 个 Python 文件编译通过")


def check_knowledge_base() -> None:
    kb_path = os.path.join(PROJECT_ROOT, "edoctor", "knowledge_base.json")
    with open(kb_path, "r", encoding="utf-8") as f:
        kb = json.load(f)
    assert isinstance(kb, list) and len(kb) == 44, f"知识库条目数异常: 期望 44，实际 {len(kb)}"
    for item in kb:
        tpl = item.get("repair_action_template") or {}
        pkg = str((tpl.get("params") or {}).get("package_name", ""))
        assert not any(
            sfx in pkg for sfx in (".x86_64", ".aarch64")
        ), f"知识库包名包含架构后缀: {item.get('id')} -> {pkg}"
    print("[PASS] knowledge_base.json: 44 条全部合法且无架构后缀硬编码")


def check_lf_and_shell() -> None:
    patterns = ("*.sh", "scripts/*.sh", "chaos_lab/*.sh", "packaging/*.sh", "docs/tools/*.sh")
    sh_files = sorted(
        {
            os.path.relpath(p, PROJECT_ROOT)
            for pat in patterns
            for p in glob.glob(os.path.join(PROJECT_ROOT, pat))
        }
    )
    spec_rel = os.path.join("packaging", "euler-doctor.spec")
    check_targets = list(sh_files)
    if os.path.isfile(os.path.join(PROJECT_ROOT, spec_rel)):
        check_targets.append(spec_rel)

    bad_crlf = []
    for rel in check_targets:
        raw = open(os.path.join(PROJECT_ROOT, rel), "rb").read()
        if b"\r" in raw:
            bad_crlf.append(rel)
    assert not bad_crlf, f"检测到 Windows CRLF (\\r\\n) 换行符: {bad_crlf}"

    if os.name == "posix" and shutil.which("bash"):
        for rel in sh_files:
            proc = subprocess.run(
                ["bash", "-n", os.path.join(PROJECT_ROOT, rel)],
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 0, f"bash -n 语法失败 {rel}: {proc.stderr}"
    print(f"[PASS] LF 与 Shell 语法检查: {len(check_targets)} 个文件全部为纯 LF")


def check_pyproject() -> None:
    toml_path = os.path.join(PROJECT_ROOT, "pyproject.toml")
    assert os.path.isfile(toml_path), "缺少 pyproject.toml"
    if tomllib is not None:
        with open(toml_path, "rb") as f:
            data = tomllib.load(f)
        proj = data.get("project") or {}
        scripts = proj.get("scripts") or {}
        assert proj.get("name") == "euler-doctor", f"pyproject name 异常: {proj.get('name')}"
        assert scripts.get("edoctor") == "edoctor.cli:main", f"CLI 入口异常: {scripts}"
        print("[PASS] pyproject.toml: tomllib 解析合法，edoctor 入口配置正确")
    else:
        raw = open(toml_path, "r", encoding="utf-8").read()
        assert 'edoctor = "edoctor.cli:main"' in raw
        print("[PASS] pyproject.toml: 存在且入口配置正确（Python < 3.11 跳过 tomllib 解析）")


def check_imports(strict: bool) -> None:
    if PROJECT_ROOT not in sys.path:
        sys.path.insert(0, PROJECT_ROOT)
    modules = (
        "edoctor.ebpf_tracer",
        "edoctor.healer_sandbox",
        "edoctor.openeuler_probe",
        "edoctor.ai_doctor",
        "edoctor.web_server",
        "edoctor.cli",
    )
    ok_list = []
    warn_list = []
    for mod in modules:
        try:
            __import__(mod)
            ok_list.append(mod)
        except ModuleNotFoundError as exc:
            if strict:
                raise AssertionError(f"严格模式下导入失败 {mod}: {exc}") from exc
            warn_list.append(f"{mod} ({exc})")
    if warn_list:
        print(f"[PASS] 核心模块导入: {len(ok_list)}/{len(modules)} 成功")
        print(f"[WARN] 以下模块因本机缺少可选第三方依赖未完成导入: {', '.join(warn_list)}")
    else:
        print(f"[PASS] 核心模块导入: {len(modules)}/{len(modules)} 全部通过")


def check_unittests(strict: bool) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 5 and not strict:
        print(
            "[WARN] 无 root 自动化单测: 当前 tests/ 下暂无 unittest.TestCase"
            "（test_leader_modules.py 为脚本式真机测试；待队友 2/3 合入 test_ai_and_probe.py 与 test_web_and_cli.py）"
        )
        return
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr)
        raise AssertionError(f"unittest 执行失败（退出码 {proc.returncode}）")
    summary = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["OK"]
    print(f"[PASS] 无 root 自动化单测: {summary[0]}")


def check_security_and_git() -> None:
    skip_dirs = {"__pycache__", ".git", ".pytest_cache", "报名文件", "反馈", "dist", "build", "rpmbuild"}
    skip_exts = {".pyc", ".pyo", ".zip", ".pdf", ".rpm", ".srpm", ".png", ".jpg", ".jpeg"}
    secret_hits = []
    placeholder_hits = []

    for dirpath, dirnames, filenames in os.walk(PROJECT_ROOT):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and "报名文件" not in d]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() in skip_exts:
                continue
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, PROJECT_ROOT).replace("\\", "/")
            if rel == "scripts/pre_push_check.py":
                continue
            try:
                text = open(fp, "r", encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            for m in re.findall(r"sk-[A-Za-z0-9_-]{12,}", text):
                secret_hits.append((rel, m[:10] + "..."))
            if rel.endswith(".md") and not rel.startswith(
                ("team_tasks/", "docs/process/phase2_delivery_")
            ):
                for ln, line in enumerate(text.splitlines(), 1):
                    if "【待本次" in line:
                        placeholder_hits.append((rel, ln, line.strip()))

    assert not secret_hits, f"发现疑似 API Key 泄露: {secret_hits}"
    assert not placeholder_hits, f"文档中残留未填占位: {placeholder_hits}"

    git_dir = os.path.join(PROJECT_ROOT, ".git")
    if os.path.isdir(git_dir) and shutil.which("git"):
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "ls-files"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.returncode == 0, f"git ls-files 失败: {proc.stderr}"
        forbidden = []
        for tracked in proc.stdout.splitlines():
            norm = tracked.replace("\\", "/")
            if (
                norm.startswith(("报名文件/", "反馈/"))
                or "报名文件/" in norm
                or any(kw in norm for kw in ("学生证", "工作证", "承诺书", "报名表"))
                or os.path.basename(norm).startswith(("root@", ".env."))
                or norm.endswith((".zip", ".pdf", ".rpm", ".env", ".key", ".pem"))
            ):
                forbidden.append(norm)
        assert not forbidden, f"Git 已追踪敏感或禁止提交文件: {forbidden}"
        print(f"[PASS] 安全与 Git 合规扫描: 零密钥/占位泄露，Git 追踪列表干净")
    else:
        print("[PASS] 安全与合规扫描: 零 API Key 与真实占位泄露（当前目录尚未初始化 .git）")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="EulerDoctor 提交前合规自检")
    parser.add_argument("--strict", action="store_true", help="严格模式：所有模块必须全部导入成功")
    args = parser.parse_args()

    print("=" * 68)
    print("🔍 EulerDoctor 阶段三提交前全量合规自检")
    print("=" * 68)
    check_py_compile()
    check_knowledge_base()
    check_lf_and_shell()
    check_pyproject()
    check_imports(strict=args.strict)
    check_unittests(strict=args.strict)
    check_security_and_git()
    print("=" * 68)
    print("✅ 全部检查通过，仓库处于可提交/可打包干净状态！")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    sys.exit(main())

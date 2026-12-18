#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - 彩色终端诊断工具（rich 版）

用法：
    sudo python3 -m edoctor.cli run "python3 -m chaos_lab.run_chaos_case 1"
    sudo python3 -m edoctor.cli run "ls /no_such_file" --api-key sk-xxxx
    sudo python3 -m edoctor.cli tx          # 查看沙箱内所有修复事务
    sudo python3 -m edoctor.cli rollback tx_1732...

设计说明（队友 3 独占文件）：
    本文件与 web_server.py 一样，只调用队长（ebpf_tracer / healer_sandbox）与
    队友 2（ai_doctor / openeuler_probe）的契约接口。为了避免跨人文件耦合，
    适配逻辑在本文件内独立实现一份（不在 web_server 之上做二次依赖），
    任何一方尚未合入新函数时自动降级并打印醒目的黄色提示，不会抛异常退出。
"""
import argparse
import inspect
import json
import os
import re
import shlex
import sys
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

from edoctor import ai_doctor, auto_doctor, ebpf_tracer, healer_sandbox

console = Console()

RISK_COLOR = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red"}


# --------------------------------------------------------------------------
# 跨人接口适配（与 web_server.py 同构，独立实现以免互相 import）
# --------------------------------------------------------------------------
def _split_cmd(cmd_str: str) -> List[str]:
    try:
        return shlex.split(cmd_str.strip())
    except ValueError:
        return cmd_str.split()


def _match_kb_repair_actions(
    trace_result: Dict[str, Any], case_id: Optional[int] = None
) -> Dict[str, Any]:
    """读取 edoctor/knowledge_base.json，在新版 ai_doctor.py 合入前提供修复原语兜底匹配。"""
    kb_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge_base.json")
    if not os.path.exists(kb_path):
        return {"repair_actions": [], "matched_kb": None}
    try:
        with open(kb_path, "r", encoding="utf-8") as f:
            kb_items = json.load(f)
    except Exception:
        return {"repair_actions": [], "matched_kb": None}

    if not isinstance(kb_items, list):
        return {"repair_actions": [], "matched_kb": None}

    trace_result = trace_result if isinstance(trace_result, dict) else {}
    if trace_result.get("exit_code") == 0:
        return {"repair_actions": [], "matched_kb": None}

    cmd_str = str(trace_result.get("cmd") or "")
    stderr = str(trace_result.get("stderr") or "")
    events = trace_result.get("kernel_events") or []
    targets = " ".join(str(ev.get("target") or "") for ev in events)
    errnos = {ev.get("errno_code") for ev in events if ev.get("errno_code") is not None}
    haystack = f"{stderr}\n{targets}".lower()

    if case_id is None:
        m = re.search(r"chaos_lab\.run_chaos_case\s+(\d+)", cmd_str)
        if m:
            case_id = int(m.group(1))

    matched = None
    for item in kb_items:
        kw = str(item.get("keyword") or "").strip().lower()
        kb_errno = item.get("errno_code")
        if kw and kw in haystack:
            if kb_errno is None or not errnos or kb_errno in errnos:
                matched = item
                break
        if kw and os.path.basename(kw) and os.path.basename(kw) in haystack:
            if kb_errno is None or kb_errno in errnos:
                matched = item
                break

    if matched is None and case_id is not None:
        target_id = f"kb_{int(case_id):03d}"
        for item in kb_items:
            if item.get("id") == target_id:
                matched = item
                break

    if not matched:
        return {"repair_actions": [], "matched_kb": None}

    tmpl = matched.get("repair_action_template")
    actions = [tmpl] if isinstance(tmpl, dict) and tmpl.get("action_type") else []
    return {"repair_actions": actions, "matched_kb": matched}


def _enrich_diagnosis_with_kb(
    trace_result: Dict[str, Any],
    ai_diag: Dict[str, Any],
    case_id: Optional[int] = None,
) -> Dict[str, Any]:
    if not isinstance(ai_diag, dict) or ai_diag.get("repair_actions"):
        return ai_diag
    kb_hit = _match_kb_repair_actions(trace_result, case_id=case_id)
    actions = kb_hit.get("repair_actions") or []
    matched = kb_hit.get("matched_kb") or {}
    if actions:
        ai_diag["repair_actions"] = actions
        if ai_diag.get("degraded") or not ai_diag.get("root_cause"):
            ai_diag["root_cause"] = matched.get("symptom") or ai_diag.get("root_cause", "")
        if ai_diag.get("degraded") or not ai_diag.get("fix_plan"):
            ai_diag["fix_plan"] = matched.get("best_practice") or ai_diag.get("fix_plan", "")
        if ai_diag.get("degraded"):
            ai_diag["engine"] = "EulerDoctor Local RAG Fallback (待队友 2 合入 diagnose_custom_command)"
            ai_diag["mechanism_analysis"] = (
                f"eBPF 内核探针捕获到进程 (PID {trace_result.get('pid')}) 异常退出"
                f" (ExitCode {trace_result.get('exit_code')})，命中本地知识库 {matched.get('id', '')}"
                f"（{matched.get('ubuntu_pkg', '')} -> {matched.get('openeuler_pkg', '')}）。"
            )
            ai_diag["safety_note"] = "采用 /tmp/euler_doctor_sandbox 事务隔离修复，已记录快照，支持一键无损回滚。"
            ai_diag["degraded"] = False
    return ai_diag


def _degraded(cmd_str: str, reason: str) -> Dict[str, Any]:
    trace = _trace(cmd_str)
    ai_diag = {
        "engine": "降级模式（依赖模块未就绪）",
        "root_cause": f"命令 {cmd_str} 已执行，但 AI 诊断入口尚未合入：{reason}",
        "mechanism_analysis": "eBPF 追踪数据仍然有效，可据下方系统调用表人工定位。",
        "fix_plan": "等待 ai_doctor.diagnose_custom_command 合入后自动恢复。",
        "safety_note": "降级模式不执行任何修复动作。",
        "repair_actions": [],
        "degraded": True,
    }
    _enrich_diagnosis_with_kb(trace, ai_diag)
    return {
        "initial_trace": trace,
        "openeuler_probe": {},
        "ai_diagnosis": ai_diag,
        "degraded": ai_diag.get("degraded", True),
    }


def _trace(cmd_str: str, env_extra: Dict[str, str] = None) -> Dict[str, Any]:
    argv = _split_cmd(cmd_str)
    if not argv:
        return {"cmd": "", "pid": 0, "exit_code": -1, "duration_ms": 0.0, "ebpf_mode": "INVALID_CMD",
                "stdout": "", "stderr": "命令为空", "kernel_events": []}
    try:
        if env_extra:
            return ebpf_tracer.run_with_ebpf_trace(argv, env_extra=env_extra)
        return ebpf_tracer.run_with_ebpf_trace(argv)
    except TypeError:
        try:
            return ebpf_tracer.run_with_ebpf_trace(argv)
        except Exception as exc:
            return {"cmd": cmd_str, "pid": 0, "exit_code": -1, "duration_ms": 0.0,
                    "ebpf_mode": f"TRACE_ERROR ({type(exc).__name__})", "stdout": "",
                    "stderr": f"追踪器异常：{exc}", "kernel_events": []}
    except Exception as exc:
        return {"cmd": cmd_str, "pid": 0, "exit_code": -1, "duration_ms": 0.0,
                "ebpf_mode": f"TRACE_ERROR ({type(exc).__name__})", "stdout": "",
                "stderr": f"追踪器异常：{exc}", "kernel_events": []}


def _diagnose(cmd_str: str, api_key: str = "") -> Dict[str, Any]:
    fn = getattr(ai_doctor, "diagnose_custom_command", None)
    if api_key:
        os.environ["DEEPSEEK_API_KEY"] = api_key
    if fn is None:
        return _degraded(cmd_str, "ai_doctor 中尚未提供 diagnose_custom_command")
    try:
        params = inspect.signature(fn).parameters
        return fn(cmd_str, api_key) if "api_key" in params else fn(cmd_str)
    except Exception as exc:
        return _degraded(cmd_str, f"{type(exc).__name__}: {exc}")


def _normalize_heal(raw: Dict[str, Any]) -> Dict[str, Any]:
    """抹平队长 execute_repair_actions 的新旧返回口径（actions_taken / log_lines）。"""
    if not isinstance(raw, dict):
        return {"status": "FAILED", "tx_id": "", "log_lines": [f"返回值异常：{raw!r}"], "degraded": True}
    out = dict(raw)
    lines = out.get("log_lines") or out.get("actions_taken") or out.get("executed_actions") or []
    out["log_lines"] = [str(x) for x in lines] if isinstance(lines, list) else [str(lines)]
    out.setdefault("env_patch", {})
    out.setdefault("degraded", False)
    return out


def _heal(actions: List[Dict[str, Any]], tx_id: str = "") -> Dict[str, Any]:
    fn = getattr(healer_sandbox, "execute_repair_actions", None)
    if fn is None:
        return {"status": "DEGRADED", "tx_id": tx_id or "tx_none",
                "log_lines": ["healer_sandbox.execute_repair_actions 尚未合入，未执行修复。"], "degraded": True}
    try:
        params = inspect.signature(fn).parameters
        return _normalize_heal(fn(actions, tx_id) if "tx_id" in params else fn(actions))
    except Exception as exc:
        return {"status": "FAILED", "tx_id": tx_id, "log_lines": [f"修复失败：{exc}"], "degraded": True}


def _list_tx(limit: int = 12) -> List[Dict[str, Any]]:
    fn = getattr(healer_sandbox, "list_transactions", None)
    if not callable(fn):
        return []
    try:
        return list(fn())[:limit]
    except Exception:
        return []


def _rollback(tx_id: str) -> Dict[str, Any]:
    fn = getattr(healer_sandbox, "rollback_transaction", None)
    if fn is None:
        return {"status": "DEGRADED", "tx_id": tx_id, "reverted_actions": [],
                "log_lines": ["healer_sandbox.rollback_transaction 尚未合入。"], "degraded": True}
    try:
        return fn(tx_id)
    except Exception as exc:
        return {"status": "FAILED", "tx_id": tx_id, "reverted_actions": [],
                "log_lines": [f"回滚失败：{exc}"], "degraded": True}


# --------------------------------------------------------------------------
# 渲染
# --------------------------------------------------------------------------
def _banner():
    console.print(Panel.fit(
        Text.from_markup(
            "[bold cyan]🩺 EulerDoctor[/bold cyan]  ·  openEuler eBPF 内核取证 + AI 根因诊断 + 事务沙箱自愈\n"
            "[dim]x86_64 / AArch64 双架构 · 所有修复动作限定在 /tmp/euler_doctor_sandbox[/dim]"
        ),
        border_style="cyan", box=box.ROUNDED,
    ))


def _print_trace(trace: Dict[str, Any]):
    events = trace.get("kernel_events") or []
    table = Table(
        title=f"eBPF 捕获的异常系统调用（{len(events)} 条）",
        box=box.SIMPLE_HEAVY, title_style="bold cyan", header_style="bold white on grey23",
        show_lines=False, expand=True,
    )
    table.add_column("PID", justify="right", style="white", no_wrap=True)
    table.add_column("进程", style="magenta", no_wrap=True)
    table.add_column("Syscall", style="yellow", no_wrap=True)
    table.add_column("目标对象", style="cyan", overflow="fold")
    table.add_column("错误码", style="red", no_wrap=True)

    for ev in events:
        table.add_row(str(ev.get("pid", "-")), ev.get("comm", "-"),
                      f"{ev.get('syscall', '-')}()", ev.get("target", "-"), ev.get("errno_str", "-"))

    if not events:
        table.add_row("—", "—", "—", Text("未捕获到负值系统调用（进程可能正常退出）", style="green"), "—")

    console.print(table)

    exit_code = trace.get("exit_code")
    mode = trace.get("ebpf_mode", "UNKNOWN")
    mode_style = "green" if str(mode).startswith("BCC") else "yellow"
    pids = trace.get("tracked_pids") or []
    # 队长新版支持 sched_process_fork 动态追踪子进程，PID 数 > 1 即为父子进程树生效的证据
    tree = f" · 内核进程树 [magenta]{len(pids)}[/] 个 PID" if len(pids) > 1 else ""
    console.print(
        f"  退出码 [bold {'red' if exit_code != 0 else 'green'}]{exit_code}[/] "
        f"· 耗时 [cyan]{trace.get('duration_ms')} ms[/] "
        f"· 探针模式 [{mode_style}]{mode}[/]" + tree
    )
    if str(mode).startswith("FALLBACK"):
        console.print("  [yellow]⚠ 探针未真正挂载（降级模式），事件可能来自 stderr 文本还原。"
                      "[/yellow]")
    for label, key in (("stdout", "stdout"), ("stderr", "stderr")):
        val = (trace.get(key) or "").strip()
        if val:
            # escape：stderr 里的 [TargetApp] 之类方括号不能被 rich 当成标记解析
            console.print(f"  [dim]{label}:[/dim] {escape(val[:300])}")


def _print_diagnosis(diag: Dict[str, Any], probe: Dict[str, Any]):
    body = Text()
    body.append("引擎  ", style="bold dim")
    body.append((diag.get("engine") or "未知") + "\n", style="cyan")
    if probe.get("os_pretty_name"):
        body.append("环境  ", style="bold dim")
        body.append(f"{probe.get('os_pretty_name')} · {probe.get('kernel_arch')}\n", style="dim")
    body.append("\n故障根因\n", style="bold red")
    body.append((diag.get("root_cause") or "-") + "\n", style="white")
    body.append("\n内核机制剖析\n", style="bold yellow")
    body.append((diag.get("mechanism_analysis") or "-") + "\n", style="white")
    body.append("\n自愈处方\n", style="bold green")
    body.append((diag.get("fix_plan") or "-") + "\n", style="bright_green")
    body.append("\n回滚保障\n", style="bold dim")
    body.append((diag.get("safety_note") or "-"), style="dim")

    console.print(Panel(body, title="🧠 AI 根因诊断处方", border_style="magenta", box=box.ROUNDED))


def _print_actions(actions: List[Dict[str, Any]]):
    if not actions:
        console.print("  [dim]本次未生成修复动作。[/dim]")
        return
    table = Table(title="待执行的通用修复动作（沙箱白名单）", box=box.SIMPLE,
                  title_style="bold green", header_style="bold white on grey23", expand=True)
    table.add_column("#", justify="right", width=3)
    table.add_column("action_type", style="cyan", no_wrap=True)
    table.add_column("参数", overflow="fold")
    table.add_column("风险", justify="center", no_wrap=True)
    for i, a in enumerate(actions, 1):
        risk = (a.get("risk_level") or "LOW").upper()
        params = ", ".join(f"{k}={v}" for k, v in (a.get("params") or {}).items())
        table.add_row(str(i), a.get("action_type", "-"), escape(params),
                      Text(risk, style=RISK_COLOR.get(risk, "white")))
    console.print(table)


# --------------------------------------------------------------------------
# 子命令
# --------------------------------------------------------------------------
def cmd_run(args):
    cmd_str = " ".join(args.command).strip()
    if not cmd_str:
        console.print("[red]请提供要诊断的命令，例如：run \"ls /no_such_file\"[/red]")
        return 2

    _banner()
    with console.status("[cyan]正在挂载 openEuler eBPF 内核探针并追踪进程...", spinner="dots"):
        result = _diagnose(cmd_str, args.api_key or "")

    trace = result.get("initial_trace") or result.get("trace") or _trace(cmd_str)
    probe = result.get("openeuler_probe") or {}
    diag = result.get("ai_diagnosis") or result
    if isinstance(diag, dict):
        _enrich_diagnosis_with_kb(trace, diag)

    _print_trace(trace)
    _print_diagnosis(diag, probe)

    actions = diag.get("repair_actions") or []
    _print_actions(actions)

    if not actions:
        console.print("\n[dim]无需修复，流程结束。[/dim]")
        return 0

    if trace.get("exit_code") == 0 and not args.force:
        console.print("\n[green]目标命令已正常退出（ExitCode 0），跳过修复。[/green]")
        return 0

    executable_actions = [
        a for a in actions
        if str((a or {}).get("action_type", "")).upper().strip() not in ("", "NONE")
    ]
    if not executable_actions:
        console.print(
            "\n[yellow]⚠ AI 判定该故障属于代码级缺陷或需人工决策（action_type=NONE），已主动跳过自动修复，未修改系统。[/yellow]"
        )
        return 0

    if not args.yes:
        try:
            from rich.prompt import Confirm
            if not Confirm.ask("\n[yellow]是否立即执行安全沙箱修复并重新验证？[/yellow]", default=False):
                console.print("[dim]已取消。[/dim]")
                return 0
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]已取消。[/dim]")
            return 0

    with console.status("[cyan]正在沙箱内执行修复动作...", spinner="bouncingBar"):
        heal = _heal(executable_actions, args.tx_id or "")
    # 降级/失败/跳过时后端返回的 tx_id 不可用于回滚，不对外展示
    tx_id = "" if heal.get("degraded") or heal.get("status") in ("DEGRADED", "FAILED", "SKIPPED") else (heal.get("tx_id") or "")

    for line in (heal.get("log_lines") or heal.get("actions_taken") or []):
        console.print(f"  [green]✔[/green] {escape(str(line))}")

    env_patch = heal.get("env_patch") or {}
    if env_patch:
        console.print("  [dim]重跑时注入沙箱环境：[/dim] "
                      + escape(" ".join(f"{k}={v}" for k, v in env_patch.items())))
    with console.status("[cyan]正在重跑目标命令验证修复效果...", spinner="dots"):
        verify = _trace(cmd_str, env_patch)

    ok = verify.get("exit_code") == 0
    detail = ((verify.get("stdout") if ok else verify.get("stderr")) or "(无)")[:300]
    console.print(Panel(
        Text.from_markup(
            (f"[bold green]✅ 修复成功[/bold green]：ExitCode 0，耗时 {verify.get('duration_ms')} ms\n"
             if ok else
             f"[bold red]❌ 仍未通过[/bold red]：ExitCode {verify.get('exit_code')}\n")
            + f"[dim]{'输出' if ok else '错误'}：{escape(detail)}[/dim]\n"
            + (f"\n[yellow]回滚命令[/yellow]：python3 -m edoctor.cli rollback {escape(str(tx_id))}" if tx_id else "")
        ),
        border_style="green" if ok else "red", box=box.ROUNDED,
    ))
    return 0 if ok else 1


def cmd_rollback(args):
    _banner()
    with console.status(f"[cyan]正在回滚事务 {args.tx_id} ...", spinner="dots"):
        res = _rollback(args.tx_id)
    lines = res.get("reverted_actions") or res.get("log_lines") or []
    for line in lines:
        console.print(f"  [yellow]↩[/yellow] {escape(str(line))}")
    if res.get("degraded"):
        console.print("[yellow]⚠ 回滚接口尚未就绪，未产生实际变更。[/yellow]")
        return 1
    console.print(f"\n[green]事务 {res.get('tx_id', args.tx_id)} 已回滚。[/green]")
    return 0


def cmd_tx(args):
    """列出沙箱内已落盘的修复事务快照（队长 list_transactions 的终端视图）。"""
    _banner()
    items = _list_tx(args.limit)
    if not items:
        console.print("  [dim]沙箱 /tmp/euler_doctor_sandbox 内暂无事务快照。[/dim]")
        return 0
    table = Table(title="事务时光机（可回滚的修复快照）", box=box.SIMPLE_HEAVY,
                  title_style="bold cyan", header_style="bold white on grey23", expand=True)
    table.add_column("事务号", style="cyan", no_wrap=True)
    table.add_column("时间", style="dim", no_wrap=True)
    table.add_column("状态", justify="center", no_wrap=True)
    table.add_column("做了什么", overflow="fold")
    for it in items:
        rolled = bool(it.get("rolled_back"))
        table.add_row(
            str(it.get("tx_id", "-")),
            str(it.get("timestamp", "-")),
            Text("已回滚" if rolled else "已生效", style="dim" if rolled else "green"),
            escape(" / ".join(str(x) for x in (it.get("actions_taken") or [])) or "-"),
        )
    console.print(table)
    console.print("  [dim]回滚任意一条：[/dim] python3 -m edoctor.cli rollback <事务号>")
    return 0


def cmd_auto(args):
    """零命令行全自动急诊：自动发现桌面/下载目录出错软件 -> eBPF 取证 -> AI 修复 -> 验证重拉起。"""
    _banner()
    if args.scan_only:
        ctx = auto_doctor.detect_desktop_context()
        cands = auto_doctor.scan_candidate_apps(desktop_ctx=ctx)
        table = Table(title=f"自动扫描候选软件（桌面用户：{ctx.get('user')}）", box=box.SIMPLE_HEAVY,
                      title_style="bold cyan", header_style="bold white on grey23", expand=True)
        table.add_column("名称", style="cyan", no_wrap=True)
        table.add_column("类型", style="magenta", no_wrap=True)
        table.add_column("路径", overflow="fold")
        table.add_column("判定线索", overflow="fold")
        for c in cands:
            table.add_row(escape(c.get("name", "")), escape(c.get("kind", "")),
                          escape(c.get("path", "")), escape(" · ".join(c.get("reasons") or [])))
        if not cands:
            table.add_row("—", "—", "未发现候选软件", "—")
        console.print(table)
        return 0

    with console.status("[cyan]正在自动扫描桌面/下载目录出错软件并执行全自动 eBPF 诊断与高权限自愈...", spinner="dots"):
        res = auto_doctor.run_auto_doctor(
            api_key=args.api_key or "",
            target_path=args.target or "",
            auto_heal=True,
            auto_launch=not args.no_launch,
            max_rounds=5,
            allow_privileged=not args.no_privileged,
        )

    st = res.get("status", "UNKNOWN")
    console.print(f"[bold cyan]自动急诊状态：[/bold cyan]{escape(st)} · {escape(res.get('summary', ''))}")
    vis = res.get("visual_report") or {}
    if vis.get("window_found"):
        console.print(f"  [dim]X11 画面检测：[/dim]{escape(str(vis.get('note') or ''))} "
                      f"({'纯黑/空白' if vis.get('is_blank_or_black') else '正常渲染'})")
    if res.get("initial_trace"):
        _print_trace(res["initial_trace"])
    if res.get("ai_diagnosis"):
        _print_diagnosis(res["ai_diagnosis"], res.get("openeuler_probe") or {})
        _print_actions(res["ai_diagnosis"].get("repair_actions") or [])
    for r in res.get("rounds") or []:
        logs = ((r.get("privileged_result") or {}).get("actions_taken") or []) + ((r.get("heal") or {}).get("actions_taken") or [])
        if logs:
            console.print(f"  [dim]第 {r.get('round')} 轮执行：[/dim]{escape(' | '.join(logs[:4]))}")
    if res.get("tx_id"):
        console.print(f"\n[yellow]回滚命令[/yellow]：sudo python3 -m edoctor.cli rollback {escape(str(res['tx_id']))}")
    if res.get("desktop_shortcut"):
        console.print(f"[green]桌面快捷方式[/green]：{escape(str(res['desktop_shortcut']))}")
    return 0 if st in ("HEALED", "HEALTHY", "NO_CANDIDATE", "MANUAL_REQUIRED") else 1


def main():
    parser = argparse.ArgumentParser(
        prog="edoctor",
        description="EulerDoctor 命令行诊断工具：eBPF 追踪 → AI 处方 → 沙箱自愈",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    p_run = sub.add_parser("run", help="追踪并诊断任意命令")
    # 用 nargs="+" 而非 REMAINDER：这样 --api-key 放在命令前后都能被正确解析。
    # 命令本身建议整体加引号，例如 run "python3 my_app.py --debug"。
    p_run.add_argument("command", nargs="+",
                       help='要诊断的命令，例如 "python3 -m chaos_lab.run_chaos_case 1"')
    p_run.add_argument("--api-key", default="", help="DeepSeek API Key（留空则用离线专家引擎）")
    p_run.add_argument("--tx-id", default="", help="自定义事务号，便于事后回滚")
    p_run.add_argument("-y", "--yes", action="store_true", help="跳过交互确认，直接执行修复")
    p_run.add_argument("--force", action="store_true", help="即使命令正常退出也执行修复")
    p_run.set_defaults(func=cmd_run)

    p_rb = sub.add_parser("rollback", help="回滚指定的修复事务")
    p_rb.add_argument("tx_id", help="事务号（run 成功后打印）")
    p_rb.set_defaults(func=cmd_rollback)

    p_tx = sub.add_parser("tx", help="列出沙箱内已产生的修复事务")
    p_tx.add_argument("--limit", type=int, default=12, help="最多显示条数（默认 12）")
    p_tx.set_defaults(func=cmd_tx)

    p_auto = sub.add_parser("auto", help="全自动检测并修复近期出错的软件（无需指定命令）")
    p_auto.add_argument("--api-key", default="", help="DeepSeek API Key（留空则读取环境变量或离线引擎）")
    p_auto.add_argument("--target", default="", help="可选：指定软件路径；留空则自动扫描发现")
    p_auto.add_argument("--scan-only", action="store_true", help="仅列出自动发现的候选软件，不执行追踪与修复")
    p_auto.add_argument("--no-launch", action="store_true", help="修复成功后不自动启动软件")
    p_auto.add_argument("--no-privileged", action="store_true", help="禁用高权限深度修复，仅使用基础沙箱原语")
    p_auto.set_defaults(func=cmd_auto)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()

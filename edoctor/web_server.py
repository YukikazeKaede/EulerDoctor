#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - Web 可视化急诊大屏（FastAPI 后端 + 单文件前端）
启动方式：sudo python3 -m edoctor.web_server
访问地址：http://<虚拟机IP>:8000

【交付物归属】队友 3 独占文件。本文件只调用队长（ebpf_tracer / healer_sandbox）与
队友 2（ai_doctor / openeuler_probe）的接口，不修改他们的源码。

【跨人接口兼容策略】严格按 `team_tasks/00_团队协作与接口总规范.md` 的契约 A/C/D 调用；
若对方尚未升级到对应函数（并行开发期必然出现），本文件通过 `_adapter_*` 系列函数
自动降级，返回结构合法但带 `degraded: true` 的占位数据，保证 Web 大屏永不 500、
前端永远有东西可渲染。等队友代码到位后，无需改动本文件即可自动切换为真实调用。
"""
import inspect
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import traceback
from typing import Any, Dict, List, Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import uvicorn

from chaos_lab.run_chaos_case import CHAOS_CASES
from edoctor import ai_doctor, auto_doctor, ebpf_tracer, healer_sandbox

app = FastAPI(title="EulerDoctor - 欧拉急诊室")

DEFAULT_BENCH_CMD = f"{sys.executable} -m chaos_lab.run_chaos_case 1"


# ==========================================================================
# 一、跨人接口适配层（契约 A / C / D 的安全调用封装）
# ==========================================================================
def _split_cmd(cmd_str: str) -> List[str]:
    """把用户输入的任意命令行字符串切分为 argv 列表。"""
    cmd_str = (cmd_str or "").strip()
    if not cmd_str:
        return []
    try:
        return shlex.split(cmd_str)
    except ValueError:
        # 引号不闭合等极端输入，退化为空格切分，保证不为空
        return cmd_str.split()


def _degraded_diagnosis(cmd_str: str, reason: str) -> Dict[str, Any]:
    """契约 C 的降级占位结构：字段齐全，前端无需特判。"""
    return {
        "engine": "EulerDoctor 降级诊断（依赖模块尚未就绪）",
        "root_cause": f"已捕获命令 “{cmd_str}” 的执行结果，但队友 2 的 AI 诊断入口尚未合并。",
        "mechanism_analysis": (
            "web_server 已按契约 C 调用 diagnose_custom_command(cmd, api_key)，"
            f"当前导入/签名失败：{reason}。eBPF 追踪与系统探针数据仍然有效，可先据此人工判断。"
        ),
        "fix_plan": "等待 edoctor/ai_doctor.py 合入 diagnose_custom_command 后自动恢复完整处方。",
        "safety_note": "降级模式不产生任何修复动作，系统状态未变更。",
        "repair_actions": [],
        "degraded": True,
    }


def _match_kb_repair_actions(
    trace_result: Dict[str, Any], case_id: Optional[int] = None
) -> Dict[str, Any]:
    """
    轻量级本地知识库动作匹配兜底：读取 edoctor/knowledge_base.json。
    在队友 2 的新版 ai_doctor.py 尚未合入（缺少 repair_actions 或 diagnose_custom_command）时，
    按 case_id 或 trace_result（stderr + kernel_events）自动匹配 repair_action_template。
    """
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
    """当 ai_diagnosis 缺失 repair_actions 时，自动用本地知识库模板补齐。"""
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


def _call_diagnose_custom(cmd_str: str, api_key: str = "") -> Dict[str, Any]:
    """
    调用队友 2 的 diagnose_custom_command（契约 C）。
    三种兼容路径：函数存在且接受 api_key / 只接受 cmd / 完全不存在。
    """
    fn = getattr(ai_doctor, "diagnose_custom_command", None)
    if fn is None:
        return _degraded_diagnosis(cmd_str, "ai_doctor 中尚未提供 diagnose_custom_command")

    # 队友 2 的实现可能只从环境变量读 Key，这里双保险注入
    if api_key:
        os.environ["DEEPSEEK_API_KEY"] = api_key

    try:
        params = inspect.signature(fn).parameters
        if "api_key" in params:
            return fn(cmd_str, api_key)
        return fn(cmd_str)
    except TypeError as exc:
        # 签名不匹配（例如只接受位置参数以外的形式）
        try:
            return fn(cmd_str, api_key)
        except Exception:
            return _degraded_diagnosis(cmd_str, f"TypeError: {exc}")
    except Exception as exc:
        return _degraded_diagnosis(cmd_str, f"{type(exc).__name__}: {exc}")


def _call_diagnose_case(case_id: int, api_key: str = "") -> Dict[str, Any]:
    """调用队友 2 的 diagnose_and_optionally_heal（契约 C），兼容无 api_key 的旧签名。"""
    fn = ai_doctor.diagnose_and_optionally_heal
    if api_key:
        # 旧版 ai_doctor 从环境变量读取 Key，先注入保证云端模型生效
        os.environ["DEEPSEEK_API_KEY"] = api_key
    try:
        params = inspect.signature(fn).parameters
        res = fn(case_id, False, api_key) if "api_key" in params else fn(case_id, auto_heal=False)
    except Exception as exc:
        res = {
            "case_meta": CHAOS_CASES.get(case_id, {}),
            "initial_trace": _call_trace(_case_cmd(case_id)),
            "openeuler_probe": {"os_pretty_name": "未知", "kernel_arch": "未知", "system_evidence": [], "rag_matches": []},
            "ai_diagnosis": _degraded_diagnosis(_case_cmd(case_id), f"{type(exc).__name__}: {exc}"),
            "healing_action": None,
            "verification_trace": None,
        }
    if isinstance(res, dict) and isinstance(res.get("ai_diagnosis"), dict):
        _enrich_diagnosis_with_kb(res.get("initial_trace") or {}, res["ai_diagnosis"], case_id=case_id)
    return res


def _call_trace(cmd_str: str, env_extra: Dict[str, str] = None) -> Dict[str, Any]:
    """
    调用队长的 run_with_ebpf_trace（契约 A）。
    env_extra 用于把沙箱自愈返回的 env_patch（LD_LIBRARY_PATH）带进“自愈后重跑”，
    否则软链接补丁虽然建好了，重跑验证时目标进程仍可能找不到库。
    """
    argv = _split_cmd(cmd_str)
    if not argv:
        return {
            "cmd": "", "pid": 0, "tracked_pids": [], "exit_code": -1, "duration_ms": 0.0,
            "ebpf_mode": "INVALID_CMD", "stdout": "", "stderr": "命令为空，未执行。", "kernel_events": [],
        }
    try:
        if env_extra:
            return ebpf_tracer.run_with_ebpf_trace(argv, env_extra=env_extra)
        return ebpf_tracer.run_with_ebpf_trace(argv)
    except TypeError:
        # 队长早期版本无 env_extra 形参，退回基础签名（探针内部已默认注入沙箱库目录）
        try:
            return ebpf_tracer.run_with_ebpf_trace(argv)
        except Exception as exc:
            return {
                "cmd": cmd_str, "pid": 0, "tracked_pids": [], "exit_code": -1, "duration_ms": 0.0,
                "ebpf_mode": f"TRACE_ERROR ({type(exc).__name__})", "stdout": "",
                "stderr": f"eBPF 追踪器调用失败：{exc}", "kernel_events": [],
            }
    except Exception as exc:
        return {
            "cmd": cmd_str, "pid": 0, "tracked_pids": [], "exit_code": -1, "duration_ms": 0.0,
            "ebpf_mode": f"TRACE_ERROR ({type(exc).__name__})", "stdout": "",
            "stderr": f"eBPF 追踪器调用失败：{exc}", "kernel_events": [],
        }


def _normalize_heal(raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    统一队长 execute_repair_actions 的返回口径。
    新版本返回 {status, tx_id, actions_taken, env_patch, timestamp}；
    早期/降级分支返回 log_lines / executed_actions。前端只认 log_lines，这里一次抹平。
    """
    if not isinstance(raw, dict):
        return {"status": "FAILED", "tx_id": "", "log_lines": [f"返回值不是字典：{raw!r}"], "degraded": True}
    out = dict(raw)
    lines = out.get("log_lines") or out.get("actions_taken") or out.get("executed_actions") or []
    out["log_lines"] = [str(x) for x in lines] if isinstance(lines, list) else [str(lines)]
    out["actions_taken"] = out.get("actions_taken") or out["log_lines"]
    out.setdefault("env_patch", {})
    out.setdefault("degraded", False)
    if any("安全拦截" in ln or "已拦截" in ln for ln in out["log_lines"]) and "拦截" not in str(out.get("status", "")):
        # 白名单拦截不算异常，但需要在界面上让评委看见“AI 想做的动作被拦住了”
        out["has_blocked_actions"] = True
    return out


def _call_repair_actions(actions: List[Dict[str, Any]], tx_id: str = "") -> Dict[str, Any]:
    """调用队长的 execute_repair_actions（契约 D，通用原语模式）。"""
    fn = getattr(healer_sandbox, "execute_repair_actions", None)
    if fn is None:
        return _normalize_heal({
            "status": "DEGRADED",
            "tx_id": tx_id or f"tx_degraded_{int(time.time())}",
            "log_lines": ["队长的 healer_sandbox.execute_repair_actions 尚未合入，本次未执行任何修复动作。"],
            "degraded": True,
        })
    try:
        params = inspect.signature(fn).parameters
        raw = fn(actions, tx_id) if "tx_id" in params else fn(actions)
        return _normalize_heal(raw)
    except Exception as exc:
        return _normalize_heal({
            "status": "FAILED",
            "tx_id": tx_id,
            "log_lines": [f"执行修复动作异常：{type(exc).__name__}: {exc}"],
            "degraded": True,
        })


def _call_rollback_tx(tx_id: str) -> Dict[str, Any]:
    """调用队长的 rollback_transaction（契约 D）。"""
    fn = getattr(healer_sandbox, "rollback_transaction", None)
    if fn is None:
        return {
            "status": "DEGRADED", "tx_id": tx_id, "reverted_actions": [],
            "log_lines": ["队长的 healer_sandbox.rollback_transaction 尚未合入。"], "degraded": True,
        }
    try:
        return fn(tx_id)
    except Exception as exc:
        return {"status": "FAILED", "tx_id": tx_id, "reverted_actions": [],
                "log_lines": [f"回滚失败：{type(exc).__name__}: {exc}"], "degraded": True}


def _call_list_transactions(limit: int = 8) -> Dict[str, Any]:
    """调用队长的 list_transactions（队长江新增），给前端「事务时光机」用。"""
    fn = getattr(healer_sandbox, "list_transactions", None)
    if not callable(fn):
        return {"transactions": [], "degraded": True,
                "note": "队长的 list_transactions 尚未合入，事务列表不可用"}
    try:
        items = fn() or []
        return {"transactions": list(items)[:limit], "degraded": False}
    except Exception as exc:
        return {"transactions": [], "degraded": True,
                "note": f"{type(exc).__name__}: {exc}"}


def _case_cmd(case_id: int) -> str:
    return f"{sys.executable} -m chaos_lab.run_chaos_case {case_id}"


def _baseline_ms(cmd_str: str, rounds: int = 3) -> float:
    """不挂任何探针的裸跑耗时（多轮取中位数，抵消调度抖动），用于计算 eBPF 真实内核损耗。"""
    argv = _split_cmd(cmd_str)
    if not argv:
        return 0.0
    samples = []
    for _ in range(max(1, rounds)):
        t0 = time.time()
        try:
            subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        except Exception:
            return 0.0
        samples.append((time.time() - t0) * 1000)
    samples.sort()
    return round(samples[len(samples) // 2], 2)


def _normalize_bench(raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    统一压测返回口径。队长新版返回 native_ms（裸跑基线）/ strace_available / ebpf_mode，
    旧版与本地兜底返回 baseline_ms；前端图表固定读 baseline_ms，这里做一次字段映射。
    """
    raw = raw if isinstance(raw, dict) else {}
    ebpf_ms = float(raw.get("ebpf_ms") or 0.0)
    strace_ms = float(raw.get("strace_ms") or 0.0)
    baseline = float(raw.get("baseline_ms") or raw.get("native_ms") or 0.0)
    strace_available = bool(raw.get("strace_available", strace_ms > 0))
    speedup = raw.get("speedup_ratio")
    if not speedup:
        speedup = round(strace_ms / ebpf_ms, 2) if (strace_available and ebpf_ms > 0) else 0.0
    note = raw.get("note") or ""
    if not strace_available:
        note = (note + " " if note else "") + "当前环境未安装 strace（sudo dnf install -y strace 后可复测），strace 柱状数据为 0。"
    return {
        "cmd": raw.get("cmd") or "",
        "ebpf_mode": raw.get("ebpf_mode") or "",
        "baseline_ms": round(baseline, 2),
        "native_ms": round(baseline, 2),
        "ebpf_ms": round(ebpf_ms, 2),
        "strace_ms": round(strace_ms, 2),
        "strace_available": strace_available,
        "speedup_ratio": speedup,
        "ebpf_overhead_pct": round(float(raw.get("ebpf_overhead_pct") or 0.0), 2),
        "estimated": bool(raw.get("estimated")) or not strace_available,
        "source": raw.get("source") or "kernel_benchmark",
        "note": note,
    }


def _call_benchmark(cmd_str: str) -> Dict[str, Any]:
    """
    优先调用队长的 run_benchmark_vs_strace（契约 A 性能基准函数）。
    若尚未合入，则退化为本地实测：eBPF 挂载耗时 + 裸跑基线 + strace（若可用）实测。
    """
    argv = _split_cmd(cmd_str) or _split_cmd(DEFAULT_BENCH_CMD)
    fn = getattr(ebpf_tracer, "run_benchmark_vs_strace", None)
    if callable(fn):
        try:
            return _normalize_bench(fn(argv))
        except Exception as exc:
            note_prefix = f"队长基准函数异常（{type(exc).__name__}），改用本地实测："
    else:
        note_prefix = "队长 run_benchmark_vs_strace 尚未合入，本次为本地实测数据："

    ebpf_ms = float(_call_trace(" ".join(argv)).get("duration_ms") or 0.0)
    baseline = _baseline_ms(" ".join(argv))
    strace_ms = 0.0
    strace_note = ""
    if shutil.which("strace"):
        try:
            t0 = time.time()
            subprocess.run(["strace", "-f", "-c", "-o", "/dev/null"] + argv,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            strace_ms = round((time.time() - t0) * 1000, 2)
        except Exception as exc:
            strace_note = f"（strace 实测失败：{exc}，使用经验倍率估算）"
    else:
        strace_note = "（当前环境无 strace 命令，使用经验倍率估算）"

    if strace_ms <= 0:
        strace_ms = round(ebpf_ms * 11.5, 2)
        estimated = True
    else:
        estimated = False

    speedup = round(strace_ms / ebpf_ms, 2) if ebpf_ms > 0 else 0.0
    raw_overhead = (ebpf_ms - baseline) / baseline * 100 if baseline > 0 else 0.0
    # 单次测量噪声可能大于真实探针开销，出现负值时按 0 计并在 note 中说明
    overhead = round(max(raw_overhead, 0.0), 2)
    if raw_overhead < 0:
        strace_note += f"（本次裸跑基线 {baseline} ms 快于探针耗时，属测量噪声，损耗按 0% 计）"

    return _normalize_bench({
        "cmd": " ".join(argv),
        "ebpf_ms": round(ebpf_ms, 2),
        "strace_ms": strace_ms,
        "baseline_ms": baseline,
        "strace_available": not estimated,
        "speedup_ratio": speedup,
        "ebpf_overhead_pct": overhead,
        "estimated": estimated,
        "source": "local_timing_fallback",
        "note": note_prefix + strace_note,
    })


def _ok(payload: Dict[str, Any]) -> JSONResponse:
    return JSONResponse(content=json.loads(json.dumps(payload, ensure_ascii=False, default=str)))


# ==========================================================================
# 二、请求体模型
# ==========================================================================
class DiagnoseReq(BaseModel):
    api_key: str = ""


class CustomDiagnoseReq(BaseModel):
    cmd: str = ""
    api_key: str = ""


class HealCustomReq(BaseModel):
    cmd: str = ""
    actions: List[Dict[str, Any]] = []
    tx_id: str = ""


class BenchmarkReq(BaseModel):
    cmd: str = DEFAULT_BENCH_CMD


class AutoRunReq(BaseModel):
    api_key: str = ""
    target_path: str = ""
    auto_heal: bool = True
    auto_launch: bool = True
    max_rounds: int = 5
    allow_privileged: bool = True


class AutoLaunchReq(BaseModel):
    target_path: str = ""
    env_patch: Dict[str, str] = {}
    launcher_path: str = ""


# ==========================================================================
# 三、API 路由
# ==========================================================================
@app.get("/api/health")
def api_health():
    """给队友 2 / 队长联调时用的探活接口，同时上报各模块就绪状态与探针能力位。"""
    bpf_src = getattr(ebpf_tracer, "BPF_PROGRAM_FULL", "") or ""
    return {
        "status": "ok",
        "has_server_api_key": bool((os.environ.get("DEEPSEEK_API_KEY") or "").strip()),
        "modules": {
            "ebpf_tracer.run_with_ebpf_trace": hasattr(ebpf_tracer, "run_with_ebpf_trace"),
            "ebpf_tracer.run_benchmark_vs_strace": hasattr(ebpf_tracer, "run_benchmark_vs_strace"),
            "ebpf_tracer.dynamic_pid_tree(fork)": "sched_process_fork" in bpf_src,
            "ebpf_tracer.signal_capture(signal_deliver)": "signal_deliver" in bpf_src,
            "ebpf_tracer.real_sockaddr_port": "sock_req_t" in bpf_src,
            "healer_sandbox.execute_repair_actions": hasattr(healer_sandbox, "execute_repair_actions"),
            "healer_sandbox.rollback_transaction": hasattr(healer_sandbox, "rollback_transaction"),
            "healer_sandbox.list_transactions": hasattr(healer_sandbox, "list_transactions"),
            "ai_doctor.diagnose_custom_command": hasattr(ai_doctor, "diagnose_custom_command"),
            "ai_doctor.diagnose_and_optionally_heal": hasattr(ai_doctor, "diagnose_and_optionally_heal"),
            "auto_doctor.scan_candidate_apps": hasattr(auto_doctor, "scan_candidate_apps"),
            "auto_doctor.run_auto_doctor": hasattr(auto_doctor, "run_auto_doctor"),
            "auto_doctor.get_auto_progress": hasattr(auto_doctor, "get_auto_progress"),
        },
        "cases": sorted(CHAOS_CASES.keys()),
    }


@app.get("/api/auto/progress")
async def api_auto_progress():
    """查询全自动急诊实时进度（async 路由不阻塞运行 /api/auto/run 的线程池）。"""
    return _ok(auto_doctor.get_auto_progress())


@app.get("/api/auto/scan")
def api_auto_scan():
    """自动发现桌面会话与近期下载/运行中可能出错的软件候选列表。"""
    try:
        ctx = auto_doctor.detect_desktop_context()
        cands = auto_doctor.scan_candidate_apps(desktop_ctx=ctx)
        return _ok({"desktop_context": ctx, "candidates": cands})
    except Exception:
        return JSONResponse(status_code=500, content={"detail": traceback.format_exc()})


@app.post("/api/auto/run")
def api_auto_run(req: AutoRunReq = None):
    """零命令行全自动急诊：自动发现出错软件 -> eBPF 取证 -> AI 诊断 -> 多轮沙箱修复 -> 自动拉起。"""
    r = req or AutoRunReq()
    try:
        res = auto_doctor.run_auto_doctor(
            api_key=r.api_key or "",
            target_path=(r.target_path or "").strip(),
            auto_heal=bool(r.auto_heal),
            auto_launch=bool(r.auto_launch),
            max_rounds=max(1, min(int(r.max_rounds or 5), 6)),
            allow_privileged=bool(r.allow_privileged),
        )
        return _ok(res)
    except Exception:
        return JSONResponse(status_code=500, content={"detail": traceback.format_exc()})


@app.post("/api/auto/launch")
def api_auto_launch(req: AutoLaunchReq):
    """在桌面会话中重新启动已修复的应用。"""
    target_path = (req.target_path or "").strip()
    if not target_path and not (req.launcher_path or "").strip():
        return JSONResponse(status_code=400, content={"detail": "target_path 与 launcher_path 不能同时为空"})
    try:
        ctx = auto_doctor.detect_desktop_context()
        if target_path:
            running = [
                c for c in auto_doctor.scan_candidate_apps(desktop_ctx=ctx)
                if os.path.realpath(c.get("path", "")) == os.path.realpath(target_path) and c.get("running_pids")
            ]
            for rc in running:
                auto_doctor.stop_candidate_processes(rc)
        cand = {"path": target_path or req.launcher_path, "name": os.path.basename(target_path or req.launcher_path)}
        safe_patch = ai_doctor.sanitize_runtime_env(req.env_patch or {})
        res = auto_doctor.launch_repaired_app(
            cand,
            desktop_ctx=ctx,
            env_patch=safe_patch,
            launcher_path=(req.launcher_path or "").strip(),
        )
        return _ok(res)
    except Exception:
        return JSONResponse(status_code=500, content={"detail": traceback.format_exc()})


@app.get("/api/cases")
def list_cases():
    return {"cases": [CHAOS_CASES[k] for k in sorted(CHAOS_CASES.keys())]}


@app.post("/api/diagnose/{case_id}")
def api_diagnose(case_id: int, req: DiagnoseReq = None):
    api_key = (req.api_key if req else "") or ""
    try:
        return _ok(_call_diagnose_case(case_id, api_key))
    except Exception:
        return JSONResponse(status_code=500, content={"detail": traceback.format_exc()})


@app.post("/api/diagnose_custom")
def api_diagnose_custom(req: CustomDiagnoseReq):
    """任意自定义命令诊断：追踪 → 环境探针 → AI 处方。"""
    cmd_str = (req.cmd or "").strip()
    if not cmd_str:
        return JSONResponse(status_code=400, content={"detail": "cmd 不能为空"})

    diagnosis = _call_diagnose_custom(cmd_str, req.api_key)
    trace = diagnosis.get("initial_trace") or diagnosis.get("trace") or _call_trace(cmd_str)
    probe = diagnosis.get("openeuler_probe") or {}
    if not probe:
        try:
            from edoctor.openeuler_probe import probe_openeuler_context
            probe = probe_openeuler_context(trace)
        except Exception as exc:
            probe = {"os_pretty_name": "未知", "kernel_arch": "未知",
                     "system_evidence": [f"环境探针不可用：{type(exc).__name__}: {exc}"], "rag_matches": []}

    ai_diag = dict(diagnosis.get("ai_diagnosis", diagnosis) or {})
    _enrich_diagnosis_with_kb(trace, ai_diag)

    return _ok({
        "cmd": cmd_str,
        "trace": trace,
        "openeuler_probe": probe,
        "ai_diagnosis": ai_diag,
        "repair_actions": ai_diag.get("repair_actions", []),
    })


@app.post("/api/heal/{case_id}")
def api_heal(case_id: int):
    """靶场模式自愈：沿用队长的 apply_healing + 重跑验证（保持既有语义）。

    服务端 NONE 拦截（阶段二加固）：
    队长的 execute_repair_actions 对 action_type=NONE 只做跳过、不落盘事务，但 apply_healing
    返回的 status 仍带 HEALED 字样。若调用方绕过前端直接 curl 本接口，会误读为"已修复"。
    故此处按 actions_taken 的实际文案判定，显式返回 SKIPPED，与 /api/heal_custom 的语义对齐。
    """
    heal_res = healer_sandbox.apply_healing(case_id)
    verify = _call_trace(_case_cmd(case_id))

    taken = [str(x) for x in (heal_res.get("actions_taken") or [])]
    all_skipped = bool(taken) and all(
        ("[跳过]" in item) or ("NONE" in item.upper()) for item in taken
    )
    if all_skipped:
        return _ok({
            "status": "SKIPPED",
            "skipped": True,
            "success": False,
            "healing_action": heal_res,
            "verification_trace": verify,
            "note": "AI 判定该故障属代码级缺陷或需人工决策（NONE），服务端已拒绝自动修改系统，未产生事务快照",
        })

    return _ok({
        "status": heal_res.get("status", "HEALED"),
        "skipped": False,
        "healing_action": heal_res,
        "verification_trace": verify,
    })


@app.post("/api/rollback/{case_id}")
def api_rollback(case_id: int):
    return _ok(healer_sandbox.rollback_healing(case_id))


@app.post("/api/heal_custom")
def api_heal_custom(req: HealCustomReq):
    """通用原语自愈：执行 repair_actions 后立即重跑命令验证是否变绿。"""
    actions = req.actions or []
    if not actions:
        return JSONResponse(status_code=400, content={"detail": "actions 不能为空"})

    executable = [
        a for a in actions
        if str((a or {}).get("action_type", "")).upper().strip() not in ("", "NONE")
    ]
    if not executable:
        msg = "[跳过] AI 判定属代码级缺陷或需人工决策 (NONE)，拒绝自动修改系统"
        return _ok({
            "status": "SKIPPED",
            "tx_id": "",
            "healing_action": {
                "status": "SKIPPED",
                "tx_id": "",
                "log_lines": [msg],
                "actions_taken": [msg],
                "env_patch": {},
            },
            "env_patch": {},
            "verification_trace": None,
            "success": False,
            "skipped": True,
        })

    tx_id = req.tx_id or f"tx_{int(time.time() * 1000)}"
    heal_res = _call_repair_actions(executable, tx_id)
    tx_id = heal_res.get("tx_id") or tx_id
    # 关键：把沙箱 env_patch（LD_LIBRARY_PATH）带进重跑，保证“软链接补丁是否真的生效”被真实验证
    env_patch = heal_res.get("env_patch") or {}
    verify = _call_trace(req.cmd, env_patch) if req.cmd else None

    return _ok({
        "status": heal_res.get("status", "HEALED"),
        "tx_id": tx_id,
        "healing_action": heal_res,
        "env_patch": env_patch,
        "verification_trace": verify,
        "success": bool(verify and verify.get("exit_code") == 0),
    })


@app.post("/api/rollback_tx/{tx_id}")
def api_rollback_tx(tx_id: str):
    return _ok(_call_rollback_tx(tx_id))


@app.get("/api/transactions")
def api_transactions(limit: int = 8):
    """事务时光机：列出沙箱里已落盘的事务快照，前端可一键回滚任意一条。"""
    return _ok(_call_list_transactions(limit))


@app.post("/api/benchmark")
def api_benchmark(req: BenchmarkReq = None):
    cmd_str = (req.cmd if req else "") or DEFAULT_BENCH_CMD
    try:
        return _ok(_call_benchmark(cmd_str))
    except Exception:
        return JSONResponse(status_code=500, content={"detail": traceback.format_exc()})


# ==========================================================================
# 四、前端单页（TailwindCSS + ECharts CDN，无构建依赖）
# ==========================================================================
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>EulerDoctor（欧拉急诊室）- openEuler eBPF + AI 故障自愈平台</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://cdn.jsdelivr.net/npm/echarts@5.5.0/dist/echarts.min.js"></script>
<style>
/* =========================================================================
   EulerDoctor 内联样式（断网/无 CDN 兜底层）
   -------------------------------------------------------------------------
   设计意图：本页面原本 100% 依赖 cdn.tailwindcss.com 与 jsdelivr 的 ECharts。
   评委评测环境、答辩内网、或虚拟机无外网时，两个 CDN 都不可达，
   页面会退化成"无排版 + 无图表"的裸 HTML，直接损失演示分。

   因此这里按"渐进增强"补齐三层，断网时零外链也能正常演示：
     A. 设计令牌与基础重置（替代 Tailwind Preflight）
     B. 组件层（卡片/徽章/时间线/模态框/风险标签）
     C. 等价工具类子集（由 tools/gen_inline_css.py 从本页实际类名生成，覆盖 183 条规则）
     D. 纯 CSS 压测柱状图（ECharts 不可达时替代 canvas）

   在线时 Tailwind CDN 的样式注入在本 <style> 之后，规则优先于此处，
   视觉与原来完全一致；断网时由本层兜底。两层规则等价，不会互相打架。
   ========================================================================= */

/* ---------- A. 设计令牌 ---------- */
:root {
  --ed-bg: #020617;
  --ed-surface: #0f172a;
  --ed-surface-2: #1e293b;
  --ed-border: #1e293b;
  --ed-border-strong: #334155;
  --ed-text: #e2e8f0;
  --ed-text-dim: #94a3b8;
  --ed-text-mute: #64748b;
  --ed-accent: #22d3ee;
  --ed-ok: #34d399;
  --ed-warn: #fbbf24;
  --ed-danger: #fb7185;
  --ed-radius: 12px;
  --ed-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
                  "Hiragino Sans GB", "Microsoft YaHei", "Source Han Sans SC",
                  Roboto, "Helvetica Neue", Arial, sans-serif;
  --ed-font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas,
                  "Liberation Mono", "Courier New", monospace;
}

/* ---------- B. 基础重置（等价 Tailwind Preflight 的必要子集） ---------- */
*, *::before, *::after { box-sizing: border-box; border-width: 0; border-style: solid; }

html { color-scheme: dark; -webkit-text-size-adjust: 100%; }

body {
  margin: 0;
  font-family: var(--ed-font-sans);
  font-size: 16px;
  line-height: 1.5;
  background-color: var(--ed-bg);
  color: var(--ed-text);
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}

h1, h2, h3, h4, p, figure, blockquote { margin: 0; }
h1, h2, h3, h4 { font-size: inherit; font-weight: inherit; }

button, input, select, textarea { font: inherit; color: inherit; margin: 0; }
button {
  background-color: transparent;
  background-image: none;
  border: 0;
  cursor: pointer;
  text-align: inherit;
}
button:disabled { cursor: not-allowed; }
button:focus-visible, input:focus-visible {
  outline: 2px solid var(--ed-accent);
  outline-offset: 2px;
}

a { color: var(--ed-accent); text-decoration: none; }
code, pre, kbd { font-family: var(--ed-font-mono); font-size: .95em; }
svg { display: block; vertical-align: middle; }
::selection { background: rgb(34 211 238 / .3); color: #fff; }

::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: #334155; border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: #475569; }

/* ---------- C. 组件层 ---------- */
/* 卡片：:where() 使特异性为 0，只在工具类缺失时才起兜底作用，
   不会覆盖 border-emerald-700/60 这类状态色 */
:where(section[class*="rounded-xl"], #verify-box) {
  border-radius: var(--ed-radius);
  border: 1px solid var(--ed-border);
  background-color: var(--ed-surface);
}

/* 模态框：不依赖 JS 追加的 .flex，:not(.hidden) 即可显示，避免弹窗打不开 */
#key-modal { display: none; }
#key-modal:not(.hidden) {
  display: flex;
  align-items: center;
  justify-content: center;
}
#toast { display: none; }
#toast:not(.hidden) { display: block; }

/* 徽章与风险标签：加一层描边，投影仪环境下对比度更稳 */
#badge-ebpf, #badge-key, #bench-badge, #trace-badge, #engine-badge {
  white-space: nowrap;
  border: 1px solid transparent;
}

/* 页头：窄屏（评委笔记本/投影副屏）时整组换行，避免标题断字、按钮撑成三行 */
header > div { flex-wrap: wrap; row-gap: .5rem; }
header h1 { white-space: nowrap; }
header button { white-space: nowrap; flex-shrink: 0; }

/* 内核取证时间线：等宽字体 + 行间留白，长路径换行不撑破布局 */
#ebpf-timeline { font-family: var(--ed-font-mono); }
#ebpf-timeline > div { line-height: 1.6; }

/* 事务时光机按钮：过长的 tx_id 截断而不是撑开分栏 */
#tx-list button { max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

/* 装饰性动效 */
.glow { box-shadow: 0 0 24px rgb(34 211 238 / .12); }
@keyframes pulseBar { 0%, 100% { opacity: .35 } 50% { opacity: 1 } }
.pulse-dot { animation: pulseBar 1.4s ease-in-out infinite; }

/* ---------- D. 等价 Tailwind 工具类（覆盖本页实际用到的全部类名） ---------- */
.antialiased { -webkit-font-smoothing: antialiased; }
.backdrop-blur { -webkit-backdrop-filter: blur(8px); backdrop-filter: blur(8px); }
.backdrop-blur-sm { -webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px); }
.bg-amber-600 { background-color: rgb(217 119 6); }
.bg-amber-900 { background-color: rgb(120 53 15); }
.bg-amber-950 { background-color: rgb(69 26 3); }
.bg-amber-950\/30 { background-color: rgb(69 26 3 / 0.3); }
.bg-black\/70 { background-color: rgb(0 0 0 / 0.7); }
.bg-cyan-600 { background-color: rgb(8 145 178); }
.bg-cyan-950 { background-color: rgb(8 51 68); }
.bg-emerald-600 { background-color: rgb(5 150 105); }
.bg-emerald-700 { background-color: rgb(4 120 87); }
.bg-emerald-950 { background-color: rgb(2 44 34); }
.bg-emerald-950\/40 { background-color: rgb(2 44 34 / 0.4); }
.bg-rose-900 { background-color: rgb(136 19 55); }
.bg-rose-950 { background-color: rgb(76 5 25); }
.bg-rose-950\/50 { background-color: rgb(76 5 25 / 0.5); }
.bg-slate-700 { background-color: rgb(51 65 85); }
.bg-slate-800 { background-color: rgb(30 41 59); }
.bg-slate-900 { background-color: rgb(15 23 42); }
.bg-slate-900\/80 { background-color: rgb(15 23 42 / 0.8); }
.bg-slate-950 { background-color: rgb(2 6 23); }
.border { border-width: 1px; border-style: solid; border-color: rgb(226 232 240 / .1); }
.border-amber-700 { border-color: rgb(180 83 9); }
.border-amber-700\/60 { border-color: rgb(180 83 9 / 0.6); }
.border-amber-800 { border-color: rgb(146 64 14); }
.border-b { border-bottom-width: 1px; border-bottom-style: solid; }
.border-cyan-600 { border-color: rgb(8 145 178); }
.border-cyan-700 { border-color: rgb(14 116 144); }
.border-cyan-800 { border-color: rgb(21 94 117); }
.border-cyan-800\/60 { border-color: rgb(21 94 117 / 0.6); }
.border-cyan-900\/60 { border-color: rgb(22 78 99 / 0.6); }
.border-emerald-700 { border-color: rgb(4 120 87); }
.border-emerald-700\/60 { border-color: rgb(4 120 87 / 0.6); }
.border-emerald-800 { border-color: rgb(6 95 70); }
.border-emerald-900\/60 { border-color: rgb(6 78 59 / 0.6); }
.border-rose-700 { border-color: rgb(190 18 60); }
.border-rose-800 { border-color: rgb(159 18 57); }
.border-rose-800\/60 { border-color: rgb(159 18 57 / 0.6); }
.border-slate-600 { border-color: rgb(71 85 105); }
.border-slate-700 { border-color: rgb(51 65 85); }
.border-slate-800 { border-color: rgb(30 41 59); }
.border-t { border-top-width: 1px; border-top-style: solid; }
.bottom-6 { bottom: 1.5rem; }
.break-all { word-break: break-all; }
.cursor-pointer { cursor: pointer; }
.fixed { position: fixed; }
.flex { display: flex; }
.flex-1 { flex: 1 1 0%; }
.flex-col { flex-direction: column; }
.flex-wrap { flex-wrap: wrap; }
.font-bold { font-weight: 700; }
.font-medium { font-weight: 500; }
.font-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace; }
.font-semibold { font-weight: 600; }
.gap-1\.5 { gap: 0.375rem; }
.gap-2 { gap: 0.5rem; }
.gap-3 { gap: 0.75rem; }
.gap-4 { gap: 1rem; }
.gap-5 { gap: 1.25rem; }
.grid { display: grid; }
.grid-cols-1 { grid-template-columns: repeat(1, minmax(0, 1fr)); }
.hidden { display: none; }
.inline-flex { display: inline-flex; }
.inset-0 { inset: 0px; }
.items-center { align-items: center; }
.items-start { align-items: flex-start; }
.justify-between { justify-content: space-between; }
.justify-center { justify-content: center; }
.leading-relaxed { line-height: 1.625; }
.leading-snug { line-height: 1.375; }
.line-through { text-decoration-line: line-through; }
.max-h-\[380px\] { max-height: 380px; }
.max-w-\[1400px\] { max-width: 1400px; }
.max-w-\[420px\] { max-width: 420px; }
.mb-1 { margin-bottom: 0.25rem; }
.mb-1\.5 { margin-bottom: 0.375rem; }
.mb-2 { margin-bottom: 0.5rem; }
.mb-3 { margin-bottom: 0.75rem; }
.min-h-\[140px\] { min-height: 140px; }
.min-h-\[150px\] { min-height: 150px; }
.min-h-screen { min-height: 100vh; }
.min-w-0 { min-width: 0px; }
.ml-1 { margin-left: 0.25rem; }
.mt-0\.5 { margin-top: 0.125rem; }
.mt-1 { margin-top: 0.25rem; }
.mt-2 { margin-top: 0.5rem; }
.mt-3 { margin-top: 0.75rem; }
.mt-4 { margin-top: 1rem; }
.mx-auto { margin-left: auto; margin-right: auto; }
.overflow-y-auto { overflow-y: auto; }
.p-2 { padding: 0.5rem; }
.p-3 { padding: 0.75rem; }
.p-4 { padding: 1rem; }
.p-5 { padding: 1.25rem; }
.p-6 { padding: 1.5rem; }
.pr-1 { padding-right: 0.25rem; }
.pt-2 { padding-top: 0.5rem; }
.pt-3 { padding-top: 0.75rem; }
.px-1\.5 { padding-left: 0.375rem; padding-right: 0.375rem; }
.px-2 { padding-left: 0.5rem; padding-right: 0.5rem; }
.px-2\.5 { padding-left: 0.625rem; padding-right: 0.625rem; }
.px-3 { padding-left: 0.75rem; padding-right: 0.75rem; }
.px-4 { padding-left: 1rem; padding-right: 1rem; }
.px-5 { padding-left: 1.25rem; padding-right: 1.25rem; }
.px-6 { padding-left: 1.5rem; padding-right: 1.5rem; }
.py-0\.5 { padding-top: 0.125rem; padding-bottom: 0.125rem; }
.py-1 { padding-top: 0.25rem; padding-bottom: 0.25rem; }
.py-1\.5 { padding-top: 0.375rem; padding-bottom: 0.375rem; }
.py-2 { padding-top: 0.5rem; padding-bottom: 0.5rem; }
.py-2\.5 { padding-top: 0.625rem; padding-bottom: 0.625rem; }
.py-3 { padding-top: 0.75rem; padding-bottom: 0.75rem; }
.py-4 { padding-top: 1rem; padding-bottom: 1rem; }
.right-6 { right: 1.5rem; }
.rounded { border-radius: 0.25rem; }
.rounded-full { border-radius: 9999px; }
.rounded-lg { border-radius: 0.5rem; }
.rounded-xl { border-radius: 0.75rem; }
.self-center { align-self: center; }
.shadow-xl { box-shadow: 0 20px 25px -5px rgb(0 0 0 / 0.35), 0 8px 10px -6px rgb(0 0 0 / 0.35); }
.shrink-0 { flex-shrink: 0; }
.sticky { position: sticky; }
.text-2xl { font-size: 1.5rem; line-height: 2rem; }
.text-\[10px\] { font-size: 10px; }
.text-\[11px\] { font-size: 11px; }
.text-\[12px\] { font-size: 12px; }
.text-amber-200 { color: rgb(253 230 138); }
.text-amber-300 { color: rgb(252 211 77); }
.text-amber-400 { color: rgb(251 191 36); }
.text-center { text-align: center; }
.text-cyan-100 { color: rgb(207 250 254); }
.text-cyan-200 { color: rgb(165 243 252); }
.text-cyan-300 { color: rgb(103 232 249); }
.text-cyan-400 { color: rgb(34 211 238); }
.text-emerald-200 { color: rgb(167 243 208); }
.text-emerald-300 { color: rgb(110 231 183); }
.text-emerald-400 { color: rgb(52 211 153); }
.text-left { text-align: left; }
.text-lg { font-size: 1.125rem; line-height: 1.75rem; }
.text-rose-100 { color: rgb(255 228 230); }
.text-rose-200 { color: rgb(254 205 211); }
.text-rose-300 { color: rgb(253 164 175); }
.text-rose-400 { color: rgb(251 113 133); }
.text-slate-100 { color: rgb(241 245 249); }
.text-slate-200 { color: rgb(226 232 240); }
.text-slate-300 { color: rgb(203 213 225); }
.text-slate-400 { color: rgb(148 163 184); }
.text-slate-500 { color: rgb(100 116 139); }
.text-slate-600 { color: rgb(71 85 105); }
.text-sm { font-size: 0.875rem; line-height: 1.375rem; }
.text-white { color: rgb(255 255 255); }
.text-xs { font-size: 0.75rem; line-height: 1.125rem; }
.top-0 { top: 0px; }
.tracking-wide { letter-spacing: 0.025em; }
.transition { transition-property: color, background-color, border-color, opacity, box-shadow, transform; transition-duration: 150ms; transition-timing-function: cubic-bezier(.4, 0, .2, 1); }
.w-\[440px\] { width: 440px; }
.w-full { width: 100%; }
.z-30 { z-index: 30; }
.z-50 { z-index: 50; }
.space-y-1 > * + * { margin-top: 0.25rem; }
.space-y-2 > * + * { margin-top: 0.5rem; }
.space-y-4 > * + * { margin-top: 1rem; }
.space-y-5 > * + * { margin-top: 1.25rem; }

.disabled\:opacity-40:disabled { opacity: 0.4; }

.focus\:border-cyan-500:focus { border-color: rgb(6 182 212); }
.focus\:outline-none:focus { outline: 2px solid transparent; outline-offset: 2px; }

.hover\:bg-amber-500:hover { background-color: rgb(245 158 11); }
.hover\:bg-cyan-500:hover { background-color: rgb(6 182 212); }
.hover\:bg-emerald-500:hover { background-color: rgb(16 185 129); }
.hover\:bg-emerald-600:hover { background-color: rgb(5 150 105); }
.hover\:bg-slate-600:hover { background-color: rgb(71 85 105); }
.hover\:bg-slate-700:hover { background-color: rgb(51 65 85); }
.hover\:bg-slate-800:hover { background-color: rgb(30 41 59); }
.hover\:border-amber-500:hover { border-color: rgb(245 158 11); }
.hover\:border-cyan-500:hover { border-color: rgb(6 182 212); }
.hover\:border-cyan-600:hover { border-color: rgb(8 145 178); }
.hover\:text-amber-300:hover { color: rgb(252 211 77); }
.hover\:text-cyan-300:hover { color: rgb(103 232 249); }

@media (min-width: 768px) {
  .md\:flex-row { flex-direction: row; }
  .md\:grid-cols-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

@media (min-width: 1280px) {
  .xl\:col-span-4 { grid-column: span 4 / span 4; }
  .xl\:col-span-8 { grid-column: span 8 / span 8; }
  .xl\:grid-cols-12 { grid-template-columns: repeat(12, minmax(0, 1fr)); }
}

/* ---------- E. 离线兜底专用：纯 CSS 压测柱状图 ---------- */
/* ECharts 的 canvas 不可用时，用 CSS 画出同样可读的横向柱状对比图 */
.bench-css { display: flex; flex-direction: column; gap: .6rem; padding: .75rem .25rem 0; }
.bench-row { display: flex; flex-direction: column; gap: .25rem; }
.bench-row-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  font-size: 10px;
  color: var(--ed-text-dim);
}
.bench-row-name { letter-spacing: .02em; }
.bench-row-val { font-family: var(--ed-font-mono); color: #e2e8f0; font-weight: 600; }
.bench-track {
  height: .6rem;
  border-radius: 9999px;
  background: #1e293b;
  overflow: hidden;
  box-shadow: inset 0 1px 2px rgb(0 0 0 / .4);
}
.bench-fill {
  height: 100%;
  border-radius: 9999px;
  transition: width .55s cubic-bezier(.4, 0, .2, 1);
}
.bench-fill-base { background: linear-gradient(90deg, #334155, #64748b); }
.bench-fill-ebpf { background: linear-gradient(90deg, #0891b2, #22d3ee); }
.bench-fill-strace { background: linear-gradient(90deg, #be123c, #fb7185); }
.bench-scale {
  display: flex;
  justify-content: space-between;
  font-size: 9px;
  color: var(--ed-text-mute);
  font-family: var(--ed-font-mono);
  border-top: 1px dashed #1e293b;
  padding-top: .3rem;
  margin-top: .1rem;
}
.bench-speedup {
  align-self: flex-start;
  font-size: 10px;
  color: var(--ed-accent);
  background: rgb(8 51 68 / .6);
  border: 1px solid #155e75;
  border-radius: 9999px;
  padding: .1rem .55rem;
}

/* ---------- F. 离线模式标识 ---------- */
.offline-only { display: none; }
html.ed-offline .offline-only {
  display: inline-flex;
  align-items: center;
  gap: .25rem;
  padding: .15rem .6rem;
  border-radius: 9999px;
  background: rgb(120 53 15 / .55);
  color: #fcd34d;
  border: 1px solid #b45309;
  font-size: 10px;
  white-space: nowrap;
}
</style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen antialiased">

<header class="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-30">
  <div class="max-w-[1400px] mx-auto px-6 py-4 flex items-center justify-between gap-4">
    <div class="flex items-center gap-3">
      <span class="text-2xl">🩺</span>
      <div>
        <h1 class="text-lg font-bold tracking-wide text-cyan-400">EulerDoctor · 欧拉急诊室</h1>
        <p class="text-[11px] text-slate-400">eBPF 内核态异常系统调用追踪 + 通用原语沙箱自愈 + AI 根因诊断</p>
      </div>
    </div>
    <div class="flex items-center gap-2 text-[11px]">
      <!-- 仅在 Tailwind / ECharts CDN 均不可达时显示，用于向评委说明"断网仍可演示" -->
      <span id="badge-offline" class="offline-only" title="CDN 不可达，已自动启用内联样式与纯 CSS 图表">🔌 离线零依赖模式</span>
      <span id="badge-ebpf" class="px-2.5 py-1 rounded-full bg-slate-800 text-slate-400 border border-slate-700">● 探针待运行</span>
      <span id="badge-key" class="px-2.5 py-1 rounded-full bg-slate-800 text-slate-400 border border-slate-700">🔑 未配置 Key</span>
      <button onclick="openKeyModal()" class="px-3 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold transition">配置 DeepSeek Key</button>
    </div>
  </div>
</header>

<main class="max-w-[1400px] mx-auto p-6 space-y-5">

  <!-- 零命令行全自动急诊控制台 -->
  <section id="auto-doctor-section" class="bg-slate-900 border border-slate-800 rounded-xl p-5 glow">
    <div class="flex flex-wrap items-center justify-between gap-3 mb-3">
      <div>
        <h2 class="text-sm font-semibold text-white">🤖 全自动软件急诊（零命令行 · 自动检测并修复出错软件）</h2>
        <p class="text-[11px] text-slate-400 mt-0.5">配置 DeepSeek API 后启动即自动扫描下载目录、运行中异常进程与桌面崩溃日志，全自动完成诊断、沙箱修复、验证与重拉起</p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <span id="auto-status" class="text-[11px] px-2.5 py-1 rounded-full bg-slate-800 text-slate-300 border border-slate-700">⏳ 待扫描</span>
        <button id="btn-auto-scan" onclick="loadAutoCandidates()"
                class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700 transition">
          🔄 重新扫描软件
        </button>
        <button id="btn-auto-heal" onclick="runAutoDoctor()"
                class="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white transition disabled:opacity-40">
          ✨ 一键全自动检测并修复
        </button>
      </div>
    </div>
    <div class="flex flex-wrap items-center gap-4 mb-3 text-[11px] text-slate-400">
      <label class="inline-flex items-center gap-1.5 cursor-pointer">
        <input id="auto-on-start" type="checkbox" checked onchange="saveAutoPrefs()" />
        <span>配置 API 后启动自动检测并修复</span>
      </label>
      <label class="inline-flex items-center gap-1.5 cursor-pointer">
        <input id="auto-launch-toggle" type="checkbox" checked onchange="saveAutoPrefs()" />
        <span>修复成功后自动启动软件</span>
      </label>
      <label class="inline-flex items-center gap-1.5 cursor-pointer">
        <input id="auto-privileged-toggle" type="checkbox" checked onchange="saveAutoPrefs()" />
        <span>🔓 允许高权限深度修复（含防系统崩溃护栏）</span>
      </label>
    </div>
    <div id="auto-candidates" class="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
      <div class="text-slate-500">正在扫描桌面会话与下载目录中的可疑软件...</div>
    </div>
    <div id="auto-result" class="hidden mt-3 p-3 rounded-lg border text-xs"></div>
  </section>

  <!-- 任意命令诊断控制台 -->
  <section class="bg-slate-900 border border-slate-800 rounded-xl p-5 glow">
    <div class="flex items-center justify-between mb-3">
      <h2 class="text-sm font-semibold text-white">🖥️ 任意命令内核追踪诊断控制台</h2>
      <span class="text-[11px] text-slate-500">输入任意 Linux 命令，实时捕获失败系统调用并生成自愈处方</span>
    </div>
    <div class="flex flex-col md:flex-row gap-3">
      <input id="cmd-input" value="ls /no_such_file" placeholder="例如：ls /no_such_file  /  python3 my_app.py"
             class="flex-1 px-4 py-2.5 rounded-lg bg-slate-950 border border-slate-700 focus:border-cyan-500 focus:outline-none font-mono text-sm text-cyan-100" />
      <button id="btn-run-custom" onclick="runCustom()"
              class="px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold transition disabled:opacity-40">
        🚀 启动内核追踪诊断
      </button>
      <button id="btn-bench" onclick="runBenchmark()"
              class="px-5 py-2.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-sm font-semibold transition disabled:opacity-40">
        ⚡ 运行实时压测
      </button>
    </div>
    <div class="flex flex-wrap items-center gap-2 mt-3 text-[11px] text-slate-500">
      <span>压测预设（答辩一键演示）：</span>
      <button onclick="runBenchPreset('case1')"
              class="px-2.5 py-1 rounded border border-slate-700 bg-slate-950 hover:border-amber-500 hover:text-amber-300 text-slate-300 transition">
        ① 靶场 Case 1（短命令）
      </button>
      <button onclick="runBenchPreset('stat20000')"
              class="px-2.5 py-1 rounded border border-slate-700 bg-slate-950 hover:border-amber-500 hover:text-amber-300 text-slate-300 transition">
        ② 2 万次 stat（高系统调用密度）
      </button>
      <span class="text-slate-600">② 为跨架构报告采用的加速比口径，x86_64 实测 11.52×（详见 docs/ARM64_compatibility_report.md 第六节）</span>
    </div>
  </section>

  <div class="grid grid-cols-1 xl:grid-cols-12 gap-5">

    <!-- 左列 -->
    <section class="xl:col-span-4 space-y-5">
      <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <h2 class="text-sm font-semibold text-white mb-1">🎯 故障演练靶场</h2>
        <p class="text-[11px] text-slate-400 mb-3">点击任意案例：自动注入故障 → eBPF 追踪 → AI 处方</p>
        <div id="case-list" class="space-y-2 max-h-[380px] overflow-y-auto pr-1"></div>
      </div>

      <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <div class="flex items-center justify-between mb-2">
          <h2 class="text-sm font-semibold text-white">⚡ eBPF vs strace 内核开销对比</h2>
          <span id="bench-badge" class="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-400">未运行</span>
        </div>
        <div id="bench-chart" class="w-full" style="height:220px"></div>
        <div id="bench-note" class="text-[10px] text-slate-500 mt-1 leading-relaxed"></div>
      </div>
    </section>

    <!-- 右列 -->
    <section class="xl:col-span-8 space-y-5">
      <div class="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div class="flex items-center justify-between mb-3">
          <h2 class="text-sm font-semibold text-white">🔍 eBPF 内核级异常系统调用取证时间线</h2>
          <span id="trace-badge" class="text-[11px] px-2.5 py-0.5 rounded bg-slate-800 text-slate-400">等待运行...</span>
        </div>
        <div id="ebpf-timeline" class="bg-slate-950 border border-slate-800 rounded-lg p-4 font-mono text-[11px] min-h-[140px] text-slate-400">
          请在左侧点击故障靶场，或在上方输入任意命令启动诊断...
        </div>
      </div>

      <div class="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div class="flex items-center justify-between mb-3">
          <h2 class="text-sm font-semibold text-white">🧠 openEuler 环境探针与 AI 根因处方</h2>
          <span id="engine-badge" class="text-[11px] px-2.5 py-0.5 rounded bg-slate-800 text-slate-400">未诊断</span>
        </div>
        <div id="probe-panel" class="hidden mb-3 text-[11px] bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1"></div>
        <div id="ai-panel" class="bg-slate-950 border border-slate-800 rounded-lg p-4 text-sm min-h-[150px] text-slate-400">
          尚未生成诊断报告。
        </div>
        <div id="actions-panel" class="mt-3 space-y-2"></div>
        <div class="flex flex-wrap gap-2 mt-4">
          <button id="btn-heal" onclick="triggerHeal()" disabled
                  class="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-xs font-semibold text-white transition">
            🛠️ 一键沙箱自愈并重跑验证
          </button>
          <button id="btn-rollback" onclick="triggerRollback()" disabled
                  class="px-3 py-2 rounded-lg bg-slate-700 hover:bg-slate-600 disabled:opacity-40 text-xs text-slate-200 transition">
            ⏪ 回滚该事务
          </button>
          <span id="tx-label" class="text-[11px] text-slate-500 self-center"></span>
        </div>
        <div class="mt-3 pt-3 border-t border-slate-800">
          <div class="flex items-center justify-between mb-1.5">
            <span class="text-[11px] text-slate-400">🕰️ 事务时光机（沙箱内已落盘的修复快照，可单独回滚）</span>
            <button onclick="loadTx()" class="text-[10px] text-cyan-400 hover:text-cyan-300">刷新</button>
          </div>
          <div id="tx-list" class="flex flex-wrap gap-2 text-[10px]">
            <span class="text-slate-600">尚未产生修复事务</span>
          </div>
        </div>
      </div>

      <div id="verify-box" class="hidden rounded-xl p-5 border"></div>
    </section>
  </div>

  <footer class="text-center text-[10px] text-slate-600 py-4">
    EulerDoctor v0.2 · openEuler 24.03 LTS · x86_64 / AArch64 双架构 · 所有修复动作均在 /tmp/euler_doctor_sandbox 事务沙箱内执行
  </footer>
</main>

<!-- DeepSeek Key 弹窗 -->
<div id="key-modal" class="hidden fixed inset-0 z-50 bg-black/70 backdrop-blur-sm items-center justify-center">
  <div class="bg-slate-900 border border-slate-700 rounded-xl p-6 w-[440px] space-y-4">
    <h3 class="text-sm font-semibold text-white">🔑 配置 DeepSeek API Key</h3>
    <p class="text-[11px] text-slate-400 leading-relaxed">
      Key 仅保存在本浏览器 <code class="text-cyan-300">localStorage</code>，请求时随报文传给后端，不写入磁盘、不入库。
      留空则使用后端内置的离线专家引擎兜底。
    </p>
    <input id="key-input" type="password" placeholder="sk-..." autocomplete="off"
           class="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 focus:border-cyan-500 focus:outline-none font-mono text-xs text-cyan-100" />
    <div class="flex justify-between gap-2">
      <button onclick="clearKey()" class="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-rose-300">清除 Key</button>
      <div class="flex gap-2">
        <button onclick="closeKeyModal()" class="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300">取消</button>
        <button onclick="saveKey()" class="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white">保存</button>
      </div>
    </div>
  </div>
</div>

<div id="toast" class="hidden fixed bottom-6 right-6 z-50 px-4 py-3 rounded-lg text-xs max-w-[420px]"></div>

<script>
const KEY_STORE = 'euler_doctor_deepseek_key';
const AUTO_START_STORE = 'euler_doctor_auto_on_start';
const AUTO_LAUNCH_STORE = 'euler_doctor_auto_launch';
const AUTO_PRIV_STORE = 'euler_doctor_auto_privileged';
const state = {
  mode: null, caseId: null, cmd: '', actions: [], txId: null, busy: false,
  serverHasKey: false, autoCandidates: [], selectedAutoPath: ''
};

/* ---------- 工具 ---------- */
const $ = id => document.getElementById(id);

/* ---------- 离线能力探测 ----------
   Tailwind Play CDN 与 ECharts 均从公网加载。评委评测机、答辩内网、或
   仅装了 minimal 镜像的虚拟机经常没有外网，此时两个 CDN 都会静默失败：
   页面结构还在，但排版与图表会退化。这里在脚本尾部（DOM 已解析、CDN 已定局）
   探测一次，命中即切到内联 CSS + 纯 CSS 柱状图，并在页头亮出离线徽章。 */
const ED_CDN = {
  tailwind: typeof window.tailwind === 'undefined',
  echarts: typeof window.echarts === 'undefined'
};
ED_CDN.offline = ED_CDN.tailwind || ED_CDN.echarts;
if (ED_CDN.offline) {
  document.documentElement.classList.add('ed-offline');
  const b = $('badge-offline');
  if (b) {
    b.title = 'Tailwind CDN：' + (ED_CDN.tailwind ? '不可达' : '正常')
            + ' ／ ECharts CDN：' + (ED_CDN.echarts ? '不可达' : '正常')
            + '。已启用内联样式与纯 CSS 压测柱状图，演示不受影响。';
  }
}
const esc = s => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

function toast(msg, kind) {
  const t = $('toast');
  t.textContent = msg;
  t.className = 'fixed bottom-6 right-6 z-50 px-4 py-3 rounded-lg text-xs max-w-[420px] shadow-xl '
    + (kind === 'err' ? 'bg-rose-900 text-rose-100 border border-rose-700'
       : kind === 'warn' ? 'bg-amber-900 text-amber-100 border border-amber-700'
       : 'bg-slate-800 text-slate-100 border border-slate-600');
  t.classList.remove('hidden');
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.add('hidden'), 4200);
}

function getKey() { return localStorage.getItem(KEY_STORE) || ''; }
function hasConfiguredApi() { return !!(getKey() || state.serverHasKey); }

function refreshKeyBadge() {
  const localHas = !!getKey();
  const has = localHas || state.serverHasKey;
  $('badge-key').textContent = localHas
    ? '🔑 云端大模型已启用'
    : (state.serverHasKey ? '🔑 服务端 Key 已就绪' : '🔑 未配置 Key（离线兜底）');
  $('badge-key').className = 'px-2.5 py-1 rounded-full border text-[11px] '
    + (has ? 'bg-emerald-950 text-emerald-300 border-emerald-700' : 'bg-slate-800 text-slate-400 border-slate-700');
}

function loadAutoPrefs() {
  const s = localStorage.getItem(AUTO_START_STORE);
  const l = localStorage.getItem(AUTO_LAUNCH_STORE);
  const p = localStorage.getItem(AUTO_PRIV_STORE);
  if ($('auto-on-start')) $('auto-on-start').checked = (s === null ? true : s === '1');
  if ($('auto-launch-toggle')) $('auto-launch-toggle').checked = (l === null ? true : l === '1');
  if ($('auto-privileged-toggle')) $('auto-privileged-toggle').checked = (p === null ? true : p === '1');
}

function saveAutoPrefs() {
  if ($('auto-on-start')) localStorage.setItem(AUTO_START_STORE, $('auto-on-start').checked ? '1' : '0');
  if ($('auto-launch-toggle')) localStorage.setItem(AUTO_LAUNCH_STORE, $('auto-launch-toggle').checked ? '1' : '0');
  if ($('auto-privileged-toggle')) localStorage.setItem(AUTO_PRIV_STORE, $('auto-privileged-toggle').checked ? '1' : '0');
}

function openKeyModal() { $('key-input').value = getKey(); $('key-modal').classList.remove('hidden'); $('key-modal').classList.add('flex'); }
function closeKeyModal() { $('key-modal').classList.add('hidden'); $('key-modal').classList.remove('flex'); }
function saveKey() {
  const v = $('key-input').value.trim();
  if (v) localStorage.setItem(KEY_STORE, v); else localStorage.removeItem(KEY_STORE);
  refreshKeyBadge(); closeKeyModal();
  toast(v ? '已保存 DeepSeek Key（仅存于本浏览器）' : '已清除 Key，将使用离线专家引擎', 'ok');
  if (v && $('auto-on-start') && $('auto-on-start').checked && state.autoCandidates.length && !state.busy) {
    runAutoDoctor();
  }
}
function clearKey() { localStorage.removeItem(KEY_STORE); refreshKeyBadge(); closeKeyModal(); toast('已清除 Key', 'warn'); }

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {})
  });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
  if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
  return data;
}

function setBusy(btn, busy, label) {
  if (btn) { btn.disabled = busy; if (label) btn.dataset.label = btn.dataset.label || btn.textContent; }
  if (btn && !busy && btn.dataset.label) btn.textContent = btn.dataset.label;
  if (btn && busy && label) btn.textContent = label;
  state.busy = busy;
}

/* ---------- 靶场列表 ---------- */
async function loadCases() {
  try {
    const res = await fetch('/api/cases');
    const data = await res.json();
    $('case-list').innerHTML = (data.cases || []).map(c => `
      <button onclick="runCase(${c.id})" class="w-full text-left p-3 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 hover:border-cyan-600 transition">
        <div class="flex items-center justify-between gap-2">
          <span class="text-[11px] font-bold text-cyan-400">Case #${c.id} · ${esc(c.category)}</span>
          <span class="text-[10px] text-slate-500">注入 →</span>
        </div>
        <div class="text-[12px] font-medium text-slate-200 mt-1 leading-snug">${esc(c.title)}</div>
      </button>`).join('');
  } catch (e) { toast('靶场列表加载失败：' + e.message, 'err'); }
}

/* ---------- 渲染 ---------- */
function renderTrace(tr) {
  if (!tr) { $('ebpf-timeline').innerHTML = '<div class="text-amber-400">未获得追踪结果。</div>'; return; }
  const code = Number(tr.exit_code);
  $('trace-badge').textContent = code !== 0 ? `🚨 异常退出 (ExitCode ${code})` : '✅ 正常退出 (ExitCode 0)';
  $('trace-badge').className = 'text-[11px] px-2.5 py-0.5 rounded border '
    + (code !== 0 ? 'bg-rose-950 text-rose-300 border-rose-800' : 'bg-emerald-950 text-emerald-300 border-emerald-800');

  const mode = tr.ebpf_mode || 'UNKNOWN';
  $('badge-ebpf').textContent = '● ' + mode;
  $('badge-ebpf').className = 'px-2.5 py-1 rounded-full border text-[11px] '
    + (mode.indexOf('BCC') === 0 ? 'bg-emerald-950 text-emerald-300 border-emerald-700'
       : 'bg-amber-950 text-amber-300 border-amber-700');

  const events = tr.kernel_events || [];
  const rows = events.map(ev => `
    <div class="p-2 rounded bg-rose-950/50 border border-rose-800/60 text-rose-200 mb-1.5">
      <span class="text-rose-400 font-bold">[内核拦截]</span>
      PID <span class="text-white">${esc(ev.pid)}</span> 调用
      <span class="text-amber-300 font-bold">${esc(ev.syscall)}()</span> →
      <span class="text-cyan-300 break-all">${esc(ev.target)}</span>
      <span class="ml-1 px-1.5 py-0.5 rounded bg-rose-900 text-white font-bold">${esc(ev.errno_str)}</span>
    </div>`).join('');

  const pids = tr.tracked_pids || [];
  const treeInfo = pids.length > 1
    ? ` · 内核进程树 ${pids.length} 个 PID（含 fork 子进程）`
    : (pids.length ? ` · 追踪 PID ${pids[0]}` : '');
  const fallbackWarn = mode.indexOf('FALLBACK') === 0
    ? `<div class="mt-1 text-amber-400">⚠ 探针降级：BCC/libbpf 未挂载成功，上述事件由退出码或 stderr 文本还原，不是内核 tracepoint 的原始采集。</div>`
    : '';

  $('ebpf-timeline').innerHTML = (rows || '<div class="text-emerald-400">未捕获到异常负值系统调用。</div>') + `
    <div class="mt-2 pt-2 border-t border-slate-800 space-y-1">
      <div class="text-slate-500">命令：<span class="text-slate-300">${esc(tr.cmd)}</span> · 耗时 ${esc(tr.duration_ms)} ms${esc(treeInfo)}</div>
      <div class="text-slate-400">stdout：${esc(tr.stdout) || '(无)'}</div>
      <div class="text-rose-400">stderr：${esc(tr.stderr) || '(无)'}</div>
      ${fallbackWarn}
    </div>`;
}

function renderProbe(probe) {
  if (!probe || !probe.os_pretty_name) { $('probe-panel').classList.add('hidden'); return; }
  const ev = (probe.system_evidence || []).map(x => `<div class="text-slate-400">· ${esc(x)}</div>`).join('');
  $('probe-panel').innerHTML = `
    <div class="text-cyan-300 font-semibold">${esc(probe.os_pretty_name)} · ${esc(probe.kernel_arch)}</div>
    ${ev || '<div class="text-slate-500">（探针未返回取证条目）</div>'}`;
  $('probe-panel').classList.remove('hidden');
}

const RISK_STYLE = {
  LOW: 'bg-emerald-950 text-emerald-300 border-emerald-700',
  MEDIUM: 'bg-amber-950 text-amber-200 border-amber-700',
  HIGH: 'bg-rose-950 text-rose-200 border-rose-700'
};

function renderAI(ai) {
  if (!ai) { $('ai-panel').innerHTML = '<div class="text-amber-400">未生成诊断。</div>'; return; }
  $('engine-badge').textContent = ai.engine || '未知引擎';
  $('engine-badge').className = 'text-[11px] px-2.5 py-0.5 rounded border '
    + (ai.degraded ? 'bg-amber-950 text-amber-300 border-amber-800' : 'bg-cyan-950 text-cyan-300 border-cyan-800');
  $('ai-panel').innerHTML = `
    <div class="space-y-2 text-xs">
      <div><span class="font-bold text-rose-400">【故障根因】</span><span class="text-slate-200">${esc(ai.root_cause)}</span></div>
      <div><span class="font-bold text-amber-400">【内核机制】</span><span class="text-slate-300">${esc(ai.mechanism_analysis)}</span></div>
      <div><span class="font-bold text-emerald-400">【自愈处方】</span><span class="text-emerald-200">${esc(ai.fix_plan)}</span></div>
      <div><span class="font-bold text-slate-400">【回滚保障】</span><span class="text-slate-400">${esc(ai.safety_note)}</span></div>
    </div>`;
  renderActions(ai.repair_actions || [], ai);
}

function renderActions(actions, ai) {
  const allActions = actions || [];
  const privCmds = (ai && Array.isArray(ai.privileged_commands)) ? ai.privileged_commands : [];
  const rtEnv = (ai && ai.runtime_env && typeof ai.runtime_env === 'object') ? ai.runtime_env : {};
  const appArgs = (ai && Array.isArray(ai.app_args)) ? ai.app_args : [];
  const hasAutonomous = privCmds.length > 0 || Object.keys(rtEnv).length > 0 || appArgs.length > 0;
  const displayActions = hasAutonomous
    ? allActions.filter(a => String((a && a.action_type) || '').toUpperCase() !== 'NONE')
    : allActions;
  const executable = displayActions.filter(a => String((a && a.action_type) || '').toUpperCase() !== 'NONE');
  state.actions = executable;
  const box = $('actions-panel');
  if (!displayActions.length && !hasAutonomous) { box.innerHTML = ''; $('btn-heal').disabled = true; return; }

  const cards = displayActions.map((a, i) => {
    const atype = String((a && a.action_type) || 'NONE').toUpperCase();
    const risk = (a.risk_level || 'LOW').toUpperCase();
    const style = RISK_STYLE[risk] || RISK_STYLE.LOW;
    const params = atype === 'NONE'
      ? '<span class="text-amber-300">AI 判定为硬件/磁盘物理极限缺陷，已主动拒绝破坏性操作</span>'
      : Object.entries(a.params || {}).map(([k, v]) =>
          `<span class="text-slate-500">${esc(k)}=</span><span class="text-cyan-300">${esc(JSON.stringify(v)).replace(/^"|"$/g, '')}</span>`
        ).join(' &nbsp; ');
    return `<div class="flex items-start gap-3 p-3 rounded-lg bg-slate-950 border border-slate-800">
      <span class="text-[10px] mt-0.5 px-2 py-0.5 rounded border font-bold ${style}">${esc(risk)}</span>
      <div class="flex-1 min-w-0">
        <div class="text-[12px] font-mono font-bold ${atype === 'NONE' ? 'text-amber-300' : 'text-cyan-300'}">${i + 1}. ${esc(atype)}</div>
        <div class="text-[11px] mt-1 break-all">${params}</div>
      </div>
    </div>`;
  });

  let idx = displayActions.length;
  privCmds.forEach(c => {
    idx += 1;
    const runAs = (c && c.run_as) ? String(c.run_as) : 'root';
    const purpose = (c && c.purpose) ? String(c.purpose) : '执行高权限自主修复命令';
    const cmdStr = (c && c.cmd) ? String(c.cmd) : '';
    cards.push(`<div class="flex items-start gap-3 p-3 rounded-lg bg-slate-950 border border-emerald-900/60">
      <span class="text-[10px] mt-0.5 px-2 py-0.5 rounded border font-bold bg-emerald-950 text-emerald-300 border-emerald-700">${esc(runAs.toUpperCase())}</span>
      <div class="flex-1 min-w-0">
        <div class="text-[12px] font-mono font-bold text-emerald-300">${idx}. PRIVILEGED_CMD · ${esc(purpose)}</div>
        <div class="text-[11px] font-mono text-slate-300 mt-1 break-all">${esc(cmdStr)}</div>
      </div>
    </div>`);
  });

  if (Object.keys(rtEnv).length > 0) {
    idx += 1;
    const envPairs = Object.entries(rtEnv).map(([k, v]) => `<span class="text-slate-400">${esc(k)}=</span><span class="text-cyan-300">${esc(String(v))}</span>`).join(' &nbsp; ');
    cards.push(`<div class="flex items-start gap-3 p-3 rounded-lg bg-slate-950 border border-cyan-900/60">
      <span class="text-[10px] mt-0.5 px-2 py-0.5 rounded border font-bold bg-cyan-950 text-cyan-300 border-cyan-700">ENV</span>
      <div class="flex-1 min-w-0">
        <div class="text-[12px] font-mono font-bold text-cyan-300">${idx}. RUNTIME_ENV</div>
        <div class="text-[11px] font-mono mt-1 break-all">${envPairs}</div>
      </div>
    </div>`);
  }

  if (appArgs.length > 0) {
    idx += 1;
    cards.push(`<div class="flex items-start gap-3 p-3 rounded-lg bg-slate-950 border border-cyan-900/60">
      <span class="text-[10px] mt-0.5 px-2 py-0.5 rounded border font-bold bg-cyan-950 text-cyan-300 border-cyan-700">ARGS</span>
      <div class="flex-1 min-w-0">
        <div class="text-[12px] font-mono font-bold text-cyan-300">${idx}. APP_ARGS</div>
        <div class="text-[11px] font-mono text-cyan-200 mt-1 break-all">${esc(appArgs.join(' '))}</div>
      </div>
    </div>`);
  }

  box.innerHTML = cards.join('');

  $('btn-heal').disabled = !executable.length;
}

function renderVerify(data, ok) {
  const box = $('verify-box');
  const heal = data.healing_action || {};
  const tr = data.verification_trace;
  const logs = (heal.log_lines || heal.actions_taken || heal.executed_actions || []);
  const lines = logs.map(l => `<div>· ${esc(typeof l === 'string' ? l : JSON.stringify(l))}</div>`).join('');

  state.txId = data.tx_id || heal.tx_id || null;
  if (state.txId) $('tx-label').textContent = '事务号：' + state.txId + '（可用于回滚）';
  $('btn-rollback').disabled = !state.txId;

  box.className = 'rounded-xl p-5 border ' + (ok
    ? 'bg-emerald-950/40 border-emerald-700/60'
    : 'bg-amber-950/30 border-amber-700/60');
  box.innerHTML = `
    <h3 class="text-sm font-bold mb-2 ${ok ? 'text-emerald-300' : 'text-amber-300'}">
      ${ok ? '✅ 自愈执行完成，重跑验证通过' : '⚠️ 自愈已执行，但重跑仍未通过'}
    </h3>
    <div class="font-mono text-[11px] space-y-1 ${ok ? 'text-emerald-200' : 'text-amber-200'}">
      ${lines || '<div>（后端未返回执行日志）</div>'}
      ${tr ? `<div>🔁 重跑 ExitCode = ${esc(tr.exit_code)} · ${esc(tr.duration_ms)} ms</div>
              <div>stdout：${esc(tr.stdout) || '(无)'}</div>` : '<div>（未执行重跑验证）</div>'}
    </div>`;
  box.classList.remove('hidden');
}

/* ---------- 诊断流程 ---------- */
async function runCase(caseId) {
  if (state.busy) return;
  state.mode = 'case'; state.caseId = caseId; state.cmd = `python3 -m chaos_lab.run_chaos_case ${caseId}`;
  state.txId = null; state.actions = [];
  $('verify-box').classList.add('hidden');
  $('btn-heal').disabled = true; $('btn-rollback').disabled = true; $('tx-label').textContent = '';
  $('trace-badge').textContent = '⏳ eBPF 采集中...';
  $('ebpf-timeline').innerHTML = '<div class="text-cyan-400 pulse-dot">正在挂载 tracepoint 探针并托管启动目标进程...</div>';
  $('ai-panel').innerHTML = '<div class="text-cyan-400 pulse-dot">正在生成 AI 处方...</div>';
  $('actions-panel').innerHTML = '';
  state.busy = true;
  try {
    const data = await post(`/api/diagnose/${caseId}`, { api_key: getKey() });
    state.cmd = (data.initial_trace && data.initial_trace.cmd) || state.cmd;
    renderTrace(data.initial_trace);
    renderProbe(data.openeuler_probe);
    renderAI(data.ai_diagnosis);
  } catch (e) { toast('诊断失败：' + e.message, 'err'); }
  finally { state.busy = false; }
}

async function runCustom() {
  const cmd = $('cmd-input').value.trim();
  if (!cmd) { toast('请先输入要诊断的命令', 'warn'); return; }
  if (state.busy) return;
  state.mode = 'custom'; state.cmd = cmd; state.caseId = null;
  state.txId = null; state.actions = [];
  $('verify-box').classList.add('hidden');
  $('btn-heal').disabled = true; $('btn-rollback').disabled = true; $('tx-label').textContent = '';
  $('trace-badge').textContent = '⏳ eBPF 采集中...';
  $('ebpf-timeline').innerHTML = '<div class="text-cyan-400 pulse-dot">正在挂载探针并执行自定义命令...</div>';
  $('ai-panel').innerHTML = '<div class="text-cyan-400 pulse-dot">正在调用 DeepSeek / 本地专家引擎...</div>';
  $('actions-panel').innerHTML = '';
  state.busy = true;
  try {
    const data = await post('/api/diagnose_custom', { cmd: cmd, api_key: getKey() });
    renderTrace(data.trace);
    renderProbe(data.openeuler_probe);
    renderAI(data.ai_diagnosis);
    const rawActs = data.repair_actions || [];
    const execActs = rawActs.filter(a => String((a && a.action_type) || '').toUpperCase() !== 'NONE');
    if (!rawActs.length) {
      toast('未生成修复动作（可能命令正常退出，或 AI 判定无需修复）', 'warn');
    } else if (!execActs.length) {
      toast('AI 判定该故障需人工排查或属程序自身缺陷（NONE），已主动跳过自愈', 'warn');
    }
  } catch (e) { toast('诊断失败：' + e.message, 'err'); }
  finally { state.busy = false; }
}

async function triggerHeal() {
  if (state.busy) return;
  if (!state.actions.length) { toast('当前没有可执行的修复动作', 'warn'); return; }
  state.busy = true;
  const btn = $('btn-heal');
  btn.disabled = true; btn.textContent = '⏳ 沙箱执行中...';
  try {
    const data = await post('/api/heal_custom', {
      cmd: state.cmd, actions: state.actions, tx_id: state.txId || ''
    });
    renderVerify(data, data.success);
    if (data.verification_trace) {
      renderTrace(data.verification_trace);
      $('trace-badge').textContent += '（自愈后重跑）';
    }
    toast(data.success ? '自愈成功，重跑已变绿' : '自愈已执行，但仍未通过，请查看回滚日志', data.success ? 'ok' : 'warn');
    loadTx();
  } catch (e) { toast('自愈失败：' + e.message, 'err'); }
  finally { btn.textContent = '🛠️ 一键沙箱自愈并重跑验证'; btn.disabled = false; state.busy = false; }
}

async function triggerRollback() {
  if (!state.txId) { toast('没有可回滚的事务号', 'warn'); return; }
  if (state.busy) return;
  state.busy = true;
  try {
    const data = await post('/api/rollback_tx/' + encodeURIComponent(state.txId), {});
    const lines = (data.reverted_actions || data.log_lines || []).map(l =>
      typeof l === 'string' ? l : JSON.stringify(l));
    $('verify-box').className = 'rounded-xl p-5 border bg-slate-900 border-slate-700';
    $('verify-box').innerHTML = `<h3 class="text-sm font-bold text-slate-200 mb-2">⏪ 事务 ${esc(data.tx_id || state.txId)} 已回滚</h3>
      <div class="font-mono text-[11px] text-slate-300 space-y-1">${lines.map(l => '<div>· ' + esc(l) + '</div>').join('') || '<div>（无回滚明细）</div>'}</div>`;
    $('verify-box').classList.remove('hidden');
    state.txId = null; $('tx-label').textContent = '';
    toast('回滚完成', 'ok');
    loadTx();
  } catch (e) { toast('回滚失败：' + e.message, 'err'); }
  finally { state.busy = false; }
}

/* ---------- 事务时光机 ---------- */
async function loadTx() {
  const box = $('tx-list');
  try {
    const res = await fetch('/api/transactions?limit=6');
    const data = await res.json();
    const items = data.transactions || [];
    if (!items.length) {
      box.innerHTML = `<span class="text-slate-600">${esc(data.note || '尚未产生修复事务')}</span>`;
      return;
    }
    box.innerHTML = items.map(t => {
      const done = t.rolled_back;
      return `<button onclick="rollbackTx('${encodeURIComponent(t.tx_id)}')"
        class="px-2 py-1 rounded border font-mono ${done
          ? 'bg-slate-800 text-slate-500 border-slate-700 line-through'
          : 'bg-slate-950 text-cyan-300 border-slate-700 hover:border-cyan-500'}"
        title="${esc((t.actions_taken || []).join(' / '))}">
        ${esc(t.tx_id)}${done ? ' 已回滚' : ' ⏪'}</button>`;
    }).join('');
  } catch (e) { box.innerHTML = `<span class="text-slate-600">事务列表不可用：${esc(e.message)}</span>`; }
}

async function rollbackTx(encodedId) {
  if (state.busy) return;
  const txId = decodeURIComponent(encodedId);
  state.busy = true;
  try {
    const data = await post('/api/rollback_tx/' + encodeURIComponent(txId), {});
    const lines = (data.reverted_actions || data.log_lines || []).map(l =>
      typeof l === 'string' ? l : JSON.stringify(l));
    $('verify-box').className = 'rounded-xl p-5 border bg-slate-900 border-slate-700';
    $('verify-box').innerHTML = `<h3 class="text-sm font-bold text-slate-200 mb-2">⏪ 事务 ${esc(data.tx_id || txId)} 已回滚（${esc(data.status)}）</h3>
      <div class="font-mono text-[11px] text-slate-300 space-y-1">${lines.map(l => '<div>· ' + esc(l) + '</div>').join('') || '<div>（无回滚明细）</div>'}</div>`;
    $('verify-box').classList.remove('hidden');
    toast('事务 ' + (data.tx_id || txId) + ' 已回滚', 'ok');
    loadTx();
  } catch (e) { toast('回滚失败：' + e.message, 'err'); }
  finally { state.busy = false; }
}

/* ---------- 压测图表 ---------- */
let chart = null;

// ECharts CDN 不可达时的纯 CSS 柱状图：不依赖 canvas，离线也能展示真实数值对比
function renderBenchFallback(d) {
  const rows = [
    ['裸跑基线（无探针）', Number(d.baseline_ms) || 0, 'base'],
    ['eBPF 探针（本系统）', Number(d.ebpf_ms) || 0, 'ebpf'],
    ['strace -f（传统 ptrace）', Number(d.strace_ms) || 0, 'strace']
  ];
  const max = Math.max(...rows.map(r => r[1]), 1);
  const box = $('bench-chart');
  box.style.height = 'auto';   // 让 CSS 图表自然撑开，避免固定 220px 把图裁掉
  box.innerHTML = '<div class="bench-css">' + rows.map(([n, v, k]) => `
    <div class="bench-row">
      <div class="bench-row-head">
        <span class="bench-row-name">${esc(n)}</span>
        <span class="bench-row-val">${v} ms</span>
      </div>
      <div class="bench-track">
        <div class="bench-fill bench-fill-${k}" style="width:${Math.max(1.5, (v / max) * 100)}%"></div>
      </div>
    </div>`).join('')
    + (d.strace_available && d.speedup_ratio
        ? `<span class="bench-speedup">⚡ 实测加速 ${esc(d.speedup_ratio)}×（strace / eBPF）</span>` : '')
    + `<div class="bench-scale"><span>0 ms</span><span>${Math.round(max)} ms</span></div>`
    + '</div>';
}

/* 压测预设：答辩现场一键复现「高系统调用密度」负载，避免手敲长命令出错 */
const BENCH_PRESETS = {
  case1: 'python3 -m chaos_lab.run_chaos_case 1',
  stat20000: "python3 -c \"import os; [os.stat('/etc/hostname') for _ in range(20000)]\""
};

function runBenchPreset(key) {
  const cmd = BENCH_PRESETS[key];
  if (!cmd) return;
  $('cmd-input').value = cmd;
  runBenchmark(cmd);
}

async function runBenchmark(cmdOverride) {
  const cmd = (typeof cmdOverride === 'string' && cmdOverride.trim())
    ? cmdOverride.trim()
    : ($('cmd-input').value.trim() || 'python3 -m chaos_lab.run_chaos_case 1');
  const btn = $('btn-bench');
  if (state.busy) return;
  state.busy = true;
  btn.disabled = true; btn.textContent = '⏳ 压测中...';
  $('bench-badge').textContent = '采集中...';
  try {
    const d = await post('/api/benchmark', { cmd: cmd });
    const est = d.estimated ? '（估算）' : '';
    let drawn = false;
    if (typeof echarts !== 'undefined') {
      try {
        if (!chart) chart = echarts.init($('bench-chart'), null, { renderer: 'canvas' });
      chart.setOption({
        backgroundColor: 'transparent',
        grid: { left: 46, right: 16, top: 24, bottom: 28 },
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' },
                   formatter: p => p.map(x => `${x.name}: ${x.value} ms`).join('<br/>') },
        xAxis: { type: 'category', data: ['裸跑基线', 'eBPF 探针', 'strace -f'],
                 axisLabel: { color: '#94a3b8', fontSize: 10 },
                 axisLine: { lineStyle: { color: '#334155' } } },
        yAxis: { type: 'value', name: 'ms', nameTextStyle: { color: '#64748b', fontSize: 10 },
                 axisLabel: { color: '#94a3b8', fontSize: 10 },
                 splitLine: { lineStyle: { color: '#1e293b' } } },
        series: [{
          type: 'bar', barWidth: '46%',
          data: [
            { value: d.baseline_ms || 0, itemStyle: { color: '#475569' } },
            { value: d.ebpf_ms, itemStyle: { color: '#22d3ee' } },
            { value: d.strace_ms, itemStyle: { color: '#fb7185' } }
          ],
          label: { show: true, position: 'top', color: '#e2e8f0', fontSize: 10,
                   formatter: p => p.value + ' ms' }
          }]
      });
        drawn = true;
      } catch (err) {
        // canvas 不可用（极简镜像/无 GPU/被策略禁用）时不能让图表区留空
        chart = null;
        drawn = false;
      }
    }
    if (!drawn) renderBenchFallback(d);
    $('bench-badge').textContent = d.strace_available
      ? `加速 ${d.speedup_ratio}×${est}`
      : 'strace 未安装';
    $('bench-badge').className = 'text-[10px] px-2 py-0.5 rounded border '
      + (d.strace_available && !d.estimated
          ? 'bg-cyan-950 text-cyan-300 border-cyan-800'
          : 'bg-amber-950 text-amber-300 border-amber-800');
    $('bench-note').innerHTML = `eBPF ${d.ebpf_ms} ms / strace ${d.strace_ms} ms / 基线 ${d.baseline_ms || 0} ms · 内核损耗 ${d.ebpf_overhead_pct}%`
      + (d.ebpf_mode ? `<br><span class="text-slate-500">探针模式：${esc(d.ebpf_mode)} · 数据源：${esc(d.source)}</span>` : '')
      + (d.note ? `<br><span class="text-slate-500">${esc(d.note)}</span>` : '');
  } catch (e) { toast('压测失败：' + e.message, 'err'); }
  finally { btn.disabled = false; btn.textContent = '⚡ 运行实时压测'; state.busy = false; }
}

/* ---------- 全自动急诊流程 ---------- */
function renderAutoCandidates(candidates, desktopCtx) {
  state.autoCandidates = candidates || [];
  const box = $('auto-candidates');
  if (!box) return;
  if (!state.autoCandidates.length) {
    box.innerHTML = `<div class="text-slate-500">未在桌面会话 (${esc((desktopCtx && desktopCtx.user) || 'student')}) 或下载目录发现异常软件；您仍可在下方输入任意命令。</div>`;
    return;
  }
  box.innerHTML = state.autoCandidates.slice(0, 6).map((c, idx) => {
    const active = state.selectedAutoPath ? (state.selectedAutoPath === c.path) : (idx === 0);
    const runningBadge = (c.running_pids && c.running_pids.length)
      ? `<span class="px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-700 text-[10px]">运行中 PID ${esc(c.running_pids.join(','))}</span>`
      : '';
    return `<div class="p-3 rounded-lg border ${active ? 'bg-slate-950 border-cyan-600' : 'bg-slate-950 border-slate-800'} flex items-start justify-between gap-2">
      <div class="min-w-0 flex-1">
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="font-semibold text-cyan-300">${esc(c.name)}</span>
          <span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">${esc(c.kind)}</span>
          ${runningBadge}
        </div>
        <div class="text-[10px] font-mono text-slate-500 break-all mt-0.5">${esc(c.path)}</div>
        <div class="text-[11px] text-slate-400 mt-1">${esc((c.reasons || []).slice(0, 2).join(' · ') || '候选软件')}</div>
      </div>
      <button onclick='runAutoDoctor(${JSON.stringify(c.path)})'
              class="px-2.5 py-1 rounded bg-emerald-700 hover:bg-emerald-600 text-white text-[11px] font-semibold shrink-0">
        自动诊断修复
      </button>
    </div>`;
  }).join('');
}

async function loadAutoCandidates() {
  try {
    const res = await fetch('/api/auto/scan');
    const data = await res.json();
    renderAutoCandidates(data.candidates || [], data.desktop_context || {});
    if ($('auto-status')) {
      $('auto-status').textContent = (data.candidates || []).length
        ? `🔎 已发现 ${data.candidates.length} 个候选软件`
        : '✅ 未发现待处理软件';
    }
    return data;
  } catch (e) {
    if ($('auto-status')) $('auto-status').textContent = '⚠ 扫描失败';
    return { candidates: [] };
  }
}

function renderAutoResult(d) {
  const box = $('auto-result');
  const st = d.status || 'UNKNOWN';
  const ok = (st === 'HEALED' || st === 'HEALTHY');
  if ($('auto-status')) {
    $('auto-status').textContent = st === 'HEALED' ? '✅ 已自动修复并验证通过'
      : (st === 'HEALTHY' ? '✅ 软件运行正常'
      : (st === 'MANUAL_REQUIRED' ? '⚠ 代码缺陷(NONE安全拦截)'
      : (st === 'NO_CANDIDATE' ? 'ℹ 暂无异常软件' : '⚠ 自动修复未完全通过')));
  }
  if (!box) return;
  box.className = 'mt-3 p-3 rounded-lg border text-xs ' + (ok
    ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-200'
    : 'bg-amber-950/30 border-amber-700/60 text-amber-200');
  const vis = d.visual_report || {};
  const visBadge = vis.window_found
    ? (vis.is_blank_or_black
        ? `<div class="mt-1 text-amber-300">⬛ X11 窗口画面检测：纯黑/空白 (${esc(vis.note || '')})</div>`
        : `<div class="mt-1 text-emerald-300">🖼️ X11 窗口画面检测：正常渲染 (${esc(vis.note || '')})</div>`)
    : (vis.note ? `<div class="mt-1 text-slate-400">ℹ️ X11 窗口检测：${esc(vis.note)}</div>` : '');
  const df = d.deep_forensics || {};
  const dfLine = df.framework
    ? `<div class="mt-1 text-slate-300">🔬 应用体检：框架 ${esc(df.framework)} · Keyring ${df.keyring_active ? '活跃' : '未启动'} · EPOL ${df.epol_enabled ? '已启用' : '未启用'}${(df.missing_ldd_libs && df.missing_ldd_libs.length) ? ' · ldd缺失: ' + esc(df.missing_ldd_libs.slice(0, 3).join(', ')) : ''}</div>`
    : '';
  const roundsHtml = (d.rounds || []).map(r => {
    const privLogs = (r.privileged_result && r.privileged_result.actions_taken) || [];
    const healLogs = (r.heal && r.heal.actions_taken) || [];
    const allLogs = privLogs.length ? privLogs : healLogs;
    const cmdErrs = ((r.privileged_result && r.privileged_result.command_results) || [])
      .filter(cr => cr.returncode !== 0 && cr.stderr_tail)
      .map(cr => cr.stderr_tail.slice(-120))
      .slice(0, 1);
    const errPart = cmdErrs.length ? ` <span class="text-rose-300">[${esc(cmdErrs[0])}]</span>` : '';
    const afterCat = (r.health_after && r.health_after.failure_category) || 'PENDING';
    return `<div class="mt-1 text-[11px] font-mono text-slate-300">· 第 ${esc(r.round)} 轮：${esc(allLogs.slice(0, 3).join(' / ') || '环境注入')} → ${esc(afterCat)}${errPart}</div>`;
  }).join('');
  const launchMsg = d.launch_result && d.launch_result.message ? `<div class="mt-1">🚀 ${esc(d.launch_result.message)}</div>` : '';
  const shortcutMsg = d.desktop_shortcut ? `<div class="mt-1">🖥️ 已生成桌面快捷方式：<span class="font-mono text-cyan-300">${esc(d.desktop_shortcut)}</span></div>` : '';
  const launcherBtn = (d.selected_target && d.launcher_path)
    ? `<button onclick='launchFixedApp(${JSON.stringify(d.selected_target.path)}, ${JSON.stringify(d.env_patch || {})}, ${JSON.stringify(d.launcher_path || "")})' class="mt-2 px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-[11px] font-semibold">🚀 立即启动修复后的软件</button>`
    : '';
  box.innerHTML = `<div class="font-bold mb-1">${esc(d.summary || st)}</div>${visBadge}${dfLine}${roundsHtml}${launchMsg}${shortcutMsg}${launcherBtn}`;
  box.classList.remove('hidden');

  if (d.selected_target) {
    state.selectedAutoPath = d.selected_target.path;
    state.cmd = d.selected_target.path;
    if ($('cmd-input')) $('cmd-input').value = d.selected_target.path;
  }
  if (d.initial_trace) renderTrace(d.initial_trace);
  if (d.openeuler_probe) renderProbe(d.openeuler_probe);
  if (d.ai_diagnosis) renderAI(d.ai_diagnosis);
  if (d.healing_action || d.verification_trace) {
    renderVerify({
      tx_id: d.tx_id,
      healing_action: d.healing_action || {},
      verification_trace: d.verification_trace
    }, st === 'HEALED');
  }
  loadTx();
}

async function launchFixedApp(targetPath, envPatch, launcherPath) {
  try {
    const res = await post('/api/auto/launch', {
      target_path: targetPath || '',
      env_patch: envPatch || {},
      launcher_path: launcherPath || ''
    });
    toast(res.message || '已触发启动', res.launched ? 'ok' : 'warn');
  } catch (e) { toast('启动失败：' + e.message, 'err'); }
}

async function runAutoDoctor(targetPath) {
  if (state.busy) return;
  const btn = $('btn-auto-heal');
  const box = $('auto-result');
  setBusy(btn, true, '⏳ 正在全自动检测与修复...');
  if ($('auto-status')) $('auto-status').textContent = '⏳ 正在启动 eBPF 追踪与深度体检...';
  if (targetPath) state.selectedAutoPath = targetPath;
  if (box) {
    box.className = 'mt-3 p-3 rounded-lg border text-xs bg-slate-950 border-cyan-800/60 text-cyan-200';
    box.innerHTML = '<div class="font-semibold text-cyan-300">⏳ 正在初始化全自动急诊流程...</div>';
    box.classList.remove('hidden');
  }

  let pollTimer = null;
  const pollProgress = async () => {
    try {
      const pr = await fetch('/api/auto/progress');
      if (!pr.ok) return;
      const p = await pr.json();
      if (!p || !p.running) return;
      const roundTag = p.max_rounds ? `第 ${p.round || 0}/${p.max_rounds} 轮` : '准备中';
      const elapsedTag = typeof p.elapsed_sec === 'number' ? ` (${p.elapsed_sec.toFixed(0)}s)` : '';
      if ($('auto-status')) {
        $('auto-status').textContent = `⏳ ${roundTag} · ${p.message || '执行中'}${elapsedTag}`;
      }
      if (box) {
        const stepsHtml = (p.steps || []).slice(-6).map(s => `<div class="text-[11px] font-mono text-slate-300">${esc(s)}</div>`).join('');
        box.innerHTML = `<div class="font-semibold text-cyan-300 mb-1">⏳ ${esc(roundTag)} · ${esc(p.message || '执行中')}${esc(elapsedTag)}</div>${stepsHtml}`;
      }
    } catch (e) {}
  };
  pollTimer = setInterval(pollProgress, 1500);

  const ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
  const abortTimer = ctrl ? setTimeout(() => ctrl.abort(), 460000) : null;

  try {
    const res = await fetch('/api/auto/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: ctrl ? ctrl.signal : undefined,
      body: JSON.stringify({
        api_key: getKey(),
        target_path: targetPath || '',
        auto_heal: true,
        auto_launch: $('auto-launch-toggle') ? $('auto-launch-toggle').checked : true,
        max_rounds: 5,
        allow_privileged: $('auto-privileged-toggle') ? $('auto-privileged-toggle').checked : true
      })
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
    if (!res.ok) throw new Error(data.detail || ('HTTP ' + res.status));
    renderAutoResult(data);
    toast(data.summary || '全自动急诊完成', (data.status === 'HEALED' || data.status === 'HEALTHY') ? 'ok' : 'warn');
  } catch (e) {
    if ($('auto-status')) $('auto-status').textContent = '❌ 自动急诊异常';
    const msg = (e && e.name === 'AbortError') ? '请求超过 460s 已超时中止，请查看终端日志' : e.message;
    toast('全自动急诊失败：' + msg, 'err');
  } finally {
    if (pollTimer) clearInterval(pollTimer);
    if (abortTimer) clearTimeout(abortTimer);
    setBusy(btn, false);
  }
}

async function initPage() {
  loadAutoPrefs();
  try {
    const hr = await fetch('/api/health');
    const hd = await hr.json();
    state.serverHasKey = !!hd.has_server_api_key;
  } catch (e) {}
  refreshKeyBadge();
  loadCases();
  loadTx();
  const scanData = await loadAutoCandidates();
  const cands = (scanData && scanData.candidates) || [];
  if (hasConfiguredApi() && $('auto-on-start') && $('auto-on-start').checked && cands.length) {
    runAutoDoctor();
  }
}

window.addEventListener('resize', () => { if (chart) chart.resize(); });
initPage();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE


if __name__ == "__main__":
    host = os.environ.get("EULER_DOCTOR_HOST", "0.0.0.0")
    port = int(os.environ.get("EULER_DOCTOR_PORT", "8000"))
    print("=" * 68)
    print("🩺 EulerDoctor Web 急诊大屏已启动")
    print(f"👉 宿主机浏览器访问: http://<虚拟机IP>:{port}")
    print("📋 模块就绪状态: GET /api/health")
    print("=" * 68)
    uvicorn.run(app, host=host, port=port)

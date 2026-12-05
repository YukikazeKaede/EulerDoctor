#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
断网渲染验证台：把 web_server.py 里的 HTML_PAGE 抽成独立页面，
桩掉全部 /api 请求，并自动触发"任意命令诊断"与"压测"，
用于在无网络（CDN 全部不可达）条件下截图检查排版与图表。

用法：python3 tools/make_offline_harness.py <web_server.py> <输出.html>
"""
import json
import pathlib
import re
import sys

src_path, out_path = sys.argv[1], sys.argv[2]
src = pathlib.Path(src_path).read_text(encoding="utf-8")
html = re.search(r'HTML_PAGE = r"""(.*?)"""', src, re.S).group(1)

CASES = [
    (1, "动态链接/共享库缺失", "启动 app 时 libffi.so.7 找不到，ELF DT_NEEDED 加载失败"),
    (2, "包管理器依赖冲突", "dnf 安装时 glibc 版本冲突导致依赖求解失败"),
    (3, "文件权限不足 (DAC)", "应用无法写入 /var/log/euler_app/run.log，返回 -EACCES"),
    (4, "端口已被占用", "监听 9099 端口时 bind 返回 -EADDRINUSE"),
    (5, "后端服务未启动", "连接 6380 端口时 connect 返回 -ECONNREFUSED"),
    (6, "特权端口与降权运行", "uid=65534 绑定 80 端口触发 -EPERM"),
    (7, "段错误 (SIGSEGV)", "空指针解引用触发内核 signal_deliver，退出码 -11"),
]

TRACE = {
    "cmd": "python3 -m chaos_lab.run_chaos_case 1",
    "pid": 4127,
    "tracked_pids": [4127, 4128, 4131],
    "exit_code": 127,
    "duration_ms": 43.6,
    "ebpf_mode": "BCC_KERNEL_EBPF",
    "stdout": "",
    "stderr": "Traceback (most recent call last):\n  File \"/opt/app/main.py\", line 12, in <module>\n"
              "ImportError: libffi.so.7: cannot open shared object file: No such file or directory",
    "kernel_events": [
        {"pid": 4127, "comm": "python3", "syscall": "openat",
         "target": "/usr/lib64/libffi.so.7", "errno_str": "-ENOENT", "errno_code": -2},
        {"pid": 4128, "comm": "python3", "syscall": "openat",
         "target": "/tmp/euler_doctor_sandbox/lib/libtinfo.so.6", "errno_str": "-ENOENT", "errno_code": -2},
    ],
}

PROBE = {
    "os_pretty_name": "openEuler 24.03 LTS-SP4",
    "kernel_arch": "aarch64 (6.6.0-159.4.3.154.oe2403sp4)",
    "system_evidence": [
        "内核与用户态架构一致：aarch64 / ELF 64-bit LSB ARM aarch64",
        "dnf 可用性：openEuler-24.03-LTS-SP4 源可达",
        "已安装 libffi-3.4.4，但缺少 ABI 兼容包 libffi.so.7",
        "ldconfig 缓存未包含 /opt/app/lib",
    ],
    "rag_matches": [{"id": "kb_001", "score": 0.94}],
}

AI = {
    "engine": "DeepSeek-chat（云端） + 本地 RAG 门控",
    "degraded": False,
    "root_cause": "进程在 execve 后的动态链接阶段找不到 libffi.so.7。系统实际安装的是 libffi-3.4.4（提供 libffi.so.8），"
                  "而应用二进制记录的 DT_NEEDED 仍是旧 ABI 的 libffi.so.7，属于典型的跨发行版 ABI 断链，而非权限或磁盘问题。",
    "mechanism_analysis": "内核在 openat(/usr/lib64/libffi.so.7) 处返回 -ENOENT，ld.so 依序搜索 DT_RPATH、"
                          "LD_LIBRARY_PATH、ldconfig 缓存与默认路径均未命中，最终以退出码 127 终止。"
                          "eBPF 的 sched_process_fork 探针同时捕获到 3 个 PID，说明故障发生在 fork 出的子进程内。",
    "fix_plan": "在事务沙箱内建立 ABI 兼容软链接 /tmp/euler_doctor_sandbox/lib/libffi.so.7 -> libffi.so.8，"
                "并通过 LD_LIBRARY_PATH 注入重跑验证；不改动 /usr/lib64 系统目录。",
    "safety_note": "全部动作限定在 /tmp/euler_doctor_sandbox，落盘前已记录快照，可用 tx_id 一键无损回滚。",
    "repair_actions": [
        {"action_type": "SYMLINK_LIB", "risk_level": "LOW",
         "params": {"target": "libffi.so.7", "source": "libffi.so.8", "scope": "sandbox"}},
    ],
}

BENCH = {
    "cmd": "python3 -c \"import os; [os.stat('/etc/hostname') for _ in range(20000)]\"",
    "ebpf_mode": "BCC_KERNEL_EBPF",
    "baseline_ms": 64.47, "native_ms": 64.47, "ebpf_ms": 108.75, "strace_ms": 1266.61,
    "strace_available": True, "speedup_ratio": 11.52, "ebpf_overhead_pct": 68.68,
    "estimated": False, "source": "kernel_benchmark", "note": "",
}

TXN = {"transactions": [
    {"tx_id": "tx_1763702741001", "timestamp": "2026-11-21 19:05:41", "rolled_back": False,
     "actions_taken": ["SYMLINK_LIB libffi.so.7 -> libffi.so.8"]},
    {"tx_id": "tx_1763702412007", "timestamp": "2026-11-21 19:00:12", "rolled_back": True,
     "actions_taken": ["CHMOD_FIX /var/log/euler_app/run.log"]},
]}

STUB = """
<script>
/* ===== 断网验证桩：接管全部 /api 请求，模拟已产生真实数据的前端状态 ===== */
const __CASES__ = %(cases)s, __TRACE__ = %(trace)s, __PROBE__ = %(probe)s,
      __AI__ = %(ai)s, __BENCH__ = %(bench)s, __TXN__ = %(txn)s;
window.fetch = function (url, opt) {
  const u = String(url);
  let body = {};
  if (u.indexOf('/api/cases') === 0) body = { cases: __CASES__ };
  else if (u.indexOf('/api/transactions') === 0) body = __TXN__;
  else if (u.indexOf('/api/benchmark') === 0) body = __BENCH__;
  else if (u.indexOf('/api/diagnose_custom') === 0) body = {
    cmd: __TRACE__.cmd, trace: __TRACE__, openeuler_probe: __PROBE__,
    ai_diagnosis: __AI__, repair_actions: __AI__.repair_actions };
  else if (u.indexOf('/api/diagnose/') === 0) body = {
    case_meta: __CASES__[0], initial_trace: __TRACE__, openeuler_probe: __PROBE__,
    ai_diagnosis: __AI__, healing_action: null, verification_trace: null };
  else if (u.indexOf('/api/heal_custom') === 0) body = {
    status: 'HEALED', tx_id: 'tx_1763702800123',
    healing_action: { status: 'HEALED', tx_id: 'tx_1763702800123',
      log_lines: ['快照已记录：/tmp/euler_doctor_sandbox/tx_1763702800123',
                  'SYMLINK_LIB 已建立：libffi.so.7 -> libffi.so.8',
                  'LD_LIBRARY_PATH 注入：/tmp/euler_doctor_sandbox/lib'],
      actions_taken: ['SYMLINK_LIB libffi.so.7 -> libffi.so.8'] },
    env_patch: { LD_LIBRARY_PATH: '/tmp/euler_doctor_sandbox/lib' },
    verification_trace: Object.assign({}, __TRACE__, {exit_code: 0, duration_ms: 51.2, stderr: '', kernel_events: []}),
    success: true, skipped: false };
  else if (u.indexOf('/api/rollback') === 0) body = {
    status: 'ROLLED_BACK', tx_id: 'tx_1763702800123',
    reverted_actions: ['已删除软链接 libffi.so.7', '已恢复事务前快照'] };
  return Promise.resolve({ ok: true, status: 200,
    json: () => Promise.resolve(body), text: () => Promise.resolve(JSON.stringify(body)) });
};
/* 自动跑一遍"任意命令诊断 → 一键自愈 → 压测"，把页面填满再截图 */
window.addEventListener('load', function () {
  setTimeout(function () { try { runCustom(); } catch (e) { console.error(e); } }, 400);
  setTimeout(function () { try { triggerHeal(); } catch (e) { console.error(e); } }, 1200);
  setTimeout(function () { try { runBenchPreset('stat20000'); } catch (e) { console.error(e); } }, 2000);
});
</script>
""" % {
    "cases": json.dumps([{"id": i, "category": c, "title": t} for i, c, t in CASES], ensure_ascii=False),
    "trace": json.dumps(TRACE, ensure_ascii=False),
    "probe": json.dumps(PROBE, ensure_ascii=False),
    "ai": json.dumps(AI, ensure_ascii=False),
    "bench": json.dumps(BENCH, ensure_ascii=False),
    "txn": json.dumps(TXN, ensure_ascii=False),
}

# 桩必须插在主脚本之前（主脚本末尾会立刻调用 loadCases/loadTx）
idx = html.index("<script>\nconst KEY_STORE")
html = html[:idx] + STUB + "\n" + html[idx:]

pathlib.Path(out_path).write_text(html, encoding="utf-8")
print("验证页面已生成:", out_path, len(html), "B")

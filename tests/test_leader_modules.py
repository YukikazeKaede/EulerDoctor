#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
队长模块专项自测脚本 (在 openEuler 虚拟机中使用 sudo 运行)
用法：sudo python3 -m tests.test_leader_modules
测试内容：
1. 任意命令行进程文件缺失追踪 (openat / newfstatat -> -ENOENT)
2. 父子进程派生追踪 (sh -c 拉起子进程)
3. 真实网络 sockaddr_in IP 与端口提取 (connect -> -ECONNREFUSED)
4. 致命崩溃信号捕获 (SIGSEGV)
5. 通用修复原语 (WRITE_CONF / CHMOD_FIX / SYMLINK_LIB) 与通用事务回滚
6. eBPF vs strace 性能对比测试
"""
import json
import os
import sys

from edoctor.ebpf_tracer import run_benchmark_vs_strace, run_with_ebpf_trace
from edoctor.healer_sandbox import execute_repair_actions, list_transactions, rollback_transaction


def sep(title: str):
    print("\n" + "=" * 72)
    print(f"🧪 {title}")
    print("=" * 72)


def main():
    sep("1. 测试任意短命令零竞态 eBPF 追踪 (ls /non_existent_euler_path)")
    res1 = run_with_ebpf_trace(["ls", "/non_existent_euler_path"])
    print(json.dumps(res1, ensure_ascii=False, indent=2))
    if os.geteuid() == 0:
        assert res1["ebpf_mode"] == "BCC_KERNEL_EBPF", f"root 下应启用内核 eBPF，实际模式: {res1['ebpf_mode']}"
    assert any(ev["errno_code"] == -2 for ev in res1["kernel_events"]), "应捕获到 -ENOENT (-2)"

    sep("2. 测试父子进程树派生追踪 (sh -c 拉起子进程 cat)")
    res2 = run_with_ebpf_trace(["sh", "-c", "cat /tmp/not_exist_child_probe_file; true"])
    print(f"ebpf_mode={res2['ebpf_mode']}, tracked_pids={res2['tracked_pids']}")
    print(json.dumps(res2["kernel_events"], ensure_ascii=False, indent=2))
    assert any("not_exist_child_probe_file" in ev["target"] for ev in res2["kernel_events"]), "应捕获到子进程失败调用"

    sep("3. 测试网络 sockaddr_in 真实端口解析 (connect & bind)")
    sock_py = (
        "import socket; s=socket.socket(); "
        "s.connect(('127.0.0.1', 16399))"
    )
    res3 = run_with_ebpf_trace([sys.executable, "-c", sock_py])
    print("connect 捕获:", json.dumps(res3["kernel_events"], ensure_ascii=False, indent=2))
    assert any(ev["syscall"] == "connect" and "16399" in ev["target"] for ev in res3["kernel_events"]), "应提取出真实端口 16399"

    import socket as _sock
    blocker = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = blocker.getsockname()[1]
    try:
        bind_py = f"import socket; s=socket.socket(); s.bind(('127.0.0.1', {busy_port}))"
        res3b = run_with_ebpf_trace([sys.executable, "-c", bind_py])
        print("bind 冲突捕获:", json.dumps(res3b["kernel_events"], ensure_ascii=False, indent=2))
        assert any(ev["syscall"] == "bind" and str(busy_port) in ev["target"] for ev in res3b["kernel_events"]), "应提取出真实冲突 bind 端口"
    finally:
        blocker.close()

    sep("4. 测试内核崩溃信号捕获 (SIGSEGV)")
    sig_py = "import os, signal; os.kill(os.getpid(), signal.SIGSEGV)"
    res4 = run_with_ebpf_trace([sys.executable, "-c", sig_py])
    print(json.dumps(res4["kernel_events"], ensure_ascii=False, indent=2))
    assert any(ev["syscall"] == "signal" and "SIGSEGV" in ev["target"] for ev in res4["kernel_events"]), "应捕获到 SIGSEGV 信号"

    sep("5. 测试通用修复原语 (WRITE_CONF + CHMOD_FIX) 与通用事务回滚")
    test_conf = "/tmp/euler_doctor_test_app.conf"
    if os.path.exists(test_conf):
        os.remove(test_conf)

    # 先验证读取缺失报错
    before = run_with_ebpf_trace(["cat", test_conf])
    assert before["exit_code"] != 0

    heal_res = execute_repair_actions(
        [
            {"action_type": "WRITE_CONF", "params": {"path": test_conf, "content": "ok=1\n"}},
            {"action_type": "CHMOD_FIX", "params": {"path": test_conf, "mode": "0644"}},
        ],
        tx_id="unit_test_tx_01",
    )
    print("修复结果:", json.dumps(heal_res, ensure_ascii=False, indent=2))

    after = run_with_ebpf_trace(["cat", test_conf])
    assert after["exit_code"] == 0 and after["stdout"] == "ok=1"

    rb_res = rollback_transaction("unit_test_tx_01")
    print("回滚结果:", json.dumps(rb_res, ensure_ascii=False, indent=2))
    assert not os.path.exists(test_conf), "回滚后新建测试文件应被删除"
    print("事务列表数量:", len(list_transactions()))

    sep("6. 测试 eBPF vs strace 性能压测对比")
    bench = run_benchmark_vs_strace([sys.executable, "-m", "chaos_lab.run_chaos_case", "1"])
    print(json.dumps(bench, ensure_ascii=False, indent=2))

    print("\n🎉 队长负责的全部 OS 内核追踪与通用自愈沙箱核心测试通过！")


if __name__ == "__main__":
    main()

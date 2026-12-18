#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EulerDoctor - 事务型安全沙箱自愈执行器 (支持通用修复原语与一键时光机回滚)
严格遵循 team_tasks/00_团队协作与接口总规范.md 中的【契约 D】。
"""
import glob
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from typing import Any, Dict, List

SANDBOX_DIR = "/tmp/euler_doctor_sandbox"
SANDBOX_LIB_DIR = os.path.join(SANDBOX_DIR, "lib")
BACKUP_DIR = os.path.join(SANDBOX_DIR, "backups")
SNAPSHOT_FILE = os.path.join(SANDBOX_DIR, "rollback_journal.json")

# 严格保护的系统核心进程、端口与关键文件（防止 AI 误操作破坏宿主系统）
PROTECTED_PROCESS_NAMES = {
    "systemd",
    "init",
    "sshd",
    "dbus-daemon",
    "NetworkManager",
    "firewalld",
    "journald",
    "systemd-journald",
    "udevd",
}
PROTECTED_PORTS = {22}
FORBIDDEN_WRITE_PATHS = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/fstab",
    "/etc/ssh/sshd_config",
}
ALLOWED_WRITE_PREFIXES = ("/etc/", "/tmp/", "/opt/", "/var/", "/home/")
VALID_PKG_RE = re.compile(r"^[a-zA-Z0-9._+-]+$")
VALID_FILENAME_RE = re.compile(r"^[a-zA-Z0-9._+-]+$")


def _ensure_sandbox_dirs() -> None:
    os.makedirs(SANDBOX_DIR, exist_ok=True)
    os.makedirs(SANDBOX_LIB_DIR, exist_ok=True)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    if os.name == "posix":
        for d in (SANDBOX_DIR, SANDBOX_LIB_DIR):
            try:
                os.chmod(d, 0o755)
            except OSError:
                pass


def _chown_home_target(conf_path: str, home_root: str) -> None:
    """root 在 /home/<user>/ 下生成桌面快捷方式或脚本时，同步归还属主以便桌面用户直接双击运行。"""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    if not hasattr(os, "chown"):
        return
    try:
        st = os.stat(home_root)
    except OSError:
        return
    uid, gid = st.st_uid, st.st_gid
    try:
        cur = os.path.dirname(conf_path)
        while cur and cur != home_root and cur.startswith(home_root + "/"):
            try:
                if os.stat(cur).st_uid == 0:
                    os.chown(cur, uid, gid)
            except OSError:
                pass
            cur = os.path.dirname(cur)
        os.chown(conf_path, uid, gid)
    except OSError:
        pass


def _spawn_mock_tcp_service(port: int, pid_file: str) -> int:
    """
    使用独立的 subprocess.Popen 守护方式拉起模拟 TCP 服务，避免在 Web 多线程内 os.fork() 污染 socket/fd。
    """
    server_code = (
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"s.bind(('127.0.0.1', {int(port)}))\n"
        "s.listen(8)\n"
        "while True:\n"
        "    c, _ = s.accept()\n"
        "    c.close()\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", server_code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    with open(pid_file, "w", encoding="utf-8") as f:
        f.write(str(proc.pid))
    time.sleep(0.15)
    return proc.pid


def _find_port_pids(port: int) -> List[int]:
    pids = set()
    # 1. 优先用 ss -tulnp 定位
    try:
        out = subprocess.check_output(
            ["ss", "-tulnp"], stderr=subprocess.DEVNULL, text=True, timeout=3
        )
        for line in out.splitlines():
            if f":{port} " in line or line.endswith(f":{port}") or f":{port}\t" in line:
                for m in re.finditer(r"pid=(\d+)", line):
                    pids.add(int(m.group(1)))
    except Exception:
        pass

    # 2. 补充 lsof -ti tcp:<port>
    if not pids:
        try:
            out = subprocess.check_output(
                ["lsof", "-ti", f"tcp:{port}"], stderr=subprocess.DEVNULL, text=True, timeout=3
            )
            for token in out.split():
                if token.isdigit():
                    pids.add(int(token))
        except Exception:
            pass
    return sorted(pids)


def _is_protected_pid(pid: int) -> bool:
    if pid <= 1 or pid == os.getpid() or pid == os.getppid():
        return True
    comm_path = f"/proc/{pid}/comm"
    cmdline_path = f"/proc/{pid}/cmdline"
    try:
        with open(comm_path, "r", encoding="utf-8", errors="replace") as f:
            comm = f.read().strip()
        if comm in PROTECTED_PROCESS_NAMES:
            return True
    except OSError:
        pass
    try:
        with open(cmdline_path, "r", encoding="utf-8", errors="replace") as f:
            cmdline = f.read().replace("\x00", " ")
        if "edoctor.web_server" in cmdline:
            return True
    except OSError:
        pass
    return False


def execute_repair_actions(actions: List[Dict[str, Any]], tx_id: str = "") -> Dict[str, Any]:
    """
    通用事务型自愈执行器：严格校验白名单动作原语，记录可逆回滚日志 tx_<tx_id>.json。
    """
    _ensure_sandbox_dirs()
    raw_tx_id = tx_id.strip() if tx_id else f"tx_{int(time.time() * 1000)}"
    tx_id = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_tx_id)
    actions_taken: List[str] = []
    rollback_steps: List[Dict[str, Any]] = []
    has_executable_action = False
    blocked_count = 0
    non_blocked_count = 0

    for act in actions or []:
        action_type = str(act.get("action_type", "")).upper().strip()
        params = act.get("params") or {}

        if action_type == "NONE" or not action_type:
            actions_taken.append("[跳过] AI 判定属代码级缺陷或需人工决策 (NONE)，拒绝自动修改系统")
            continue

        has_executable_action = True

        if action_type == "SYMLINK_LIB":
            link_name = str(params.get("link_name", "")).strip()
            source_lib = str(params.get("source_lib", "")).strip()
            if not VALID_FILENAME_RE.match(link_name):
                actions_taken.append(f"[已拦截] 非法动态库文件名: {link_name}")
                blocked_count += 1
                continue
            if not source_lib or not os.path.exists(source_lib):
                # 自动按库基名在 /usr/lib64 搜索候选版本
                base_prefix = link_name.split(".so")[0] + ".so"
                candidates = sorted(glob.glob(f"/usr/lib64/{base_prefix}*"))
                source_lib = candidates[0] if candidates else ""
            if not source_lib or not os.path.exists(source_lib):
                actions_taken.append(f"[跳过] 本机未找到可用于软链接的高版本源库: {params.get('source_lib')}")
                non_blocked_count += 1
                continue

            link_path = os.path.join(SANDBOX_LIB_DIR, link_name)
            prev_target = os.readlink(link_path) if os.path.islink(link_path) else None
            existed = os.path.lexists(link_path)
            if existed:
                os.remove(link_path)
            os.symlink(source_lib, link_path)
            rollback_steps.append(
                {
                    "action_type": "SYMLINK_LIB",
                    "link_path": link_path,
                    "existed": existed,
                    "prev_target": prev_target,
                }
            )
            actions_taken.append(f"在沙箱库目录创建软链接: {link_path} -> {source_lib}")

        elif action_type == "DNF_INSTALL":
            pkg = str(params.get("package_name", "")).strip()
            if not pkg or not VALID_PKG_RE.match(pkg):
                actions_taken.append(f"[安全拦截] 非法 DNF 软件包名: {pkg}")
                blocked_count += 1
                continue
            already_installed = (
                subprocess.run(["rpm", "-q", pkg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
                == 0
            )
            if already_installed:
                actions_taken.append(f"软件包 {pkg} 已存在，无需重复安装")
                non_blocked_count += 1
                continue
            dnf_ok = False
            dnf_err = ""
            try:
                proc = subprocess.run(
                    ["dnf", "install", "-y", pkg],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=60,
                )
                if proc.returncode == 0:
                    dnf_ok = True
                    rollback_steps.append(
                        {
                            "action_type": "DNF_INSTALL",
                            "package_name": pkg,
                            "newly_installed": True,
                        }
                    )
                    actions_taken.append(f"已通过 DNF 安装 openEuler 软件包: {pkg}")
                else:
                    dnf_err = f"[安装失败] dnf install -y {pkg} 返回码 {proc.returncode}"
            except subprocess.TimeoutExpired:
                dnf_err = f"[安装超时] dnf install -y {pkg} 超过 60s"

            if not dnf_ok:
                if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
                    try:
                        from edoctor import privileged_healer

                        retry_res = privileged_healer.execute_privileged_commands(
                            [
                                {
                                    "cmd": f"dnf install -y {pkg}",
                                    "purpose": f"使用加速镜像重试安装 {pkg}",
                                    "run_as": "root",
                                }
                            ],
                            tx_id=f"{tx_id}_dnf",
                        )
                        if retry_res.get("succeeded", 0) > 0:
                            dnf_ok = True
                            rollback_steps.append(
                                {
                                    "action_type": "DNF_INSTALL",
                                    "package_name": pkg,
                                    "newly_installed": True,
                                }
                            )
                            actions_taken.append(f"已通过加速镜像补装 openEuler 软件包: {pkg}")
                    except Exception:
                        pass
                if not dnf_ok:
                    actions_taken.append(dnf_err or f"[安装失败] dnf install -y {pkg}")
                    non_blocked_count += 1

        elif action_type == "CHMOD_FIX":
            raw_path = str(params.get("path", "")).strip()
            if not raw_path or not os.path.isabs(raw_path):
                actions_taken.append(f"[安全拦截] 非法或非绝对权限路径: {raw_path}")
                blocked_count += 1
                continue
            target_path = os.path.abspath(raw_path)
            raw_mode = str(params.get("mode", "0666")).strip()
            if (
                not target_path
                or target_path in FORBIDDEN_WRITE_PATHS
                or target_path == "/"
                or target_path.startswith(("/dev/", "/proc/", "/sys/", "/boot/"))
            ):
                actions_taken.append(f"[安全拦截] 禁止修改关键系统路径权限: {target_path}")
                blocked_count += 1
                continue
            if not os.path.exists(target_path):
                actions_taken.append(f"[跳过] 待修复权限路径不存在: {target_path}")
                non_blocked_count += 1
                continue
            old_mode = oct(stat.S_IMODE(os.stat(target_path).st_mode))
            parsed_mode = int(raw_mode, 8) if isinstance(params.get("mode"), str) else int(params.get("mode"))
            os.chmod(target_path, parsed_mode)

            # 兼容靶场 Case 3 防重入标记
            case3_flag = None
            if target_path == "/var/log/euler_app/run.log":
                case3_flag = os.path.join(SANDBOX_DIR, "case3_fixed")
                with open(case3_flag, "w", encoding="utf-8") as f:
                    f.write("fixed")

            rollback_steps.append(
                {
                    "action_type": "CHMOD_FIX",
                    "path": target_path,
                    "old_mode": old_mode,
                    "extra_flag": case3_flag,
                }
            )
            actions_taken.append(f"已修改权限 {target_path}: {old_mode} -> {oct(parsed_mode)}")

        elif action_type == "KILL_PORT_PID":
            try:
                port = int(params.get("port", 0))
            except (TypeError, ValueError):
                port = 0
            if port <= 0 or port > 65535 or port in PROTECTED_PORTS:
                actions_taken.append(f"[安全拦截] 非法或受保护端口: {port}")
                blocked_count += 1
                continue

            killed_pids = []
            candidate_pids = set(_find_port_pids(port))

            # 兼容靶场 Case 4 记录的僵尸 PID
            zombie_pid_file = f"/tmp/euler_doctor_zombie_{port}.pid"
            if os.path.exists(zombie_pid_file):
                try:
                    with open(zombie_pid_file, "r", encoding="utf-8") as f:
                        candidate_pids.add(int(f.read().strip()))
                except Exception:
                    pass

            for pid in sorted(candidate_pids):
                if _is_protected_pid(pid):
                    actions_taken.append(f"[安全保护] 跳过受保护核心进程 PID {pid}")
                    continue
                try:
                    os.kill(pid, signal.SIGTERM)
                    time.sleep(0.1)
                    try:
                        os.kill(pid, 0)
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    killed_pids.append(pid)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    actions_taken.append(f"[权限不足] 无法终止端口 {port} 占用进程 PID {pid}")

            if os.path.exists(zombie_pid_file):
                os.remove(zombie_pid_file)

            case4_flag = None
            if port == 9099:
                case4_flag = os.path.join(SANDBOX_DIR, "case4_fixed")
                with open(case4_flag, "w", encoding="utf-8") as f:
                    f.write("fixed")

            rollback_steps.append(
                {
                    "action_type": "KILL_PORT_PID",
                    "port": port,
                    "killed_pids": killed_pids,
                    "extra_flag": case4_flag,
                }
            )
            actions_taken.append(
                f"已释放端口 {port}/tcp，清理占用进程 PIDs: {killed_pids or '无残留进程'}"
            )

        elif action_type == "WRITE_CONF":
            raw_path = str(params.get("path", "")).strip()
            if not raw_path or not os.path.isabs(raw_path):
                actions_taken.append(f"[安全拦截] 非法或非绝对配置文件路径: {raw_path}")
                blocked_count += 1
                continue
            conf_path = os.path.abspath(raw_path)
            content = str(params.get("content", ""))
            if (
                not conf_path.startswith(ALLOWED_WRITE_PREFIXES)
                or conf_path in FORBIDDEN_WRITE_PATHS
                or conf_path.startswith("/etc/ssh/")
            ):
                actions_taken.append(f"[安全拦截] 路径不在允许的配置写入白名单内: {conf_path}")
                blocked_count += 1
                continue

            existed = os.path.exists(conf_path)
            backup_path = None
            if existed:
                safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", conf_path.strip("/\\"))
                backup_path = os.path.join(BACKUP_DIR, f"{tx_id}_{safe_name}.bak")
                shutil.copy2(conf_path, backup_path)

            os.makedirs(os.path.dirname(conf_path), exist_ok=True)
            with open(conf_path, "w", encoding="utf-8") as f:
                f.write(content)
            if conf_path.startswith("/home/"):
                parts = conf_path.split("/")
                if len(parts) >= 3 and parts[1] == "home" and parts[2]:
                    _chown_home_target(conf_path, f"/home/{parts[2]}")

            rollback_steps.append(
                {
                    "action_type": "WRITE_CONF",
                    "path": conf_path,
                    "existed": existed,
                    "backup_path": backup_path,
                }
            )
            actions_taken.append(f"已生成/更新配置文件: {conf_path}")

        elif action_type == "START_MOCK_SERVICE":
            try:
                port = int(params.get("port", 0))
            except (TypeError, ValueError):
                port = 0
            if port < 1024 or port > 65535:
                actions_taken.append(f"[安全拦截] 仅允许拉起非特权端口模拟守护服务: {port}")
                blocked_count += 1
                continue

            pid_file = f"/tmp/euler_doctor_mock_{port}.pid"
            if not _find_port_pids(port):
                new_pid = _spawn_mock_tcp_service(port, pid_file)
                rollback_steps.append(
                    {
                        "action_type": "START_MOCK_SERVICE",
                        "port": port,
                        "pid": new_pid,
                        "pid_file": pid_file,
                    }
                )
                actions_taken.append(f"已拉起本地兼容守护服务 127.0.0.1:{port} (PID: {new_pid})")
            else:
                actions_taken.append(f"端口 127.0.0.1:{port} 已有服务正在监听")
                non_blocked_count += 1

        else:
            actions_taken.append(f"[安全拦截] 未知或不在白名单内的动作类型: {action_type}")
            blocked_count += 1

    if not has_executable_action and not rollback_steps:
        return {
            "status": "SKIPPED",
            "tx_id": "",
            "actions_taken": actions_taken or ["[跳过] 未传入可执行修复动作"],
            "env_patch": {},
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    if not rollback_steps and blocked_count > 0 and non_blocked_count == 0:
        return {
            "status": "BLOCKED",
            "tx_id": "",
            "actions_taken": actions_taken,
            "env_patch": {},
            "has_blocked_actions": True,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    tx_record = {
        "tx_id": tx_id,
        "status": "HEALED",
        "rolled_back": False,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "actions_requested": actions,
        "actions_taken": actions_taken,
        "rollback_steps": rollback_steps,
    }
    tx_file = os.path.join(SANDBOX_DIR, f"tx_{tx_id}.json")
    with open(tx_file, "w", encoding="utf-8") as f:
        json.dump(tx_record, f, ensure_ascii=False, indent=2)

    result = {
        "status": "HEALED",
        "tx_id": tx_id,
        "actions_taken": actions_taken,
        "env_patch": {"LD_LIBRARY_PATH": SANDBOX_LIB_DIR},
        "timestamp": tx_record["timestamp"],
    }
    if blocked_count > 0:
        result["has_blocked_actions"] = True
    return result


def rollback_transaction(tx_id: str) -> Dict[str, Any]:
    """
    通用事务回滚：按逆序撤销 tx_<tx_id>.json 中记录的所有修改操作。
    """
    _ensure_sandbox_dirs()
    tx_id = re.sub(r"[^a-zA-Z0-9._-]", "_", tx_id.strip())
    tx_file = os.path.join(SANDBOX_DIR, f"tx_{tx_id}.json")
    if not os.path.exists(tx_file):
        return {
            "status": "NOT_FOUND",
            "tx_id": tx_id,
            "reverted_actions": [f"未找到事务快照记录: {tx_file}"],
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    with open(tx_file, "r", encoding="utf-8") as f:
        tx_record = json.load(f)

    reverted: List[str] = []
    for step in reversed(tx_record.get("rollback_steps", [])):
        stype = step.get("action_type")

        if stype == "SYMLINK_LIB":
            link_path = step["link_path"]
            if os.path.lexists(link_path):
                os.remove(link_path)
            if step.get("existed") and step.get("prev_target"):
                os.symlink(step["prev_target"], link_path)
                reverted.append(f"已恢复原有软链接: {link_path} -> {step['prev_target']}")
            else:
                reverted.append(f"已移除沙箱兼容软链接: {link_path}")

        elif stype == "CHMOD_FIX":
            target_path = step["path"]
            old_mode = step["old_mode"]
            if step.get("extra_flag") and os.path.exists(step["extra_flag"]):
                os.remove(step["extra_flag"])
            if os.path.exists(target_path):
                os.chmod(target_path, int(old_mode, 8))
                reverted.append(f"已还原文件权限 {target_path} -> {old_mode}")

        elif stype == "WRITE_CONF":
            conf_path = step["path"]
            if step.get("existed") and step.get("backup_path") and os.path.exists(step["backup_path"]):
                shutil.copy2(step["backup_path"], conf_path)
                reverted.append(f"已从备份还原原配置文件: {conf_path}")
            else:
                if os.path.exists(conf_path):
                    os.remove(conf_path)
                reverted.append(f"已删除新建配置文件: {conf_path}")

        elif stype == "START_MOCK_SERVICE":
            pid = step.get("pid")
            pid_file = step.get("pid_file")
            if pid:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if pid_file and os.path.exists(pid_file):
                os.remove(pid_file)
            reverted.append(f"已停止模拟守护服务 (端口 {step.get('port')}, PID {pid})")

        elif stype == "KILL_PORT_PID":
            if step.get("extra_flag") and os.path.exists(step["extra_flag"]):
                os.remove(step["extra_flag"])
            reverted.append(
                f"已清除端口 {step.get('port')} 修复状态标记（原占用僵尸进程 PID {step.get('killed_pids')} 已终止）"
            )

        elif stype == "DNF_INSTALL":
            pkg = step.get("package_name")
            reverted.append(
                f"已标记 DNF 安装事务（为保护依赖完整未自动卸载，如需卸载请执行: sudo dnf remove -y {pkg}）"
            )

        elif stype == "SAFE_CMD":
            rb_cmd = str(step.get("rollback_cmd") or "").strip()
            purpose = str(step.get("purpose") or step.get("cmd") or "").strip()
            if rb_cmd:
                try:
                    from edoctor import privileged_healer

                    ok, reason = privileged_healer.validate_safe_command(rb_cmd)
                    if ok:
                        subprocess.run(
                            ["/bin/sh", "-c", rb_cmd] if os.name == "posix" else rb_cmd,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=30,
                            shell=(os.name != "posix"),
                        )
                        reverted.append(f"已执行逆向回滚指令 ({purpose}): {rb_cmd}")
                    else:
                        reverted.append(f"逆向回滚指令被安全护栏跳过 ({reason}): {rb_cmd}")
                except Exception as exc:
                    reverted.append(f"逆向回滚指令执行异常 ({purpose}): {exc}")
            else:
                reverted.append(f"已记录高权限操作事务（无自动逆命令）: {purpose}")

    tx_record["rolled_back"] = True
    tx_record["rollback_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(tx_file, "w", encoding="utf-8") as f:
        json.dump(tx_record, f, ensure_ascii=False, indent=2)

    return {
        "status": "ROLLED_BACK",
        "tx_id": tx_id,
        "reverted_actions": reverted,
        "timestamp": tx_record["rollback_time"],
    }


def list_transactions() -> List[Dict[str, Any]]:
    _ensure_sandbox_dirs()
    items = []
    for path in sorted(glob.glob(os.path.join(SANDBOX_DIR, "tx_*.json")), reverse=True):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            items.append(
                {
                    "tx_id": data.get("tx_id"),
                    "timestamp": data.get("timestamp"),
                    "rolled_back": data.get("rolled_back", False),
                    "actions_taken": data.get("actions_taken", []),
                }
            )
        except Exception:
            continue
    return items


def apply_healing(case_id: int) -> Dict[str, Any]:
    """
    兼容既有靶场接口：将 case_id 映射为标准通用原语并走同一套安全事务引擎。
    """
    _ensure_sandbox_dirs()
    tx_id = f"case_{case_id}"

    if case_id == 1:
        candidates = sorted(glob.glob("/usr/lib64/libffi.so.*"))
        target_so = "/usr/lib64/libffi.so.8"
        if not os.path.exists(target_so) and candidates:
            target_so = candidates[0]
        actions = [
            {
                "action_type": "SYMLINK_LIB",
                "params": {"source_lib": target_so, "link_name": "libffi.so.7"},
            }
        ]
    elif case_id == 2:
        actions = [
            {
                "action_type": "WRITE_CONF",
                "params": {
                    "path": "/etc/euler_app/server.conf",
                    "content": "host=0.0.0.0\nport=8080\nmode=openeuler_optimized\n",
                },
            }
        ]
    elif case_id == 3:
        log_file = "/var/log/euler_app/run.log"
        os.makedirs("/var/log/euler_app", exist_ok=True)
        if not os.path.exists(log_file):
            with open(log_file, "w", encoding="utf-8") as f:
                f.write("init\n")
        actions = [
            {
                "action_type": "CHMOD_FIX",
                "params": {"path": log_file, "mode": "0666"},
            }
        ]
    elif case_id == 4:
        actions = [{"action_type": "KILL_PORT_PID", "params": {"port": 9099}}]
    elif case_id == 5:
        actions = [{"action_type": "START_MOCK_SERVICE", "params": {"port": 6380}}]
    else:
        actions = [{"action_type": "NONE", "params": {}}]

    res = execute_repair_actions(actions, tx_id=tx_id)
    if res.get("status") not in ("SKIPPED", "BLOCKED"):
        _save_snapshot(case_id, res["actions_taken"])
    return {
        "status": res["status"],
        "case_id": case_id,
        "tx_id": res.get("tx_id", ""),
        "actions_taken": res["actions_taken"],
        "timestamp": res["timestamp"],
    }


def rollback_healing(case_id: int) -> Dict[str, Any]:
    """
    兼容既有靶场一键回滚接口：优先调用通用事务回滚，并确保靶场环境复原。
    """
    tx_id = f"case_{case_id}"
    tx_file = os.path.join(SANDBOX_DIR, f"tx_{tx_id}.json")
    if os.path.exists(tx_file):
        res = rollback_transaction(tx_id)
        return {
            "status": "ROLLED_BACK",
            "case_id": case_id,
            "tx_id": tx_id,
            "reverted_actions": res["reverted_actions"],
            "timestamp": res["timestamp"],
        }

    reverted = []
    if case_id == 3:
        log_file = "/var/log/euler_app/run.log"
        if os.path.exists(log_file):
            os.chmod(log_file, 0o000)
            reverted.append("已将日志文件恢复为无权限故障状态 (0000)")
    return {
        "status": "ROLLED_BACK",
        "case_id": case_id,
        "reverted_actions": reverted,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def _save_snapshot(case_id: int, actions: list) -> None:
    data = {}
    if os.path.exists(SNAPSHOT_FILE):
        try:
            with open(SNAPSHOT_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}
    data[str(case_id)] = {
        "actions": actions,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open(SNAPSHOT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

"""Time-limited sampling of the IP lookup service's egress."""

import argparse
import errno
from contextlib import contextmanager
from datetime import datetime
from ipaddress import ip_address
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from activity_snapshot import SNAPSHOT_KEY, SNAPSHOT_LOG, process_count, snapshot
from local_audit import records


LABEL = "local.cc-checkup.ip-collector"
LEGACY_LABEL = "local.claude-score.ip-collector"
INTERVAL = 300
DAY = 86400
AUTO_DAYS = 7
ENDPOINT = "https://ipinfo.io/json"
COLLECTOR = Path(__file__).resolve()


def agent_path():
    return Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def log_path():
    return Path.home() / ".claude" / "ip-history.log"


def domain():
    return f"gui/{os.getuid()}"


def launchctl(*args):
    return subprocess.run(
        ["/bin/launchctl", *args], stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, check=False, timeout=10,
    ).returncode


def deadline_in(path):
    try:
        with path.open("rb") as file:
            config = plistlib.load(file)
    except FileNotFoundError:
        return None
    args = config.get("ProgramArguments", [])
    if config.get("Label") != LABEL or len(args) not in (4, 5) or args[2] != "_sample":
        raise ValueError("采集任务配置无法识别，请检查 LaunchAgents。")
    return int(args[3])


def remove_agent(path):
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    launchctl("bootout", f"{domain()}/{LABEL}")


def start(days, system, quiet=False):
    current = current_deadline()
    now = int(time.time())
    if current is not None and current > now and task_loaded():
        raise ValueError("已有采集任务。请先停止，或用 status 查看剩余期限。")
    if current is not None:
        remove_collector()
    deadline = now + DAY * days
    if sys.platform == "darwin":
        start_agent(deadline, system)
    else:
        write_state(deadline, system)
        try:
            install_task(deadline, system)
        except (OSError, ValueError, subprocess.SubprocessError):
            remove_task()
            raise
    if not quiet:
        print(f"已启动 {days} 天后台采集。Claude Code 运行时，每 5 分钟最多采样一次。")
        print(f"结束时间 {datetime.fromtimestamp(deadline).astimezone():%Y-%m-%d %H:%M %Z}")
        if on_wsl():
            print("WSL 需要 cron 服务在运行：sudo service cron start")


def start_agent(deadline, system):
    path = agent_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = {
        "Label": LABEL,
        "ProgramArguments": [sys.executable, str(COLLECTOR), "_sample", str(deadline)],
        "RunAtLoad": True,
        "StartInterval": INTERVAL,
        "Umask": 0o077,
        "EnvironmentVariables": {"PYTHONDONTWRITEBYTECODE": "1"},
    }
    if system:
        config["ProgramArguments"].append("--system")
    with path.open("xb") as file:
        file.write(plistlib.dumps(config))
    try:
        if launchctl("bootstrap", domain(), str(path)) != 0:
            raise ValueError("未能启动采集。请在已登录的 macOS 桌面会话里启动。")
    except (OSError, ValueError, subprocess.SubprocessError):
        remove_agent(path)
        raise


TASK = "cc-checkup-ip-collector"


def state_path():
    return log_path().parent / "cc-checkup-collector.json"


def read_state():
    try:
        data = json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and type(data.get("deadline")) is int else None


def write_state(deadline, system):
    path = state_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as file:
        json.dump({"deadline": deadline, "system": system}, file)
    os.replace(temp, path)


def sample_command(deadline, system):
    python = Path(sys.executable)
    if os.name == "nt" and (python.with_name("pythonw.exe")).exists():
        python = python.with_name("pythonw.exe")  # No console window every five minutes.
    return [str(python), "-B", str(COLLECTOR), "_sample", str(deadline)] + (["--system"] if system else [])


def run_quiet(args, stdin=None):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=15, check=False,
                          creationflags=flags)


def crontab_lines():
    result = run_quiet(["crontab", "-l"])
    # Exit status 1 with "no crontab for user" just means the table is empty.
    return result.stdout.splitlines() if result.returncode == 0 else []


def task_installed():
    if os.name == "nt":
        return run_quiet(["schtasks", "/Query", "/TN", TASK]).returncode == 0
    return any(line.endswith("# " + TASK) for line in crontab_lines())


def install_task(deadline, system):
    command = sample_command(deadline, system)
    if os.name == "nt":
        action = subprocess.list2cmdline(command)
        if len(action) > 261:
            raise ValueError("工具目录路径过长，计划任务无法创建。请把工具放到更短的路径下。")
        result = run_quiet(["schtasks", "/Create", "/F", "/SC", "MINUTE", "/MO", "5", "/TN", TASK, "/TR", action])
    else:
        if not shutil.which("crontab"):
            raise ValueError("未找到 crontab。可改用前台采集：python3 -B ip_collector.py run 7")
        line = "*/5 * * * * " + " ".join(shlex.quote(part) for part in command) + " >/dev/null 2>&1 # " + TASK
        kept = [entry for entry in crontab_lines() if not entry.endswith("# " + TASK)]
        result = run_quiet(["crontab", "-"], "\n".join(kept + [line]) + "\n")
    if result.returncode != 0:
        raise ValueError("未能创建后台采集任务。")


def remove_task():
    if os.name == "nt":
        run_quiet(["schtasks", "/Delete", "/F", "/TN", TASK])
    elif shutil.which("crontab"):
        lines = crontab_lines()
        kept = [entry for entry in lines if not entry.endswith("# " + TASK)]
        if kept != lines:
            run_quiet(["crontab", "-"], "\n".join(kept) + "\n" if kept else "")
    try:
        state_path().unlink()
    except FileNotFoundError:
        pass


def migrate_legacy():
    """Carry data and a running macOS collector over from the tool's former name (claude-score)."""
    directory = log_path().parent
    for old, new in (("claude-score-activity.jsonl", SNAPSHOT_LOG), ("claude-score-activity.key", SNAPSHOT_KEY)):
        if (directory / old).exists() and not (directory / new).exists():
            os.replace(directory / old, directory / new)
    try:
        (directory / "claude-score-collector.lock").unlink()
    except OSError:
        pass
    legacy = agent_path().with_name(f"{LEGACY_LABEL}.plist")
    if sys.platform != "darwin" or not legacy.exists():
        return
    try:
        with legacy.open("rb") as file:
            args = plistlib.load(file).get("ProgramArguments", [])
        deadline, system = int(args[3]), "--system" in args
    except (OSError, ValueError, IndexError, plistlib.InvalidFileException):
        deadline, system = 0, False
    legacy.unlink()
    launchctl("bootout", f"{domain()}/{LEGACY_LABEL}")
    if deadline > time.time() and not agent_path().exists():
        start_agent(deadline, system)


def current_deadline():
    migrate_legacy()
    if sys.platform == "darwin":
        return deadline_in(agent_path())
    state = read_state()
    return state["deadline"] if state else None


def task_loaded():
    if sys.platform == "darwin":
        return launchctl("print", f"{domain()}/{LABEL}") == 0
    return task_installed()


def remove_collector():
    if sys.platform == "darwin":
        remove_agent(agent_path())
    else:
        remove_task()


def on_wsl():
    try:
        return "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def claude_proxy_hint(now=None):
    """Proxy recorded by the latest SessionStart hook in the past 7 days, or None without hook data."""
    now = now or int(time.time())
    rows, _ = records(log_path().parent / SNAPSHOT_LOG, 2 * 1024 * 1024)
    for row in reversed(rows):
        stamp = row.get("timestamp")
        if row.get("source") == "session_start" and isinstance(row.get("claude_proxy"), str) \
                and type(stamp) is int and now - 7 * DAY <= stamp <= now:
            return row["claude_proxy"]
    return None


def egress_route():
    """(proxy argument for fetch_sample, basis label). Claude follows only proxy env vars, not system settings."""
    hint = claude_proxy_hint()
    if hint is None or hint == "unsupported":
        return None, "system"
    if hint == "":
        return "", "direct"
    return hint, "claude_proxy"


def fetch_sample(proxy=None):
    handlers = [NoRedirect()]
    if proxy is not None:
        # An empty mapping disables the system proxy, matching a Claude session without proxy variables.
        handlers.append(ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))
    with build_opener(*handlers).open(ENDPOINT, timeout=5) as response:
        payload = response.read(16385)
    if len(payload) > 16384:
        return None
    data = json.loads(payload)
    if not isinstance(data, dict) or not isinstance(data.get("ip"), str):
        return None
    address = ip_address(data["ip"])
    if not address.is_global or address.is_multicast:
        return None
    country = str(data.get("country", "")).upper()
    country = country if re.fullmatch(r"[A-Z]{2}", country) else "-"
    org = data.get("org")
    operator = " ".join(org.split())[:240] if isinstance(org, str) else ""
    return f"{address} {country}" + (f" {operator}" if operator else "")


def append_record(path, record):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "ab", buffering=0) as file:
        info = os.fstat(file.fileno())
        wrong_owner = os.name != "nt" and info.st_uid != os.getuid()
        if path.is_symlink() or not stat.S_ISREG(info.st_mode) or wrong_owner or info.st_nlink != 1:
            raise ValueError("采样日志必须是当前用户拥有的普通文件。")
        if os.name != "nt":
            os.fchmod(file.fileno(), 0o600)
        file.write((record + "\n").encode("utf-8"))


def capture_snapshot(now, source, count, system=False, basis=None):
    directory = log_path().parent
    config = Path(os.getenv("CLAUDE_CONFIG_DIR") or directory).expanduser()
    data = snapshot(directory, config, now, source, count, system, basis)
    append_record(directory / SNAPSHOT_LOG, json.dumps(data, ensure_ascii=True))


def sample_once(deadline, system):
    if current_deadline() != deadline:
        return
    now = int(time.time())
    if now >= deadline:
        remove_collector()
        return
    count = process_count()
    if count:
        proxy, basis = egress_route()
        capture_snapshot(now, "periodic", count, system, basis)
        sample = fetch_sample(proxy)
        now = int(time.time())
        if sample and now < deadline and current_deadline() == deadline:
            append_record(log_path(), f"{now} {sample}")


class CollectorBusy(ValueError):
    pass


def collector_lock_path():
    return log_path().parent / "cc-checkup-collector.lock"


@contextmanager
def collector_lock():
    path = collector_lock_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "r+b", buffering=0) as file:
        if path.is_symlink() or not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ValueError("采集锁必须是普通文件。")
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise CollectorBusy("已有采集进程。") from error
            raise
        yield


def portable_running():
    if not collector_lock_path().exists():
        return False
    try:
        with collector_lock():
            return False
    except CollectorBusy:
        return True


def ensure_collection():
    """Start or resume the background collector if none is active."""
    if portable_running():
        return "running"
    try:
        with collector_lock():
            deadline = current_deadline()
            if deadline is not None and deadline > time.time():
                if task_loaded():
                    return "running"
                if sys.platform == "darwin":
                    if launchctl("bootstrap", domain(), str(agent_path())) != 0 and not task_loaded():
                        raise ValueError("已有采集配置未能加载。")
                else:
                    install_task(deadline, bool((read_state() or {}).get("system")))
                return "resumed"
            start(AUTO_DAYS, False, quiet=True)
            return "started"
    except CollectorBusy:
        return "running"


def run_portable(days, systems):
    if current_deadline() is not None:
        raise ValueError("后台采集任务已存在，请使用 status 和 stop 管理。")
    deadline = int(time.time()) + days * DAY
    with collector_lock():
        print(f"已启动 {days} 天前台采集。按 Ctrl+C 可停止；已有样本仍会保留。", flush=True)
        print(f"截止 {datetime.fromtimestamp(deadline).astimezone():%Y-%m-%d %H:%M %Z}", flush=True)
        samples = 0
        while time.time() < deadline:
            count = process_count()
            if count:
                proxy, basis = egress_route()
                capture_snapshot(int(time.time()), "periodic", count, systems, basis)
                try:
                    sample = fetch_sample(proxy)
                except (OSError, ValueError):
                    sample = None
                now = int(time.time())
                if sample and now < deadline:
                    append_record(log_path(), f"{now} {sample}")
                    samples += 1
                    print(f"本次运行累计 {samples} 个有效样本。", flush=True)
                elif now < deadline:
                    print("出口查询未返回有效样本，稍后重试。", flush=True)
            time.sleep(min(INTERVAL, max(0, deadline - time.time())))
        print(f"采集到期。本次运行共 {samples} 个有效样本。", flush=True)


def hook_snapshot():
    now = int(time.time())
    if collection_status()["state"] == "running":
        capture_snapshot(now, "session_start", process_count())


def hook_command():
    return " ".join(shlex.quote(part) for part in (sys.executable, "-B", str(COLLECTOR), "hook"))


def hook_entry():
    return {"hooks": [{"type": "command", "command": hook_command(), "timeout": 10}]}


def hook_config():
    print(json.dumps({"hooks": {"SessionStart": [hook_entry()]}}, ensure_ascii=False, indent=2))


def claude_settings_path():
    return Path(os.getenv("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser() / "settings.json"


def hook_installed():
    try:
        data = json.loads(claude_settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    groups = ((data.get("hooks") or {}).get("SessionStart") or []) if isinstance(data, dict) else []
    return any("ip_collector.py" in str(hook.get("command", "")) and str(hook.get("command", "")).endswith(" hook")
               for group in groups if isinstance(group, dict)
               for hook in group.get("hooks", []) if isinstance(hook, dict))


def install_hook():
    """Merge the SessionStart hook into Claude Code settings, keeping a backup of the original file."""
    path = claude_settings_path()
    if hook_installed():
        print("会话钩子已安装，无需重复添加。")
        return
    try:
        original = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        original = ""
    data = json.loads(original) if original.strip() else {}
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict) \
            or not isinstance(data.get("hooks", {}).get("SessionStart", []), list):
        raise ValueError(f"{path} 的结构无法识别，请手动合并 hook-config 的输出。")
    data.setdefault("hooks", {}).setdefault("SessionStart", []).append(hook_entry())
    path.parent.mkdir(parents=True, exist_ok=True)
    if original:
        backup = path.with_name(path.name + ".bak-cc-checkup")
        backup.write_text(original, encoding="utf-8")
        print(f"已备份原配置到 {backup}")
    temp = path.with_suffix(".tmp-cc-checkup")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)
    print(f"已在 {path} 添加 SessionStart 会话钩子。新开的 Claude Code 会话生效。")


def collection_status():
    """Current collector state for reports: running, not_loaded, expired, stopped or unknown."""
    try:
        if portable_running():
            return {"state": "running", "deadline": None}
        deadline = current_deadline()
        if deadline is None:
            return {"state": "stopped", "deadline": None}
        if deadline <= time.time():
            return {"state": "expired", "deadline": deadline}
        return {"state": "running" if task_loaded() else "not_loaded", "deadline": deadline}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"state": "unknown", "deadline": None}


def stop():
    if current_deadline() is not None:
        remove_collector()
    print("采集已停止，已有日志保留。")


def sample_summary(now):
    """Valid IP samples in the past 7 days: (count, distinct UTC dates, latest timestamp)."""
    stamps = []
    try:
        lines = log_path().read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        fields = line.split()
        try:
            stamp = int(fields[0])
            ip_address(fields[1])
        except (IndexError, ValueError):
            continue
        if now - 7 * DAY <= stamp <= now:
            stamps.append(stamp)
    return len(stamps), len({stamp // DAY for stamp in stamps}), max(stamps, default=None)


BASIS_LABELS = {
    "claude_proxy": "按 Claude 会话的代理查询，与 Claude 出口一致",
    "direct": "Claude 会话未设代理，采集同样直连",
    "system": "未取得 Claude 会话的代理设置，按系统代理查询，可能与 Claude 出口不同",
}


def status():
    now = int(time.time())
    current = collection_status()
    labels = {"running": "采集进行中", "not_loaded": "采集任务已配置但未加载", "expired": "采集已到期",
              "stopped": "当前没有采集任务", "unknown": "无法确认采集状态"}
    line = labels[current["state"]]
    if current.get("deadline") and current["state"] in ("running", "not_loaded", "expired"):
        line += f" · 截止 {datetime.fromtimestamp(current['deadline']).astimezone():%Y-%m-%d %H:%M %Z}"
    print(line)
    count, days, latest = sample_summary(now)
    ago = f"，最近一次 {(now - latest) // 60} 分钟前" if latest else ""
    print(f"近 7 天样本 {count} 条，覆盖 {days} 个 UTC 日期{ago}")
    if count >= 5 and days >= 3:
        print("进度：已满足计分条件（至少 5 条、覆盖 3 个 UTC 日期）")
    else:
        ready = datetime.fromtimestamp((now // DAY + max(0, 3 - days)) * DAY)
        print(f"进度：还需 {max(0, 5 - count)} 条、{max(0, 3 - days)} 个 UTC 日期；"
              f"每天都使用的话，最早 {ready:%m-%d %H:%M} 后可计分")
    print("出口依据：" + BASIS_LABELS[egress_route()[1]])
    if egress_route()[1] == "system":
        print("  安装会话钩子可对齐出口：python3 cc_checkup.py install-hook")


def main():
    parser = argparse.ArgumentParser(description="Claude Code 出口 IP 限时采集")
    commands = parser.add_subparsers(dest="action", required=True)
    begin = commands.add_parser("start", help="开启当前用户的采集任务")
    begin.add_argument("days", type=int, choices=range(3, 8))
    begin.add_argument("--system", action="store_true", help="额外汇总本机登录和监听线索")
    portable = commands.add_parser("run", help="在当前终端进行限时采集")
    portable.add_argument("days", type=int, choices=range(3, 8))
    portable.add_argument("--system", action="store_true", help="额外汇总系统线索（macOS / Linux）")
    commands.add_parser("status", help="查看采集状态和截止时间")
    commands.add_parser("stop", help="提前停止采集并保留日志")
    commands.add_parser("hook-config", help="打印可选 SessionStart hook 配置")
    commands.add_parser("hook", help="采集期内写一条会话快照")
    worker = commands.add_parser("_sample")
    worker.add_argument("deadline", type=int)
    worker.add_argument("--system", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "run":
            run_portable(args.days, args.system)
        elif args.action == "start":
            with collector_lock():
                start(args.days, args.system)
        elif args.action == "status":
            status()
        elif args.action == "stop":
            stop()
        elif args.action == "hook-config":
            hook_config()
        elif args.action == "hook":
            hook_snapshot()
        else:
            sample_once(args.deadline, args.system)
    except KeyboardInterrupt:
        print("\n采集已停止，已有样本保留。")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if args.action in {"_sample", "hook"}:
            # Temporary HTTP and process errors leave no incomplete record.
            return
        message = error if isinstance(error, ValueError) else "采集任务操作失败。"
        parser.exit(1, f"{message}\n")


if __name__ == "__main__":
    main()

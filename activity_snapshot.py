"""Local-only metadata snapshots. Raw identity and commands stay out of the log."""

from collections import defaultdict
import hashlib
import hmac
import os
from pathlib import Path
import re
import shutil
import sys
import socket
import stat
import subprocess
from urllib.parse import urlsplit

from local_audit import DAY, bounded_run, object_or_empty, read_json, records, valid_time

SNAPSHOT_LOG = "cc-checkup-activity.jsonl"
SNAPSHOT_KEY = "cc-checkup-activity.key"


def fingerprint_key(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    path = directory / SNAPSHOT_KEY
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags, 0o600), "wb") as file:
            key = os.urandom(32)
            file.write(key)
            return key
    except FileExistsError:
        with os.fdopen(os.open(path, os.O_RDONLY | flags), "rb") as file:
            info = os.fstat(file.fileno())
            wrong_owner = os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
            if path.is_symlink() or not stat.S_ISREG(info.st_mode) or wrong_owner:
                raise ValueError("本地快照密钥必须为当前用户的私有文件。")
            key = file.read(33)
            if len(key) != 32:
                raise ValueError("本地快照密钥无法读取。")
            return key


def is_claude_process(args):
    """Native binaries run as claude; npm installs run as node with the claude-code package."""
    tokens = args.split()
    if not tokens:
        return False
    executable = Path(tokens[0])
    if executable.name == "claude" or (executable.parent.name == "versions" and executable.parent.parent.name == "claude"):
        # Background helpers (bg-pty-host, bg-spare) belong to a session already counted.
        return not (len(tokens) > 1 and tokens[1].startswith("bg-"))
    if executable.name.startswith("node"):
        script = next((token for token in tokens[1:] if not token.startswith("-")), "")
        return "@anthropic-ai/claude-code" in script or Path(script).name == "claude"
    return False


def process_count(execute=bounded_run):
    if os.name == "nt":
        shell = shutil.which("powershell.exe")
        if not shell:
            return None
        script = ("$current = (Get-Process -Id $PID).SessionId; "
                  "$native = @(Get-Process -Name claude -ErrorAction SilentlyContinue | "
                  "Where-Object { $_.SessionId -eq $current }).Count; "
                  "$npm = @(Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" -ErrorAction SilentlyContinue | "
                  "Where-Object { $_.SessionId -eq $current -and $_.CommandLine -match 'claude-code' }).Count; "
                  "$native + $npm")
        output, ok = execute([shell, "-NoProfile", "-NonInteractive", "-Command", script], cap=256, timeout=8)
        value = output.strip()
        return int(value) if ok and value.isdigit() else None

    output, ok = execute(["ps", "-axo", "uid=,pid=,args="], cap=4 * 1024 * 1024, timeout=3)
    if not ok:
        return None
    count = 0
    for line in os.fsdecode(output).splitlines():
        fields = line.split(None, 2)
        if len(fields) != 3 or fields[0] != str(os.getuid()):
            continue
        args = fields[2]
        name = Path(args.split()[0]).name
        if sys.platform.startswith("linux") and fields[1].isdigit() and re.match(r"^\d+\.\d+", name):
            try:
                args = os.readlink(f"/proc/{fields[1]}/exe")
            except OSError:
                continue
        count += is_claude_process(args)
    return count


def inspect_system():
    remote = listeners = None
    if os.name == "nt":
        return {"remote_login_sessions": None, "recent_remote_login_candidates": None,
                "non_loopback_claude_or_node_listeners": None}

    try:
        output, ok = bounded_run(["who"], cap=512 * 1024, timeout=3)
        if ok:
            remote = sum(bool(re.search(rb"\([^()]+\)\s*$", line)) for line in output.splitlines())
    except OSError:
        pass
    try:
        result = subprocess.run(
            ["lsof", "-nP", "-a", "-u", str(os.getuid()), "-iTCP", "-sTCP:LISTEN", "-Fpcn"],
            capture_output=True, timeout=4, check=False,
        )
        output = result.stdout
        if result.returncode == 0 or (result.returncode == 1 and not result.stderr and not output):
            candidates = set()
            pid = command = b""
            for line in output.splitlines():
                if line.startswith(b"p"):
                    pid = line[1:]
                    command = b""
                elif line.startswith(b"c"):
                    command = line[1:].lower()
                elif line.startswith(b"n") and command in {b"claude", b"node"}:
                    if not line[1:].startswith((b"127.", b"[::1]:", b"localhost:")):
                        candidates.add(pid)
            listeners = len(candidates)
    except (OSError, subprocess.TimeoutExpired):
        pass
    recent_remote = None
    try:
        output, ok = bounded_run(["last", "-n", "20"], cap=512 * 1024, timeout=3)
        if ok:
            recent_remote = sum(bool(re.match(rb"^\S+\s+ttys?\S*\s+(?:[0-9]+\.|[a-f0-9]+:)", line, re.I))
                                for line in output.splitlines())
    except OSError:
        pass
    return {"remote_login_sessions": remote, "recent_remote_login_candidates": recent_remote,
            "non_loopback_claude_or_node_listeners": listeners}


def machine_id():
    """A stable per-machine value. macOS hostnames change with the network, so prefer hardware IDs."""
    try:
        if sys.platform == "darwin":
            output, ok = bounded_run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                                     cap=256 * 1024, timeout=3)
            match = re.search(rb'"IOPlatformUUID" = "([0-9A-Fa-f-]+)"', output) if ok else None
            if match:
                return match[1].decode()
        elif sys.platform.startswith("linux"):
            for name in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
                value = Path(name).read_text().strip()
                if value:
                    return value
        elif os.name == "nt":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                return str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except (OSError, ValueError):
        pass
    return socket.gethostname()


def claude_proxy(env):
    """Proxy Claude would use, as scheme://host:port without credentials. Empty string means none."""
    for key in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        value = env.get(key)
        if not value:
            continue
        try:
            url = urlsplit(value if "://" in value else "http://" + value)
            host, port = url.hostname, url.port
        except ValueError:
            return "unsupported"
        if url.scheme not in ("http", "https") or not host:
            return "unsupported"
        return f"{url.scheme}://{host}:{port or (443 if url.scheme == 'https' else 80)}"
    return ""


def snapshot(directory, config, now, source, count, systems=False, egress_basis=None):
    key = fingerprint_key(directory)

    def fingerprint(category, value):
        return hmac.new(key, f"{category}:{value}".encode(), hashlib.sha256).hexdigest()[:24]

    account = object_or_empty(read_json(directory.parent / ".claude.json").get("oauthAccount"))
    if config != directory:
        configured = object_or_empty(read_json(config / ".claude.json").get("oauthAccount"))
        account = configured
    identity = account.get("accountUuid") or account.get("emailAddress")
    host = machine_id()
    settings = object_or_empty(read_json(config / "settings.json").get("env"))
    endpoint = os.environ.get("ANTHROPIC_BASE_URL") or settings.get("ANTHROPIC_BASE_URL")
    domain = None
    if isinstance(endpoint, str):
        try:
            candidate = urlsplit(endpoint).hostname
            domain = candidate.lower() if candidate and re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", candidate) else None
        except ValueError:
            pass
    clouds = [label for name, label in (("BEDROCK", "bedrock"), ("VERTEX", "vertex"), ("FOUNDRY", "foundry"))
              if str(os.environ.get("CLAUDE_CODE_USE_" + name, settings.get("CLAUDE_CODE_USE_" + name, ""))).lower()
              in {"1", "true", "yes", "on"}]
    route = "official/default" if endpoint is None or domain == "api.anthropic.com" else (
        "custom" if domain else "unrecognized"
    )
    if clouds:
        route = clouds[0] if len(clouds) == 1 else "multiple_cloud_modes"
    data = {
        "timestamp": now, "source": source, "claude_processes": count,
        "account": fingerprint("account", identity) if isinstance(identity, str) and identity else None,
        "host": fingerprint("host", host),
        "endpoint": domain, "route": route,
        "has_auth_token": bool(os.environ.get("ANTHROPIC_AUTH_TOKEN") or settings.get("ANTHROPIC_AUTH_TOKEN")),
        "entrypoint": "headless" if os.environ.get("CLAUDE_CODE_ENTRYPOINT", "").lower() in {
            "sdk", "sdk-ts", "sdk-py", "headless", "print", "non-interactive"} else None,
    }
    if source == "session_start":
        # Hooks inherit Claude's environment, so this is the proxy Claude itself uses.
        data["claude_proxy"] = claude_proxy(os.environ)
    if egress_basis:
        data["egress_basis"] = egress_basis
    if systems:
        data.update(inspect_system())
    return data


def summarize(path, now):
    rows, state = records(path, 2 * 1024 * 1024)
    rows = [row for row in rows if valid_time(row, now, 7) is not None]
    days = {row["timestamp"] // DAY for row in rows if type(row["timestamp"]) is int}

    def distinct(field):
        return len({row[field] for row in rows if isinstance(row.get(field), str)})

    def maximum(field):
        return max((row[field] for row in rows if type(row.get(field)) is int), default=None)

    groups = defaultdict(list)
    for row in rows:
        if type(row.get("timestamp")) is int:
            groups[row["timestamp"] // DAY].append(row)
    cross_account_concurrency = [
        day for day, day_rows in groups.items()
        if len({row["account"] for row in day_rows if isinstance(row.get("account"), str)}) >= 2
        and any(type(row.get("claude_processes")) is int and row["claude_processes"] >= 3 for row in day_rows)
    ]
    prior_by_host = {}
    changes = 0
    ordered = sorted((row for row in rows if type(row.get("timestamp")) is int),
                     key=lambda row: row["timestamp"])
    for row in ordered:
        host, account = row.get("host"), row.get("account")
        if isinstance(host, str) and isinstance(account, str):
            if host in prior_by_host and prior_by_host[host] != account:
                changes += 1
            prior_by_host[host] = account
    sources = {row.get("source") for row in rows if isinstance(row.get("source"), str)}
    return {
        "state": state, "samples": len(rows), "days_observed": len(days),
        "accounts_seen": distinct("account"), "hosts_seen": distinct("host"),
        "account_changes": changes,
        "routes_seen": distinct("route"), "domains_seen": distinct("endpoint"),
        "token_presence_states": len({row["has_auth_token"] for row in rows if type(row.get("has_auth_token")) is bool}),
        "max_claude_processes": maximum("claude_processes"),
        "remote_login_sessions": maximum("remote_login_sessions"),
        "non_loopback_claude_or_node_listeners": maximum("non_loopback_claude_or_node_listeners"),
        "recent_remote_login_candidates": maximum("recent_remote_login_candidates"),
        "days_with_multiple_accounts_and_concurrency": sorted(cross_account_concurrency),
        "first_sample_utc_epoch": min((row["timestamp"] for row in rows if type(row.get("timestamp")) is int), default=None),
        "last_sample_utc_epoch": max((row["timestamp"] for row in rows if type(row.get("timestamp")) is int), default=None),
        "sources": sorted(sources & {"periodic", "session_start"}),
        "headless_hook_samples": sum(row.get("source") == "session_start" and row.get("entrypoint") == "headless"
                                     for row in rows),
        "egress_basis": next((row["egress_basis"] for row in reversed(ordered)
                              if isinstance(row.get("egress_basis"), str)), None),
    }

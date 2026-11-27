"""Bounded local scanning for credentials and activity metadata."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import selectors
import threading
import stat
import subprocess
from time import monotonic

DAY = 86400
KEY = re.compile(rb"\bsk-ant-[A-Za-z0-9_-]{20,}\b")
ERRORS = {
    "authentication": re.compile(r"\b(?:401|authentication_error|invalid_grant)\b", re.I),
    "permission": re.compile(r"\b(?:403|permission_error)\b", re.I),
    "rate_limit": re.compile(r"\b(?:429|rate_limit(?:_error)?)\b", re.I),
    "overloaded": re.compile(r"\b(?:529|overloaded(?:_error)?)\b", re.I),
}
HEADLESS = {"sdk", "sdk-ts", "sdk-py", "headless", "print", "non-interactive"}
INTERACTIVE = {"cli-interactive", "interactive", "desktop", "vscode", "jetbrains"}


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


def read_json(path):
    try:
        if path.stat().st_size <= 8 * 1024 * 1024 and path.is_file():
            return object_or_empty(json.loads(path.read_bytes()))
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def timestamp(value):
    try:
        if isinstance(value, (float, int)) and not isinstance(value, bool):
            return int(value / 1000 if value > 100000000000 else value)
        if isinstance(value, str):
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return int(stamp.timestamp()) if stamp.tzinfo else None
    except (ValueError, OverflowError, OSError):
        pass
    return None


def records(path, cap):
    if not path.exists():
        return [], "missing"
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return [], "unreadable"
        with path.open("rb") as source:
            partial = info.st_size > cap
            if partial:
                source.seek(info.st_size - cap)
            lines = source.read(cap).splitlines()
        rows = []
        for line in lines[1:] if partial else lines:
            try:
                data = json.loads(line)
                if isinstance(data, dict):
                    rows.append(data)
            except (ValueError, RecursionError):
                partial = True
        return rows, "partial" if partial else "read"
    except OSError:
        return [], "unreadable"


def valid_time(row, now, days=15):
    stamp = timestamp(row.get("timestamp"))
    return stamp if stamp is not None and now - days * DAY <= stamp <= now else None


def error_labels(row):
    kind = row.get("type")
    if not isinstance(kind, str):
        return []
    if kind == "system" and row.get("subtype") not in ("api_error", "api-error", "api_retry"):
        return []
    if kind not in {"system", "api_error", "api-error", "error"}:
        return []
    error = object_or_empty(row.get("error"))
    status = row.get("statusCode") or row.get("status") or error.get("status")
    details = " ".join(str(value)[:512] for value in (status, error.get("type"), error.get("message"), row.get("content")))
    return [name for name, pattern in ERRORS.items() if pattern.search(details)]


def activity(config, now):
    current = now // DAY
    prompt_hours = Counter()
    requests = Counter()
    errors = Counter()
    error_times = defaultdict(list)
    rate_limits_by_day = Counter()
    tools = Counter()
    sessions = {}
    earliest = now
    gaps = 0
    rapid_streak = longest_rapid_streak = 0
    previous_prompt = None
    history, history_state = records(config / "history.jsonl", 3 * 1024 * 1024)
    times = set()
    for row in history:
        stamp = valid_time(row, now)
        if stamp is not None:
            session = row.get("sessionId")
            times.add((stamp, session if isinstance(session, str) else ""))
    times = sorted(times)
    for stamp, _ in times:
        prompt_hours[stamp // 3600] += 1
        if stamp // DAY >= current - 6:
            if previous_prompt is not None and previous_prompt // DAY >= current - 6 and stamp - previous_prompt < 3:
                gaps += 1
                rapid_streak += 1
            else:
                rapid_streak = 1
            longest_rapid_streak = max(longest_rapid_streak, rapid_streak)
        previous_prompt = stamp
    candidates = []
    try:
        for path in (config / "projects").glob("*/*.jsonl"):
            modified = path.stat().st_mtime
            if modified >= now - 15 * DAY:
                candidates.append((modified, path))
    except OSError:
        pass
    candidates.sort(reverse=True)
    incomplete = len(candidates) > 80
    observed_logs = 0
    for _, path in candidates[:80]:
        rows, state = records(path, 2 * 1024 * 1024)
        incomplete |= state != "read"
        observed_logs += state in {"read", "partial"}
        for row in rows:
            stamp = valid_time(row, now)
            if stamp is None:
                continue
            earliest = min(earliest, stamp)
            day = stamp // DAY
            if row.get("type") == "api-request":
                requests[stamp // 3600] += 1
            if day >= current - 6:
                labels = error_labels(row)
                errors.update(labels)
                if "rate_limit" in labels:
                    rate_limits_by_day[day] += 1
                for label in labels:
                    error_times[label].append(stamp)
                if row.get("type") == "assistant":
                    blocks = object_or_empty(row.get("message")).get("content")
                    if isinstance(blocks, list):
                        for block in blocks:
                            if object_or_empty(block).get("type") == "tool_use":
                                tools[stamp // 3600] += 1
                if row.get("type") in {"assistant", "user"}:
                    session = row.get("sessionId")
                    entry = row.get("entrypoint")
                    if isinstance(session, str):
                        sessions.setdefault(session, set())
                        if isinstance(entry, str):
                            sessions[session].add(entry.lower())

    def day_key(day):
        return datetime.fromtimestamp(day * DAY, timezone.utc).date().isoformat()

    def counts(series):
        return {day_key(day): sum(value for hour, value in series.items() if hour // 24 == day)
                for day in range(current - 6, current + 1)}

    cache = read_json(config / "stats-cache.json")
    activity_entries = cache.get("dailyActivity")
    token_entries = cache.get("dailyModelTokens")
    cached_days = {}
    for row in activity_entries if isinstance(activity_entries, list) else []:
        row = object_or_empty(row)
        date = row.get("date")
        count = row.get("messageCount")
        if isinstance(date, str) and type(count) is int and count >= 0:
            cached_days[date] = count
    token_days = {}
    for row in token_entries if isinstance(token_entries, list) else []:
        row = object_or_empty(row)
        date = row.get("date")
        values = object_or_empty(row.get("tokensByModel")).values()
        if isinstance(date, str) and values and all(type(v) is int and v >= 0 for v in values):
            token_days[date] = sum(values)
    # Compare the last complete day with the seven days before it.
    target = current - 1
    baseline_days = [day_key(day) for day in range(target - 7, target)]
    usage = token_days if all(day in token_days for day in [*baseline_days, day_key(target)]) else cached_days
    baseline = [usage.get(day) for day in baseline_days]
    previous = usage.get(day_key(target))
    mean = sum(baseline) / 7 if all(value is not None for value in baseline) else None
    hourly_prior = [count for hour, count in prompt_hours.items() if current - 13 <= hour // 24 < current - 6]
    prior_dates = {hour // 24 for hour in prompt_hours if current - 13 <= hour // 24 < current - 6}
    hourly_mean = sum(hourly_prior) / len(hourly_prior) if len(prior_dates) == 7 and history_state == "read" else None
    peak_prompt = max((count for hour, count in prompt_hours.items() if hour // 24 >= current - 6), default=0)
    known_headless = sum(bool(entries & HEADLESS) and not bool(entries & INTERACTIVE) for entries in sessions.values())
    known_interactive = sum(bool(entries & INTERACTIVE) and not bool(entries & HEADLESS) for entries in sessions.values())
    daemon = read_json(config / "daemon-auth-status.json")
    daemon_present = timestamp(daemon.get("since")) is not None or isinstance(daemon.get("status"), str)
    daemon_signals = Counter()
    daemon_log = config / "daemon.log"
    daemon_log_read = False
    try:
        if daemon_log.is_file():
            with daemon_log.open("rb") as file:
                size = daemon_log.stat().st_size
                file.seek(max(0, size - 2 * 1024 * 1024))
                lines = file.read(2 * 1024 * 1024).decode("utf-8", "replace").splitlines()
            daemon_log_read = True
            for line in lines[1:] if size > 2 * 1024 * 1024 else lines:
                leading_time = re.match(r"^\[?(\d{4}-\d{2}-\d{2}T\S+?Z)(?:\]|\s)", line)
                stamp = timestamp(leading_time[1]) if leading_time else None
                if stamp is None or not now - 7 * DAY <= stamp <= now:
                    continue
                if not re.search(r"\bauth|token refresh|api error|rate limit", line, flags=re.I):
                    continue
                for label, pattern in ERRORS.items():
                    if pattern.search(line):
                        daemon_signals[label] += 1
                        error_times[label].append(stamp)
    except OSError:
        pass
    return {
        "window_days": 7, "history_state": history_state, "transcripts_read": observed_logs,
        "transcripts_partial": incomplete, "days_with_transcripts": min(15, (now - earliest) // DAY + 1) if earliest < now else 0,
        "prompts_by_day": counts(prompt_hours), "requests_by_day": counts(requests),
        "tools_by_day": counts(tools), "short_prompt_gaps": gaps, "peak_hour_prompts": peak_prompt,
        "longest_rapid_prompt_streak": longest_rapid_streak,
        "peak_hour_tools": max(tools.values(), default=0),
        "rate_limits_by_day": {day_key(day): rate_limits_by_day[day] for day in range(current - 6, current + 1)},
        "peak_active_hours_per_day": max((sum(hour // 24 == day for hour in requests)
                                         for day in range(current - 6, current + 1)), default=0),
        "hourly_baseline_ratio": round(peak_prompt / hourly_mean, 2) if hourly_mean else None,
        "last_complete_day_usage_ratio": round(previous / mean, 2) if mean and previous is not None else None,
        "usage_baseline_unit": "cached_model_tokens" if usage is token_days else "cached_messages",
        "headless_sessions": known_headless, "interactive_sessions": known_interactive,
        "unknown_entrypoint_sessions": len(sessions) - known_headless - known_interactive,
        "errors": dict(errors), "daemon_auth_status_available": daemon_present,
        "daemon_error_clues": dict(daemon_signals), "daemon_log_read": daemon_log_read,
        "daemon_auth_state": daemon.get("status") if daemon.get("status") in (
            "authenticated", "unauthenticated", "logged_in", "logged_out", "expired", "error"
        ) else None,
        "recent_error_times_utc": {key: [datetime.fromtimestamp(item, timezone.utc).isoformat()
                                       for item in sorted(set(stamps), reverse=True)[:5]]
                                   for key, stamps in error_times.items()},
    }


def bounded_windows_read(process, cap, timeout):
    # Windows selectors support sockets, but not subprocess stdout pipes.
    output = bytearray()
    finished = threading.Event()

    def read():
        try:
            while len(output) <= cap:
                block = process.stdout.read1(min(65536, cap + 1 - len(output)))
                if not block:
                    break
                output.extend(block)
        except OSError:
            pass
        finally:
            finished.set()

    threading.Thread(target=read, daemon=True).start()
    deadline = monotonic() + timeout
    if finished.wait(timeout) and len(output) <= cap:
        try:
            return bytes(output), process.wait(timeout=max(0.01, deadline - monotonic())) == 0
        except subprocess.TimeoutExpired:
            pass
    if process.poll() is None:
        process.kill()
    return bytes(output[:cap]), False


def bounded_run(args, cwd=None, cap=8 * 1024 * 1024, timeout=8):
    deadline = monotonic() + timeout
    output = bytearray()
    # CREATE_NO_WINDOW keeps the background collector (pythonw) from flashing consoles on Windows.
    with subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as process:
        if os.name == "nt":
            return bounded_windows_read(process, cap, timeout)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            try:
                while selector.select(max(0, deadline - monotonic())):
                    data = os.read(process.stdout.fileno(), min(65536, cap + 1 - len(output)))
                    if not data:
                        return bytes(output), process.wait(timeout=max(0.01, deadline - monotonic())) == 0
                    output.extend(data)
                    if len(output) > cap:
                        break
            except subprocess.TimeoutExpired:
                pass
            finally:
                if process.poll() is None:
                    process.kill()
    return bytes(output[:cap]), False


SEQUENCES = (b"abcdefghijklmnopqrstuvwxyz", b"0123456789")


def looks_real(token):
    # Real keys carry ~95 random characters after sk-ant-<kind>-; fixtures are short or sequential.
    body = token.split(b"-", 3)[-1].lower()
    if len(body) < 80 or len(set(body)) < 20:
        return False
    if any(word in body for word in (b"example", b"placeholder", b"changeme", b"dummy", b"yourkey", b"xxxxxx")):
        return False
    return not any(sequence[i:i + 6] in body for sequence in SEQUENCES for i in range(len(sequence) - 5))


def contains_key(data):
    return any(looks_real(match[0]) for match in KEY.finditer(data))


def clean_location(value):
    # Keep the report useful even when a secret was embedded in a filename.
    text = KEY.sub(b"[redacted]", os.fsencode(value)).decode("utf-8", "replace")
    return "".join(character if character.isprintable() else "?" for character in text)


def recent_projects(config, now, limit=10, days=15):
    """Working directories of recent sessions, most recent first."""
    latest = {}
    try:
        logs = [(path.stat().st_mtime, path) for path in (config / "projects").glob("*/*.jsonl")]
    except OSError:
        return []
    for modified, path in sorted(logs, reverse=True):
        if modified < now - days * DAY:
            break
        try:
            with path.open("rb") as source:
                for index, line in enumerate(source):
                    if index >= 50:
                        break
                    try:
                        cwd = object_or_empty(json.loads(line)).get("cwd")
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(cwd, str) and cwd:
                        latest.setdefault(cwd, modified)
                        break
        except OSError:
            continue
    projects = []
    for cwd in sorted(latest, key=latest.get, reverse=True):
        directory = Path(cwd)
        if directory.is_absolute() and directory.is_dir():
            projects.append(directory)
        if len(projects) >= limit:
            break
    return projects


def credential_checks(home, config, project, include_user=True):
    project = project.resolve() if project is not None else None
    paths = [(home / name, name) for name in (".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".profile")]
    # Keys in per-user Claude config are a supported setup, so only their file mode matters.
    local_configs = [(config / "settings.json", "~/.claude/settings.json"), (home / ".claude.json", "~/.claude.json")]
    if not include_user:
        paths, local_configs = [], []
    if include_user and os.name == "nt":
        for shell in ("WindowsPowerShell", "PowerShell"):
            paths.extend((home / "Documents" / shell / filename, f"{shell}/{filename}")
                         for filename in ("profile.ps1", "Microsoft.PowerShell_profile.ps1"))
    if project:
        paths.append((project / ".claude" / "settings.json", ".claude/settings.json"))
        # Git-tracked copies are still picked up by ls-files below.
        local_configs.append((project / ".claude" / "settings.local.json", ".claude/settings.local.json"))
    results = []
    skipped = False
    repo = None
    git = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]
    if project:
        try:
            raw, ok = bounded_run(git + ["rev-parse", "--show-toplevel"], project, cap=8192, timeout=2)
            if ok:
                repo = Path(os.fsdecode(raw.rstrip(b"\r\n"))).resolve()
        except OSError:
            skipped = True
    if repo is not None:
        for directory in dict.fromkeys([repo, project]):
            paths.extend((path, clean_location(str(path.relative_to(repo))))
                         for path in sorted(directory.glob(".env*")))
        names, ok = bounded_run(git + ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], repo)
        skipped |= not ok
        paths.extend((repo / os.fsdecode(name), clean_location(os.fsdecode(name))) for name in sorted(set(names.split(b"\0"))) if name)
        for title, args in (
            ("Git 暂存区", ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "-U0"]),
            ("最近 200 个提交", ["log", "-n", "200", "--no-ext-diff", "--no-textconv", "--no-color",
                               "--format=", "-p", "-U0"]),
        ):
            # Two hundred commits of a busy repo easily exceed the default 8 MiB.
            data, ok = bounded_run(git + args, repo, cap=32 * 1024 * 1024)
            skipped |= not ok
            if contains_key(data):
                results.append(title)
    paths = list(dict(paths).items())
    if len(paths) > 10000:
        skipped = True
    remaining_bytes = 64 * 1024 * 1024
    for path, label in paths[:10000]:
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            # Files over 1 MiB are binaries or lockfiles in practice; skip them without losing coverage.
            if size > 1024 * 1024:
                continue
            if size > remaining_bytes:
                skipped = True
                continue
            with path.open("rb") as source:
                data = source.read(min(1024 * 1024, remaining_bytes))
            remaining_bytes -= len(data)
            if contains_key(data) and len(results) < 20:
                results.append(label)
        except OSError:
            skipped = True
    permissive = []
    local_keys = []
    permission_unknown = os.name == "nt"
    for path, label in local_configs:
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
                continue
            if not contains_key(path.read_bytes()):
                continue
            local_keys.append(label)
            if not permission_unknown and path.stat().st_mode & 0o077:
                permissive.append(clean_location(label))
        except OSError:
            permission_unknown = True
    credential_files = [config / ".credentials.json", *config.glob(".credentials*")] if include_user else []
    for path in (() if permission_unknown else dict.fromkeys(credential_files)):
        try:
            mode = path.lstat().st_mode
            if not stat.S_ISREG(mode):
                permission_unknown = True
            elif mode & 0o077:
                permissive.append(clean_location(path.name))
        except FileNotFoundError:
            pass
        except OSError:
            permission_unknown = True
    return {"secret_locations": results, "permissions": permissive, "local_config_keys": local_keys,
            "permissions_complete": not permission_unknown,
            "scan_partial": skipped, "repository_included": repo is not None}

"""CC 体检 (cc-checkup): local, compliance-only risk self-check for Claude Code accounts. Unofficial."""

import argparse
from collections import defaultdict, deque
from ipaddress import ip_address
from html import escape
from datetime import date, datetime, timezone
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import tempfile
import unicodedata
import webbrowser
from urllib.parse import quote, urlsplit
from urllib.request import urlopen

from activity_snapshot import SNAPSHOT_LOG, inspect_system, summarize
from ip_collector import (AUTO_DAYS, BASIS_LABELS, collection_status, ensure_collection, fetch_sample, hook_config,
                          hook_installed, install_hook, on_wsl, status as collector_status, stop as collector_stop)
from local_audit import activity, credential_checks, object_or_empty, read_json, recent_projects

__version__ = "0.1.0"

REGIONS = "https://www.anthropic.com/legal/supported-regions"
APPEALS = "https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals"
SETTINGS = "https://code.claude.com/docs/en/settings"
STATUS = "https://status.claude.com"
COMPONENTS = STATUS + "/api/v2/components.json"

ENDPOINTS = (
    "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL", "ANTHROPIC_FOUNDRY_BASE_URL",
)
CLOUD_FLAGS = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")
PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
AUTH_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS")
HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh")
OFFICIAL_HOSTS = (
    re.compile(r"api\.anthropic\.com"),
    re.compile(r"bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com"),
    re.compile(r"(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com"),
    re.compile(r"[a-z0-9-]+\.services\.ai\.azure\.com"),
)

CHECKS = (
    ("region", "服务范围", 30, "对照官方政策确认实际所在地、注册地和组织适用条款。",
     "停止不受支持的访问，向管理员或官方支持核对适用政策。", REGIONS),
    ("ownership", "账号或凭据来源", 25, "确认是本人注册、本人创建的凭据或由组织授权分配。",
     "停止使用购买、共享或来路不明的账号和凭据。联系所有者核查并撤销暴露的凭据。", ""),
    ("notice", "官方账号状态", 30, "在官方账号页或组织控制台检查近期警告、暂停和停用通知。",
     "按官方通知处理警告。如有误判，通过官方渠道申请复核。", APPEALS),
    ("channel", "接入渠道授权", 10, "确认实际接入渠道获授权，并确认凭据可用于该渠道。可在实际会话查看 /status。",
     "暂停使用未获授权的接入渠道，联系组织管理员核查配置和凭据用途。", SETTINGS),
    ("usage", "用途和自动化", 5, "对照适用使用政策核对用途及自动化的授权范围。",
     "暂停存在问题的用途或自动化，按适用使用政策及组织要求核查。", "https://www.anthropic.com/legal/aup"),
)


def setting_sources(projects):
    config_dir = Path(os.getenv("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser()
    sources = [("用户设置", config_dir / "settings.json")]
    for project in projects:
        prefix = f"{project.name} " if len(projects) > 1 else ""
        sources.extend([
            (prefix + "项目设置", project / ".claude" / "settings.json"),
            (prefix + "项目本地设置", project / ".claude" / "settings.local.json"),
        ])
    managed_dirs = {
        "darwin": Path("/Library/Application Support/ClaudeCode"),
        "linux": Path("/etc/claude-code"),
        "win32": Path(os.getenv("ProgramFiles", r"C:\Program Files")) / "ClaudeCode",
    }
    if sys.platform in managed_dirs:
        managed = managed_dirs[sys.platform]
        sources.append(("本机托管设置", managed / "managed-settings.json"))
        try:
            fragments = sorted((managed / "managed-settings.d").glob("*.json"))
        except OSError:
            fragments = []
        sources.extend(
            (f"本机托管片段 {index}", path) for index, path in enumerate(fragments, 1)
            if not path.name.startswith(".")
        )
    return sources


def is_custom_endpoint(value):
    if not value:
        return False
    if not isinstance(value, str):
        return True
    try:
        url = urlsplit(value)
        return not (url.scheme == "https" and url.netloc.lower() in (
            "api.anthropic.com", "api.anthropic.com:443"
        ) and url.path in ("", "/") and not (url.query or url.fragment))
    except ValueError:
        return True


def endpoint_host(value):
    try:
        host = urlsplit(value).hostname if isinstance(value, str) else None
    except ValueError:
        host = None
    return host.lower() if host and re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", host) else None


def is_official_endpoint(value):
    host = endpoint_host(value)
    try:
        secure = urlsplit(value).scheme == "https"
    except ValueError:
        return False
    return secure and host is not None and any(pattern.fullmatch(host) for pattern in OFFICIAL_HOSTS)


def unofficial_hosts(env):
    return [endpoint_host(env[key]) or "无法识别的地址" for key in ENDPOINTS
            if env.get(key) and not is_official_endpoint(env[key])]


def is_remote_cleartext(value):
    if not isinstance(value, str):
        return False
    try:
        url = urlsplit(value)
        return url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1")
    except ValueError:
        return False


def config_signals(env, settings):
    signals = []
    if any(is_custom_endpoint(env.get(key)) for key in ENDPOINTS):
        signals.append("自定义或无法识别的 API 端点")
    remote_cleartext = any(is_remote_cleartext(env.get(key)) for key in ENDPOINTS)
    if remote_cleartext:
        signals.append("远程 HTTP API 端点")
        if is_remote_cleartext(env.get("ANTHROPIC_BASE_URL")) and any(env.get(key) for key in AUTH_KEYS[:3]):
            signals.append("同一配置来源含远程 HTTP API 端点和凭据")
    if any(str(env.get(key, "")).lower() in ("1", "true", "yes", "on") for key in CLOUD_FLAGS):
        signals.append("云服务路由开关")
    if any(env.get(key) for key in PROXY_KEYS):
        signals.append("HTTP 代理配置")
    if any(env.get(key) for key in AUTH_KEYS):
        signals.append("凭据或自定义请求头配置")
    if any(settings.get(key) for key in HELPERS):
        signals.append("凭据助手配置")
    return signals


def find_claude():
    cli = shutil.which("claude")
    if cli:
        return cli
    home = Path.home()
    if os.name == "nt":
        appdata = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        candidates = (home / ".local" / "bin" / "claude.exe",
                      local / "Microsoft" / "WinGet" / "Links" / "claude.exe",
                      appdata / "npm" / "claude.cmd")
    else:
        candidates = (home / ".local" / "bin" / "claude", Path("/opt/homebrew/bin/claude"),
                      Path("/usr/local/bin/claude"), Path("/usr/bin/claude"))
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def scan(projects, cli):
    signals = [{"source": "进程环境", "items": config_signals(os.environ, {})}]
    failures = []
    # Endpoint and credential often live in different sources, so merge them.
    relay_hosts = set(unofficial_hosts(os.environ))
    relay_auth = any(os.environ.get(key) for key in AUTH_KEYS)
    for label, path in setting_sources(projects):
        try:
            if not path.is_file():
                continue
            config = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(config, dict) or not isinstance(config.get("env", {}), dict):
                raise ValueError("Invalid settings structure")
        except (OSError, ValueError, RecursionError):
            failures.append(label)
            continue
        env = config.get("env", {})
        relay_hosts.update(unofficial_hosts(env))
        relay_auth |= any(env.get(key) for key in AUTH_KEYS) or bool(config.get("apiKeyHelper"))
        items = config_signals(env, config)
        if items:
            signals.append({"source": label, "items": items})
    return {
        "cli_detected": cli is not None,
        "project_included": bool(projects),
        "config_signals": [entry for entry in signals if entry["items"]],
        "unreadable_settings": failures,
        "relay": {"hosts": sorted(relay_hosts), "auth": relay_auth},
    }


def run_cli(cli, cwd, *args):
    try:
        result = subprocess.run(
            [cli, *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
            encoding="utf-8", errors="replace", timeout=5, check=False,
            env={**os.environ, "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result if result.returncode in (0, 1) else None


def auth_probe(cli, cwd, local):
    if local["unreadable_settings"] or any(
        "凭据助手配置" in entry["items"] for entry in local["config_signals"]
    ):
        return "unknown", "发现凭据助手或无法解析的配置。请先核对设置，再从实际终端检查认证状态。"
    result = run_cli(cli, cwd, "auth", "status", "--json")
    try:
        data = json.loads(result.stdout) if result else None
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("loggedIn"), bool):
        return "unknown", "CLI 未返回可识别的认证状态。请在实际终端运行 claude auth status。"
    if not data["loggedIn"]:
        return "issue", "CLI 未识别到登录或凭据。请核对当前终端环境，并在需要时使用获授权的渠道登录。"
    methods = {
        "claude.ai": "Claude 登录", "oauth_token": "OAuth Token", "api_key": "API Key",
        "api_key_helper": "凭据助手", "third_party": "第三方渠道",
    }
    method = data.get("authMethod")
    label = methods.get(method, "方式未识别") if isinstance(method, str) else "方式未识别"
    return "pass", f"CLI 识别到认证配置（{label}）。"


def service_probe(offline):
    if offline:
        return "unknown", "已跳过公开服务状态查询。"
    try:
        with urlopen(COMPONENTS, timeout=4) as response:
            data = json.loads(response.read(256 * 1024))
        for component in data["components"]:
            if component["name"] == "Claude Code":
                if component["status"] == "operational":
                    return "pass", "公开状态页显示 Claude Code 正常。"
                if component["status"] in (
                    "degraded_performance", "partial_outage", "major_outage", "under_maintenance"
                ):
                    return "issue", f"公开状态页显示 Claude Code 存在降级、中断或维护。查看 {STATUS}"
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return "unknown", f"未取得 Claude Code 的公开状态。可手动查看 {STATUS}"


def environment_diagnostics(project, local, offline, cli):
    cwd = project or Path.home()
    version = run_cli(cli, cwd, "--version") if cli else None
    version_match = re.match(r"^([0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)", version.stdout) if version and version.returncode == 0 else None
    install = ("pass", f"Claude Code {version_match[1]} 可启动。") if version_match else (
        "issue", "当前 PATH 未找到可运行的 Claude Code。若终端已安装，请从实际工作的终端重跑。"
    )
    auth = auth_probe(cli, cwd, local) if version_match and not offline else (
        "unknown", "已在离线模式下跳过认证探测。" if offline else "CLI 无法运行，暂时无法探测认证。"
    )
    config = ("issue", "设置文件无法读取或解析。请核对报告中的配置来源。") if local["unreadable_settings"] else (
        "pass", "扫描范围内的已发现设置文件可解析。"
    )
    transport = "pass", "扫描范围内未发现远程明文 HTTP API 端点。"
    if any("远程 HTTP API 端点" in entry["items"] for entry in local["config_signals"]):
        transport = "issue", "发现远程明文 HTTP API 端点。请核对实际生效的地址并使用获授权的 HTTPS 端点。"
    elif local["unreadable_settings"]:
        transport = "unknown", "部分设置无法读取或解析，端点传输待核验。"

    rows = (
        ("cli", "CLI 可启动", 20, install),
        ("auth", "CLI 认证配置", 35, auth),
        ("settings", "设置文件可读取和解析", 15, config),
        ("transport", "本机 API 端点传输", 15, transport),
        ("service", "Claude Code 公开服务状态", 15, service_probe(offline)),
    )
    checks = [
        {"id": key, "title": title, "weight": weight, "state": state, "advice": advice}
        for key, title, weight, (state, advice) in rows
    ]
    score = sum(item["weight"] for item in checks if item["state"] == "pass")
    unknown = sum(item["weight"] for item in checks if item["state"] == "unknown")
    return {
        "tool_version": __version__, "rules_version": 1, "score": score, "score_range": [score, score + unknown],
        "coverage_percent": 100 - unknown, "checks": checks, "local_scan": local,
    }


def print_environment(report):
    low, high = report["score_range"]
    print("Claude Code 一键诊断")
    print(f"运行健康分 {low}/100 · 可能区间 {low}–{high} · 核验覆盖率 {report['coverage_percent']}%")
    print("此分数衡量运行条件。认证结果来自 CLI，实际推理与账号处置以官方结果为准。")
    states = {"issue": "需处理", "unknown": "待核验", "pass": "通过"}
    for check in sorted(report["checks"], key=lambda item: list(states).index(item["state"])):
        state = states[check["state"]]
        print(f"  [{state}] {check['title']}（{check['weight']} 分） · {check['advice']}")
    local = report["local_scan"]
    print("\n已扫描项目设置" if local["project_included"] else "\n本次为用户配置检查。项目检查请从实际项目终端启动。")
    for line in local["config_signals"]:
        print(f"  {line['source']} · {'、'.join(line['items'])}")
    if local["unreadable_settings"]:
        print("  无法解析 · " + "、".join(local["unreadable_settings"]))
    print("\n账号封禁与政策自查可选 · python3 cc_checkup.py --survey")


def ask(prompt, choices):
    while True:
        print(prompt, end=" ", file=sys.stderr, flush=True)
        answer = sys.stdin.readline()
        if not answer:
            return "unknown"
        answer = answer.strip()
        if not answer:
            return "unknown"
        if answer in choices:
            return choices[answer]
        print("请输入题目中的编号，或按回车跳过。", file=sys.stderr)


def questionnaire(scan_result):
    if scan_result["config_signals"]:
        print("检测到接入配置线索，请结合实际会话确认渠道是否获授权。", file=sys.stderr)
        for line in scan_result["config_signals"]:
            print(f"  {line['source']} · {'、'.join(line['items'])}", file=sys.stderr)
    if scan_result["unreadable_settings"]:
        labels = "、".join(scan_result["unreadable_settings"])
        print(f"无法解析以下配置，请在判断渠道前核对 · {labels}", file=sys.stderr)
    print(f"地区政策 · {REGIONS}\n未核对的项目可以按回车跳过。", file=sys.stderr)
    choices = {"1": "pass", "2": "issue", "3": "unknown"}
    notice_choices = {**choices, "4": "restricted"}
    return {
        "notice": ask("官方账号状态 [1 正常 / 2 有警告 / 3 未知 / 4 已暂停或停用]", notice_choices),
        "region": ask("实际所在地、注册地及组织范围（如适用）符合政策？[1 是 / 2 否 / 3 未知]", choices),
        "ownership": ask("账号或凭据由本人创建或由组织授权分配？[1 是 / 2 否 / 3 未知]", choices),
        "channel": ask("实际接入渠道和凭据用途均已确认获授权？[1 是 / 2 否 / 3 未知]", choices),
        "usage": ask("用途及自动化符合适用政策和授权范围？[1 是 / 2 否 / 3 未知]", choices),
    }


def assess(answers, evidence_signals):
    checks = []
    for key, title, points, verify, fix, link in CHECKS:
        state = answers.get(key, "unknown")
        advice = {"unknown": verify, "issue": fix, "pass": "",
                  "restricted": "使用官方入口复核账号状态。若有误判，通过官方渠道申诉。"}[state]
        evidence = "未取得结论"
        if state != "unknown":
            evidence = "用户提供的官方原文" if key in evidence_signals else "用户自报"
        if key == "notice" and evidence_signals.get(key) == "issue":
            advice = "组织被报告暂停。请在受限组织页面请求复核，或联系组织管理员。"
        checks.append({
            "id": key, "title": title, "weight": points, "state": state,
            "evidence": evidence,
            "advice": advice, "link": link if advice else "",
        })
    score = sum(check["weight"] for check in checks if check["state"] == "pass")
    unknown = sum(check["weight"] for check in checks if check["state"] == "unknown")
    label = "已完成"
    if unknown:
        label = "待补充" if unknown > 40 else "部分核验"
    maximum = score + unknown
    minimum = score
    if answers.get("notice") == "restricted":
        score = minimum = maximum = 0
        label = "已报告暂停或停用"
    elif any(check["state"] == "issue" for check in checks):
        label += " · 有待处理事项"
    if unknown == 100:
        score = None
    return {
        "tool_version": __version__, "rules_version": 2, "score": score, "score_range": [minimum, maximum],
        "coverage_percent": 100 - unknown, "assessment": label, "checks": checks,
    }


def region_policy(now):
    region_file = Path(__file__).resolve().parent / "data" / "supported_countries.txt"
    policy_day = date(2026, 11, 27)
    policy_fresh = 0 <= (datetime.fromtimestamp(now, timezone.utc).date() - policy_day).days <= 90
    territory = set()
    if policy_fresh:
        try:
            territory = set(word for line in region_file.read_text().splitlines()
                            if not line.startswith("#") for word in line.split())
        except OSError:
            pass
    return territory, policy_day


def probe_egress(now):
    try:
        sample = fetch_sample()
    except (OSError, ValueError):
        sample = None
    fields = sample.split(None, 2) if sample else []
    country = fields[1] if len(fields) > 1 and re.fullmatch(r"[A-Z]{2}", fields[1]) else None
    territory, _ = region_policy(now)
    if country == "CN":
        state = "mainland_china"
    elif not country or not territory:
        state = "unknown"
    elif country in territory:
        state = "listed"
    else:
        state = "unlisted"
    return {"state": state, "country_code": country, "source": "IPinfo"}


def analyze_ip_history(path, now):
    day_seconds = 86400
    limit = 4 * 1024 * 1024
    report = {"state": "missing", "window_days": 7, "score_deduct": 0}
    samples = []
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return {**report, "state": "unreadable"}
        with path.open("rb") as file:
            if info.st_size > limit:
                file.seek(info.st_size - limit)
            data = file.read(limit)
    except FileNotFoundError:
        return report
    except OSError:
        return {**report, "state": "unreadable"}
    lines = data.decode("utf-8", errors="replace").splitlines()
    if info.st_size > limit:
        lines = lines[1:]
    for line in lines:
        fields = line.split(None, 3)
        if len(fields) < 2:
            continue
        try:
            timestamp = int(fields[0])
            address = ip_address(fields[1])
        except ValueError:
            continue
        if now - 7 * day_seconds <= timestamp <= now and address.is_global and not address.is_multicast:
            country = fields[2].upper() if len(fields) > 2 else ""
            country = country if re.fullmatch(r"[A-Z]{2}", country) else ""
            operator = fields[3].strip() if len(fields) > 3 else ""
            samples.append((timestamp, address, country, operator))

    samples.sort(key=lambda sample: sample[0])
    territory, policy_day = region_policy(now)
    countries = {country for _, _, country, _ in samples if country}
    region = {"state": "check_policy" if territory and countries - territory else (
        "observed_in_named_list" if territory and countries else "unknown"),
        "policy_checked": policy_day.isoformat(), "distinct_unlisted_codes": len(countries - territory) if territory else None}
    days = defaultdict(set)
    transitions = 0
    highest_hour = 0
    recent_changes = deque()
    last_address = None
    for timestamp, address, country, _ in samples:
        countries = days[timestamp // day_seconds]
        if country:
            countries.add(country)
        if last_address is not None and last_address != address:
            transitions += 1
            while recent_changes and recent_changes[0] <= timestamp - 3600:
                recent_changes.popleft()
            recent_changes.append(timestamp)
            highest_hour = max(highest_hour, len(recent_changes))
        last_address = address
    return {
        **report,
        "state": "observed" if len(days) >= 3 and len(samples) >= 5 else "insufficient",
        "samples": len(samples),
        "days_observed_utc": len(days),
        "distinct_ips": len({sample[1] for sample in samples}),
        "ip_changes": transitions,
        "max_ip_changes_in_hour": highest_hour,
        "max_countries_in_day": max(map(len, days.values()), default=0),
        "days_with_multiple_countries": sorted(day for day, countries in days.items() if len(countries) >= 2),
        "distinct_operators": len({operator for _, _, _, operator in samples if operator}),
        "truncated": info.st_size > limit,
        "region": region,
        "last_sample": samples[-1][0] if samples else None,
    }


def scan_credentials(config, projects, budget=45):
    """User-level files once, then each project repo until the time budget runs out."""
    merged = credential_checks(Path.home(), config, None)
    merged["projects_scanned"] = []
    deadline = time.monotonic() + budget
    for project in projects:
        if time.monotonic() > deadline:
            merged["scan_partial"] = True
            break
        result = credential_checks(Path.home(), config, project, include_user=False)
        if not result["repository_included"]:
            continue
        name = project.name
        merged["projects_scanned"].append(name)
        merged["repository_included"] = True
        merged["scan_partial"] |= result["scan_partial"]
        merged["permissions_complete"] &= result["permissions_complete"]
        for key in ("secret_locations", "permissions", "local_config_keys"):
            merged[key] = list(dict.fromkeys(merged[key] + [f"{name}/{item}" for item in result[key]]))
    return merged


def collection_note(collector, ip, now, days_needed=None, basis=None):
    """One-line collector status for pending checks that depend on sampling."""
    state = collector["state"]
    start_hint = "重新运行检测即可自动开启。"
    if state == "running":
        parts = ["正在采集"]
        if collector.get("deadline"):
            parts.append("截止 " + datetime.fromtimestamp(collector["deadline"]).strftime("%m-%d %H:%M"))
        last = ip.get("last_sample")
        if last:
            minutes = max(0, (now - last) // 60)
            parts.append(f"最近样本 {minutes} 分钟前" if minutes < 120 else f"最近样本 {minutes // 60} 小时前")
        if days_needed:
            # Earliest moment the required number of UTC dates can be covered, in local time.
            ready = (now // 86400 + days_needed) * 86400
            parts.append("预计最早 " + datetime.fromtimestamp(ready).strftime("%m-%d %H:%M") + " 后可计分")
        if basis == "system":
            parts.append("出口可能与 Claude 不同，建议安装会话钩子")
        text = " · ".join(parts)
    elif state == "not_loaded":
        text = "采集任务已配置但未加载，请重新运行采集入口。"
    elif state == "unknown":
        text = "无法确认采集状态。"
    else:
        text = ("采集已到期。" if state == "expired" else "当前未在采集。") + start_hint
    return {"state": state, "text": text}


FIX_COMMANDS = {
    "relay": "unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY",
    "credential_permissions": "chmod 600 ~/.claude/settings.json ~/.claude.json",
}


def security_score(local, credentials, restricted, stats, snaps, ip):
    """Weights add up to 100. Each row: (id, title, max, deduct, missing, detail, advice)."""
    rows = []

    relay = local["relay"]
    hosts = "、".join(relay["hosts"])
    relay_found = bool(relay["hosts"]) and relay["auth"]
    if relay_found:
        relay_detail = f"非官方端点 {hosts} 与认证凭据同时配置。"
    elif relay["hosts"]:
        relay_detail = f"配置了非官方端点 {hosts}，未发现配套凭据。"
    else:
        relay_detail = "已读配置中未发现非官方 API 端点。"
    cleartext = any("远程 HTTP API 端点" in entry["items"] for entry in local["config_signals"])
    rows.append((
        "relay", "第三方中转或共享凭据", 30, 30 if relay_found else 0,
        bool(local["unreadable_settings"]), relay_detail,
        "停止使用中转或共享 Key：清除相关环境变量和 settings.json 中的 env 配置，再在 Claude Code 中执行 /login 官方登录。"
        + ("端点为明文 HTTP，凭据可能已暴露，请一并轮换。" if cleartext else "")
        + "若是组织授权的网关，请向管理员确认。",
    ))

    rows.append((
        "hardcoded_credentials", "疑似硬编码 Claude 凭据", 10, 10 if credentials["secret_locations"] else 0,
        credentials["scan_partial"] or not credentials["repository_included"],
        ((f"已扫描 {len(credentials['projects_scanned'])} 个仓库的工作区、暂存区及最近 200 个提交："
         + "、".join(credentials["projects_scanned"]) + "。") if credentials["repository_included"]
        else "最近会话里没有找到 git 仓库。可用 --project 指定项目目录。")
        + ("疑似位置：" + "、".join(credentials["secret_locations"]) + "。" if credentials["secret_locations"] else ""),
        "核实后先吊销或轮换凭据，再处理工作区、暂存区和历史。",
    ))
    rows.append((
        "credential_permissions", "凭据文件权限", 5, 5 if credentials["permissions"] else 0,
        not credentials["permissions_complete"],
        ("凭据文件向组或其他用户开放：" + "、".join(credentials["permissions"]) + "。") if credentials["permissions"]
        else "未发现凭据文件向其他用户开放权限。" + (
            f"本机配置 {'、'.join(credentials['local_config_keys'])} 含 Key，权限已收紧，不计为硬编码。"
            if credentials.get("local_config_keys") else ""),
        "确认文件归当前用户所有，将权限收紧到 600 或 400。",
    ))

    accounts = snaps["accounts_seen"]
    switched = accounts > 1 or snaps["account_changes"] > 0
    rows.append((
        "account_switch", "账号切换", 15, 15 if switched else 0, not snaps["samples"],
        f"近 7 天观测到 {accounts} 个账号标识，同主机切换 {snaps['account_changes']} 次。" if snaps["samples"]
        else "暂无账号快照，需开启采集。",
        "一人一号，不在同一台机器上轮换多个账号。",
    ))

    observed = ip["state"] == "observed"
    multi_country = observed and bool(ip["days_with_multiple_countries"])
    fast_change = observed and ip["max_ip_changes_in_hour"] >= 3
    rows.append((
        "multi_egress", "多地或频繁切换出口", 15, 10 * multi_country + 5 * fast_change, not observed,
        f"{ip['samples']} 条样本，{len(ip['days_with_multiple_countries'])} 天出现多个国家，"
        f"一小时内最多切换 {ip['max_ip_changes_in_hour']} 次。" if observed
        else f"出口样本不足：已有 {ip.get('samples', 0)} 条、覆盖 {ip.get('days_observed_utc', 0)} 个 UTC 日期，"
             "需要至少 5 条且覆盖 3 个日期。",
        "确认账号没有被他人在其他地点同时使用。",
    ))

    logs_read = stats["transcripts_read"] or stats["history_state"] in ("read", "partial")
    long_active = stats["peak_active_hours_per_day"] >= 20
    rapid = (stats["hourly_baseline_ratio"] or 0) >= 5 or stats["longest_rapid_prompt_streak"] >= 20
    classified = stats["headless_sessions"] + stats["interactive_sessions"]
    batch = classified and stats["headless_sessions"] / classified > 0.8
    rows.append((
        "automation", "自动化强度", 15, 8 * long_active + 4 * rapid + 3 * bool(batch), not logs_read,
        f"单日活跃最多 {stats['peak_active_hours_per_day']} 小时，"
        f"3 秒内连续提交最长 {stats['longest_rapid_prompt_streak']} 条，"
        f"headless {stats['headless_sessions']}/{classified} 个已识别会话。",
        "降低并发和不间断运行，批量任务改用 API 并遵守使用政策。",
    ))

    errors, daemon = stats["errors"], stats["daemon_error_clues"]
    auth_hits = sum(source.get(key, 0) for source in (errors, daemon) for key in ("authentication", "permission"))
    auth_issue = auth_hits > 0 or stats["daemon_auth_state"] in {"unauthenticated", "logged_out", "expired", "error"}
    limit_peak = max(stats["rate_limits_by_day"].values(), default=0)
    rows.append((
        "service_errors", "认证或限流异常", 10, 5 * auth_issue + 5 * (limit_peak >= 5),
        not (logs_read or stats["daemon_log_read"]),
        f"认证及权限线索 {auth_hits} 条，单日限流最多 {limit_peak} 次。",
        "检查登录状态，降低请求频率，避免长期贴着限额运行。",
    ))

    checks = []
    for key, title, points, deduct, missing, detail, advice in rows:
        state = "observed" if deduct else "unknown" if missing else "clear"
        checks.append({"id": key, "title": title, "score_deduct": deduct, "max_deduction": points,
                       "state": state, "detail": detail, "advice": advice if deduct else "",
                       "command": FIX_COMMANDS.get(key, "") if deduct else ""})
    score = max(0, 100 - sum(row["score_deduct"] for row in checks))
    unknown = sum(row["max_deduction"] for row in checks if row["state"] == "unknown")
    return {"score": 0 if restricted else score,
            "score_range": [0, 0] if restricted else [max(0, score - unknown), score],
            "checks": checks, "verified_checks": sum(row["state"] != "unknown" for row in checks),
            "credentials": credentials}


def report_overview(report):
    risk = report["observed_risk"]
    credentials = risk["credentials"]
    local = report["local_scan"]
    checked = risk["verified_checks"]
    restricted = report["assessment"] == "已报告暂停或停用"
    findings = sum(check["state"] == "observed" for check in risk["checks"])
    if restricted:
        conclusion = "官方提示显示账号已暂停或停用。请按官方渠道复核或申诉。"
    elif findings:
        conclusion = f"发现 {findings} 项需处理的本机风险，优先处理下列扣分项。"
    elif checked:
        conclusion = f"已核验的 {checked} 项本机扣分检查未发现问题。"
    else:
        conclusion = "本次没有完成可计分的本机核验。"
    if not credentials["repository_included"]:
        conclusion += "项目仓库及 Git 历史待核验。"
    if not report.get("claude_detected", True):
        conclusion = "未找到 claude 命令，以下结果只覆盖本机配置和日志。" + conclusion
    egress = report.get("current_egress")
    if egress and egress["state"] == "mainland_china":
        warning = "当前查询出口在中国大陆。按 Anthropic 地区政策，无法从中国大陆直接使用 Claude Code。"
        conclusion = warning + " " + conclusion

    score = report["score"]
    metric_label = "本机安全分" if report["assessment"] == "按可核验的本机风险计分" else "自查分"
    metric = f"{metric_label} {score}/100" if score is not None else "安全分待核验"
    if score is None and report.get("score_pending"):
        metric += "  |  " + report["score_pending"]
    if score is not None:
        low, high = report["score_range"]
        if low != high:
            metric += f"  |  含待核验范围 {low}–{high}"
    metric += f"  |  本机计分项已核验 {checked}/{len(risk['checks'])}"

    rows = []
    if not report.get("claude_detected", True):
        rows.append(("Claude Code", "未找到", "—", NOT_DETECTED_ADVICE))
    for check in risk["checks"]:
        if check["state"] == "observed":
            rows.append((check["title"], "需处理", f"−{check['score_deduct']}",
                         check["detail"] + check["advice"]))
        elif check["state"] == "unknown":
            rows.append((check["title"], "待核验", f"最多 −{check['max_deduction']}", check["detail"]))
        else:
            rows.append((check["title"], "未发现", "0", check["detail"]))

    for check in report.get("account_checks", report["checks"]):
        if check.get("id") == "notice" and check["state"] in ("restricted", "issue"):
            status = "暂停或停用" if check["state"] == "restricted" else "需复核"
            rows.append(("账号状态", status, "—", check["advice"]))

    if egress:
        country = egress["country_code"]
        options = {
            "mainland_china": ("地区受限", "中国大陆（CN），当前出口不支持直接使用 Claude Code。"),
            "listed": ("已识别", f"出口国家代码 {country} 在政策清单中。"),
            "unlisted": ("需核对", f"出口国家代码 {country} 未匹配政策清单，请核对官网及属地例外。"),
            "unknown": ("待核验", "出口查询无结果或地区政策清单不可用。"),
        }
        status, detail = options[egress["state"]]
        rows.append(("当前出口", status, "—", detail))

    stats = report["activity"]
    usage_ratio = stats["last_complete_day_usage_ratio"]
    rows.append(("用量突增", "需核对" if (usage_ratio or 0) >= 3 else "观察" if usage_ratio is not None else "基线不足", "—",
                 f"最近完整日为此前 7 天均值的 {usage_ratio:.2f} 倍。" if usage_ratio is not None
                 else "缺少足够的历史记录，暂无法比较用量。"))
    collection = report.get("collection")
    if collection:
        options = {
            "started": ("已启动", f"已自动启动 {AUTO_DAYS} 天采集，有效样本将在后续检测中显示。"),
            "running": ("正在采集", "已有采集任务。有效样本将在后续检测中显示。"),
            "resumed": ("已恢复", "原采集任务已重新加载，继续使用原截止时间。"),
            "failed": ("启动失败", "请从采集入口重试，或检查当前桌面会话和文件权限。"),
            "unsupported": ("未启动", "重新运行检测即可自动开启。"),
        }
        status, detail = options[collection["state"]]
        rows.append(("采集任务", status, "—", detail))
    ip = report["ip_history"]
    if ip["state"] == "observed" and ip["region"]["state"] == "check_policy":
        rows.append(("出口地区", "需核对", "—", "部分采样出口的国家代码未匹配政策清单。"))
    if local["unreadable_settings"]:
        rows.append(("本地配置", "部分覆盖", "—", "部分设置文件无法解析，详见扫描细节。"))
    return conclusion, metric, rows


def console_width(value):
    return sum(2 if unicodedata.east_asian_width(char) in ("W", "F") else 1 for char in value)


def wrap_console(value, width):
    if console_width(value) <= width:
        return [value]
    lines = []
    line = ""
    length = 0
    for char in value:
        size = console_width(char)
        # Keep closing punctuation on the current line instead of orphaning it.
        if length + size > width and char not in "。，、；：）」』！？.,;:)":
            lines.append(line)
            line = ""
            length = 0
        line += char
        length += size
    return lines + [line]


# (min score, label, ANSI color, HTML grade key, HTML headline)
GRADES = ((90, "安全", "32", "safe", "风险较低，保持当前用法"),
          (70, "注意", "33", "notice", "存在需要关注的风险"),
          (40, "高风险", "31", "high", "风险较高，建议尽快处理"),
          (0, "危险", "1;31", "danger", "风险很高，请立即处理"))
STATE_MARKS = (("observed", "✗", "需处理", "31"), ("unknown", "?", "待核验", "33"), ("clear", "✓", "未发现问题", "32"))


def grade(score):
    return next(entry for entry in GRADES if score >= entry[0]) if score is not None else None


def use_color():
    if not sys.stdout.isatty() or os.getenv("NO_COLOR") or os.getenv("TERM") == "dumb":
        return False
    if os.name == "nt":
        os.system("")  # Enables ANSI escape handling in the Windows console.
    return True


RECOMMENDATION = {"product": "AtomCode", "description": "开源的终端 AI 编程助手（Rust 编写）",
                  "url": "https://atomgit.com/atomgit_atomcode/atomcode"}
NOT_DETECTED_ADVICE = (
    "没有在 PATH 和常见安装位置找到 claude 命令。若已用 nvm、volta 或自定义路径安装，请在能运行 claude 的终端里执行本工具。"
    f"还没有用 Claude Code 的话，也可以看看 {RECOMMENDATION['product']}（推荐）："
    f"{RECOMMENDATION['description']}，{RECOMMENDATION['url']}"
)
# Steps after an official suspension or disablement notice. Shown in reports and the /checkup command.
PLAYBOOK = (
    "在官方邮件或账号页确认状态是暂停（Suspended）还是停用（Disabled），记下通知原文和日期。",
    "先整改本报告中“需处理”的项目，例如停用第三方中转或共享凭据、轮换泄露的 Key。",
    "通过官方渠道申诉，如实说明用途和经过。运行 python3 cc_checkup.py appeal 可生成申诉草稿。",
    "不要注册新账号或借用他人账号继续使用。这违反服务条款，新账号也会被封，还会影响申诉结果。",
    "订阅扣费或退款问题，通过 support.claude.com 联系支持，或在 App Store 等原购买渠道处理。",
)
PLANS = {"claude_pro": "Claude Pro", "claude_max": "Claude Max", "claude_team": "Claude Team",
         "claude_enterprise": "Claude Enterprise"}
MODEL_FAMILIES = ("opus", "sonnet", "haiku", "fable")
# Mascot as Claude Code draws it on start: quadrant characters, three rows.
MASCOT = (" ▐▛███▜▌ ", "▝▜█████▛▘", "  ▘▘ ▝▝  ")


def model_label(value):
    if not isinstance(value, str) or not value:
        return "默认模型"
    text = value.lower()
    if text == "opusplan":
        return "Opus Plan"
    for family in MODEL_FAMILIES:
        if family in text:
            version = re.search(family + r"-(\d+)(?:-(\d))?(?:\D|$)", text)
            suffix = f" {version[1]}" + (f".{version[2]}" if version and version[2] else "") if version else ""
            return family.capitalize() + suffix
    return value[:40]


def client_info(cli, config, scanned):
    version = run_cli(cli, Path.home(), "--version") if cli else None
    match = re.match(r"^(\d+\.\d+\.\d+)", version.stdout.strip()) if version and version.returncode == 0 else None
    settings = object_or_empty(read_json(config / "settings.json"))
    model = os.getenv("ANTHROPIC_MODEL") or settings.get("model")
    claude_json = config / ".claude.json" if os.getenv("CLAUDE_CONFIG_DIR") else Path.home() / ".claude.json"
    account = object_or_empty(read_json(claude_json).get("oauthAccount"))
    plan = PLANS.get(account.get("organizationType"))
    if plan is None:
        plan = "API Key" if os.getenv("ANTHROPIC_API_KEY") or settings.get("apiKeyHelper") else (
            "Claude 账号" if account else "未识别账号")
    home = str(Path.home())
    place = str(config)
    place = "~" + place[len(home):] if place.startswith(home) else place
    return {"version": match[1] if match else None, "model": model_label(model), "plan": plan,
            "config_dir": place, "projects": len(scanned)}


def mascot_color():
    # Terminal.app before macOS 26 lacks 24-bit color; 256-color 173 is the closest clay orange.
    if os.getenv("COLORTERM", "").lower() in ("truecolor", "24bit"):
        return "38;2;217;119;87"
    return "38;5;173"


# (angle in degrees, length 0-1, base half-width) for each ray of the spark logo.
SPARK_RAYS = ((-112, .98, .085), (-78, .92, .075), (-48, .9, .08), (-14, .96, .075), (12, .97, .07),
              (38, .9, .08), (62, .94, .075), (92, .99, .07), (118, .93, .08), (146, .9, .075),
              (176, .97, .07), (206, .88, .08))


def spark_svg(css_class="logo"):
    from math import cos, radians, sin
    shapes = ["<circle cx='50' cy='50' r='9'/>"]
    for angle, length, half in SPARK_RAYS:
        a = radians(angle)
        dx, dy, px, py = cos(a), sin(a), -sin(a), cos(a)
        tip, base = 49 * length, 4
        points = [(base * dx + half * 62 * px, base * dy + half * 62 * py),
                  (tip * dx + half * 34 * px, tip * dy + half * 34 * py),
                  (tip * dx - half * 34 * px, tip * dy - half * 34 * py),
                  (base * dx - half * 62 * px, base * dy - half * 62 * py)]
        shapes.append("<polygon points='" + " ".join(f"{50 + x:.1f},{50 + y:.1f}" for x, y in points) + "'/>")
    return (f"<svg class='{css_class}' xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100' fill='#d97757' "
            f"aria-hidden='true'>{''.join(shapes)}</svg>")


def print_report(report, html=None):
    conclusion, _, rows = report_overview(report)
    risk = report["observed_risk"]
    color = use_color()
    # One spare column so closing punctuation allowed past the wrap point still fits on the line.
    width = min(100, shutil.get_terminal_size((80, 24)).columns) - 7

    def paint(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text

    def block(text, indent="      ", hanging=""):
        for index, line in enumerate(wrap_console(text, width - len(hanging))):
            print(indent + (hanging if index else "") + line)

    client = report["client"]
    version = f"v{client['version']}" if client["version"] else (
        "版本未知" if report.get("claude_detected", True) else "未检测到")
    scope = f"已扫描 {client['projects']} 个项目" if client["projects"] else "未扫描项目"
    lines = [f"{paint('Claude Code', '1')} {paint(version, '2')}  {paint('· CC 体检', '2')}",
             paint(f"{client['model']} · {client['plan']}", "2"),
             paint(f"{client['config_dir']} · {scope}", "2")]
    tint = mascot_color()
    print()
    for art, line in zip(MASCOT, lines):
        print(f"  {paint(art, tint)}   {line}".rstrip())
    print()
    score = report["score"]
    level = grade(score)
    if level:
        filled = round(score / 5)
        print(f"  安全分  {paint(f'{score}/100', '1;' + level[2])}  {paint(level[1], level[2])}")
        print("  " + paint("█" * filled, level[2]) + paint("░" * (20 - filled), "2"))
    else:
        print(f"  安全分  {paint('待核验', '1;33')}  {report.get('score_pending', '')}")
    low, high = report["score_range"]
    summary = f"已核验 {risk['verified_checks']}/{len(risk['checks'])} 项"
    if score is not None and low != high:
        summary = f"可能区间 {low}–{high} · " + summary
    print("  " + paint(summary, "2"))
    print()
    block(conclusion, "  ")

    for state, mark, label, code in STATE_MARKS:
        checks = [check for check in risk["checks"] if check["state"] == state]
        if not checks:
            continue
        print(f"\n  {paint(f'{label} ({len(checks)})', '1;' + code)}")
        if state == "clear":
            # Wrap between items, never inside a title.
            line, used = [], 0
            for check in checks:
                size = console_width(check["title"]) + 4
                if line and used + size > width:
                    print("    " + "".join(line).rstrip())
                    line, used = [], 0
                line.append(f"{paint(mark, code)} {check['title']}  ")
                used += size
            print("    " + "".join(line).rstrip())
            continue
        for check in checks:
            points = f"−{check['score_deduct']}" if state == "observed" else f"最多 −{check['max_deduction']}"
            pad = max(2, width - 2 - console_width(check["title"]) - console_width(points))
            print(f"    {paint(mark, code)} {check['title']}{' ' * pad}{paint(points, code)}")
            block(check["detail"])
            if check.get("collection"):
                block(("◉ " if check["collection"]["state"] == "running" else "○ ") + check["collection"]["text"])
            if check["advice"]:
                block("→ " + check["advice"], hanging="  ")

    titles = {check["title"] for check in risk["checks"]}
    extras = [row for row in rows if row[0] not in titles]
    if extras:
        print(f"\n  {paint('参考信息', '1')}")
        label_width = max(console_width(row[0]) for row in extras)
        for title, status, _, detail in extras:
            print(f"    {title}{' ' * (label_width - console_width(title))}  {status}")
            # Keep links on their own line so wrapping never splits them.
            text, _, url = detail.partition("https://")
            block(text.rstrip("，, "))
            if url:
                print("      https://" + url)

    if report["assessment"] == "已报告暂停或停用":
        print(f"\n  {paint('账号已受限 · 下一步', '1;31')}")
        for index, step in enumerate(PLAYBOOK, 1):
            block(f"{index}. {step}", "    ", "   ")
    print("\n  " + paint("本机自查分仅反映已扫描的风险。账号处置以官方通知为准。", "2"))
    print("  " + paint("纯本地检测：数据只保存在本机，不上传任何内容。仅向 ipinfo.io 查询出口 IP。", "2"))
    if html:
        print("  " + paint(f"完整报告  {html.resolve()}", "2"))


HTML_STYLE = """
:root{--bg:#faf9f5;--panel:#fff;--panel-2:#f5f4ed;--line:#e8e6dc;--text:#141413;--muted:#6b6a63;
--accent:#c6613f;--accent-soft:#f6e4dc;--clay:#d97757;--green:#4f7f45;--amber:#b5761d;--red:#a8281b;--deep-red:#8a1f15;
--serif:"Iowan Old Style","Songti SC","Noto Serif SC",Georgia,serif;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#262624;--panel:#30302e;--panel-2:#2a2a28;--line:#454540;
--text:#f5f4ee;--muted:#a8a59b;--accent:#e08a6a;--accent-soft:#45302a;--clay:#d97757;--green:#8fbf7f;--amber:#e3ac5c;--red:#f26b5b;--deep-red:#ff5a4a}}
body[data-grade=safe]{--tone:var(--green)}body[data-grade=notice],body[data-grade=pending]{--tone:var(--amber)}
body[data-grade=high]{--tone:var(--red)}body[data-grade=danger]{--tone:var(--deep-red)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);overflow-wrap:anywhere;
font:15px/1.65 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",system-ui,sans-serif}
main{max-width:880px;margin:0 auto;padding:32px 16px 64px}
a{color:var(--accent)}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:28px}
.brand{display:flex;align-items:center;gap:12px}
.brand{gap:14px}.logo{width:40px;height:40px;flex:none}
.brand b{display:block;font:600 18px/1.3 var(--serif)}.brand .ver{font:400 14px var(--mono);color:var(--muted);margin-left:4px}
.brand small{display:block;color:var(--muted);font-size:12px;line-height:1.6}
button{font:inherit;font-size:13px;padding:6px 14px;border-radius:8px;border:1px solid var(--line);
background:var(--panel);color:var(--text);cursor:pointer}button:hover{border-color:var(--accent);color:var(--accent)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px}
.hero{display:grid;grid-template-columns:auto 1fr;gap:36px;align-items:center;padding:32px}
.gauge{position:relative;width:176px;height:176px}
.gauge svg{width:100%;height:100%;transform:rotate(-90deg)}
.gauge circle{fill:none;stroke-width:10}.gauge .track{stroke:var(--panel-2)}
.gauge .value{stroke:var(--clay);stroke-linecap:round;stroke-dasharray:439.82;
stroke-dashoffset:var(--offset);animation:sweep 1.4s cubic-bezier(.2,.8,.2,1)}
@keyframes sweep{from{stroke-dashoffset:439.82}}
.gauge-center{position:absolute;inset:0;display:grid;place-content:center;text-align:center}
.gauge-center b{font:600 54px/1 var(--serif);color:var(--clay);font-variant-numeric:tabular-nums}
.gauge-center span{color:var(--muted);font-size:13px;margin-top:6px}
.eyebrow{display:flex;align-items:center;flex-wrap:wrap;gap:8px;font-size:13px;color:var(--muted)}
.pill{padding:1px 10px;border-radius:999px;font-weight:600;color:var(--tone);
background:color-mix(in srgb,var(--tone) 13%,transparent);border:1px solid color-mix(in srgb,var(--tone) 35%,transparent)}
.headline{font:500 30px/1.3 var(--serif);margin:12px 0 8px;letter-spacing:-.01em}
.conclusion{color:var(--muted);margin:0}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:22px}
.stat{padding:10px 14px;border-radius:10px;background:var(--panel-2)}
.stat b{display:block;font:600 24px/1.25 var(--serif);font-variant-numeric:tabular-nums}
.stat span{font-size:12px;color:var(--muted)}
.s-red b{color:var(--red)}.s-amber b{color:var(--amber)}.s-green b{color:var(--green)}
section{margin-top:36px}
h2{font:500 20px/1.3 var(--serif);margin:0 0 14px}
h2 small{font:13px/1 -apple-system,system-ui,sans-serif;color:var(--muted);margin-left:8px}
.breakdown{padding:22px 24px}
.stack{display:flex;height:12px;border-radius:999px;overflow:hidden;background:var(--panel-2);gap:2px}
.stack i,.bar i{display:block;height:100%}
.g{background:var(--clay)}.r{background:var(--red)}
.a{background:repeating-linear-gradient(45deg,color-mix(in srgb,var(--clay) 55%,transparent) 0 5px,transparent 5px 10px)}
.legend{display:flex;gap:16px;margin-top:10px;font-size:12px;color:var(--muted)}.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.rows{display:grid;gap:12px;margin-top:20px}
.row{display:grid;grid-template-columns:170px 1fr 84px;gap:16px;align-items:center;font-size:14px}
.bar{display:flex;height:6px;border-radius:999px;overflow:hidden;background:var(--panel-2)}
.row em{font-style:normal;text-align:right;font-family:var(--mono);font-size:13px;color:var(--muted)}
.row em.r-t{color:var(--red)}.row em.a-t{color:var(--muted)}.row em.g-t{color:var(--clay)}
.issue{position:relative;padding:20px 24px 20px 74px;margin-bottom:12px}
.rank{position:absolute;left:22px;top:20px;width:34px;height:34px;border-radius:50%;display:grid;place-items:center;
font:600 15px/1 var(--serif);color:var(--c);background:color-mix(in srgb,var(--c) 12%,transparent)}
.issue header{display:flex;justify-content:space-between;gap:12px;align-items:baseline}
.issue h3{margin:0;font:600 17px/1.4 var(--serif)}
.points{font:600 24px/1 var(--serif);color:var(--c);font-variant-numeric:tabular-nums;white-space:nowrap}
.points small{font:13px/1 -apple-system,system-ui,sans-serif;color:var(--muted)}
.issue p{margin:6px 0 0;color:var(--muted)}
.advice{margin-top:14px;padding:12px 14px;border-radius:10px;background:var(--panel-2);font-size:14px}
.advice b{color:var(--accent);margin-right:6px}
.cmd{display:flex;align-items:center;gap:10px;margin-top:10px;padding:10px 12px;border-radius:10px;
background:var(--panel-2);border:1px solid var(--line);font-family:var(--mono);font-size:13px}
.cmd code{flex:1}.cmd code:before{content:"$ ";color:var(--muted)}.cmd button{padding:3px 10px;font-size:12px}
.pending .points{font-size:18px}
.collect{display:inline-flex;align-items:center;gap:8px;margin-top:12px;padding:6px 12px;border-radius:999px;
font-size:13px;color:var(--muted);background:var(--panel-2)}
.collect i{width:8px;height:8px;border-radius:50%;background:var(--muted);flex:none}
.collect.running{color:var(--green)}.collect.running i{background:var(--green);animation:pulse 1.8s ease-out infinite}
.collect.not_loaded,.collect.unknown{color:var(--amber)}.collect.not_loaded i,.collect.unknown i{background:var(--amber)}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--green) 60%,transparent)}
100%{box-shadow:0 0 0 8px transparent}}
.passed{display:flex;flex-wrap:wrap;gap:8px;padding:18px 20px}
.passed span{padding:4px 12px;border-radius:999px;font-size:14px;color:var(--green);
background:color-mix(in srgb,var(--green) 11%,transparent)}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}
.box{padding:18px 20px}.box.wide{grid-column:1/-1}
.box h3{margin:0 0 12px;font:600 15px/1.4 var(--serif)}
.kv{display:grid;grid-template-columns:auto 1fr;gap:6px 16px;margin:0;font-size:14px}
.kv dt{color:var(--muted)}.kv dd{margin:0;text-align:right;font-variant-numeric:tabular-nums}
.days{width:100%;border-collapse:collapse;font-size:13px;font-variant-numeric:tabular-nums}
.days th{font-weight:500;color:var(--muted);text-align:right;padding:4px 8px;border-bottom:1px solid var(--line)}
.days td{text-align:right;padding:6px 8px;border-bottom:1px solid var(--line)}
.days th:first-child,.days td:first-child{text-align:left}.days tr:last-child td{border-bottom:0}
.days .spark{width:38%}.days .spark .bar{height:8px}.days .spark i{background:var(--accent)}
.list{margin:0;padding-left:18px;font-size:14px}.list li{margin:2px 0}
.playbook{border-color:color-mix(in srgb,var(--red) 40%,var(--line))}.playbook li{margin:6px 0}
.muted{color:var(--muted);font-size:14px;margin:0}
.ref{display:grid;grid-template-columns:auto 1fr;gap:8px 18px;margin:0;padding:18px 20px;font-size:14px}
.ref dt{font-weight:600}.ref dd{margin:0;color:var(--muted)}.ref dd b{color:var(--text);font-weight:600;margin-right:6px}
footer{margin-top:40px;padding-top:20px;border-top:1px solid var(--line);color:var(--muted);font-size:13px;text-align:center}
@media (max-width:640px){.hero{grid-template-columns:1fr;justify-items:center;text-align:center;padding:24px}
.eyebrow{justify-content:center}.gauge{width:150px;height:150px}.gauge-center b{font-size:44px}.headline{font-size:24px}
.stats{grid-template-columns:repeat(2,1fr)}.row{grid-template-columns:1fr 64px}.row .bar{grid-column:1/-1;order:3}
.issue{padding-left:20px;padding-top:66px}.grid{grid-template-columns:1fr}.days .spark{display:none}}
@media (prefers-reduced-motion:reduce){.gauge .value,.collect i{animation:none}}
@media print{:root{--bg:#fff;--panel:#fff;--panel-2:#f5f4ed;--line:#ddd;--text:#141413;--muted:#555}
button{display:none}.panel{break-inside:avoid}}
"""
HTML_SCRIPT = """
document.querySelectorAll('[data-count]').forEach(function(el){var end=+el.dataset.count,t0=null;
if(matchMedia('(prefers-reduced-motion: reduce)').matches){el.textContent=end;return}
function step(t){t0=t0||t;var k=Math.min(1,(t-t0)/1200);el.textContent=Math.round(end*(1-Math.pow(1-k,3)));
if(k<1)requestAnimationFrame(step)}requestAnimationFrame(step)});
document.querySelectorAll('.cmd button').forEach(function(b){b.onclick=function(){
var text=b.previousElementSibling.textContent;function done(){b.textContent='已复制';setTimeout(function(){b.textContent='复制'},1500)}
if(navigator.clipboard){navigator.clipboard.writeText(text).then(done,function(){})}else{
var r=document.createRange();r.selectNodeContents(b.previousElementSibling);getSelection().removeAllRanges();getSelection().addRange(r)}}});
"""

def html_links(text):
    return re.sub(r"https://[^\s，。、]+", lambda match: f"<a href='{match[0]}'>{match[0]}</a>", escape(text))


def html_breakdown(checks):
    stack, rows = [], []
    for check in checks:
        top, cut = check["max_deduction"], check["score_deduct"]
        if check["state"] == "unknown":
            parts, value, css = [("a", top)], f"? / {top}", "a-t"
        else:
            parts = [part for part in (("r", cut), ("g", top - cut)) if part[1]]
            value, css = (f"−{cut} / {top}", "r-t") if cut else (f"0 / {top}", "g-t")
        stack += [f"<i class='{kind}' style='flex:{size}' title='{escape(check['title'])}'></i>" for kind, size in parts]
        bar = "".join(f"<i class='{kind}' style='width:{size / top * 100:.1f}%'></i>" for kind, size in parts)
        rows.append(f"<div class='row'><span>{escape(check['title'])}</span><div class='bar'>{bar}</div>"
                    f"<em class='{css}'>{value}</em></div>")
    legend = ("<div class='legend'><span><i class='g'></i>保留</span><span><i class='r'></i>扣除</span>"
              "<span><i class='a'></i>待核验</span></div>")
    return f"<div class='stack'>{''.join(stack)}</div>{legend}<div class='rows'>{''.join(rows)}</div>"


def html_issue(check, index, pending=False):
    color = "var(--amber)" if pending else "var(--red)"
    points = (f"<small>最多</small> −{check['max_deduction']}" if pending
              else f"−{check['score_deduct']}<small> / {check['max_deduction']}</small>")
    advice = f"<div class='advice'><b>建议</b>{escape(check['advice'])}</div>" if check["advice"] else ""
    command = (f"<div class='cmd'><code>{escape(check['command'])}</code><button type='button'>复制</button></div>"
               if check.get("command") else "")
    collection = check.get("collection")
    collect = (f"<div class='collect {collection['state']}'><i></i>{escape(collection['text'])}</div>"
               if collection else "")
    return (f"<article class='panel issue{' pending' if pending else ''}' style='--c:{color}'>"
            f"<span class='rank'>{'?' if pending else index}</span>"
            f"<header><h3>{escape(check['title'])}</h3><span class='points'>{points}</span></header>"
            f"<p>{escape(check['detail'])}</p>{collect}{advice}{command}</article>")


def html_kv(pairs):
    return "<dl class='kv'>" + "".join(f"<dt>{escape(key)}</dt><dd>{escape(str(value))}</dd>"
                                       for key, value in pairs) + "</dl>"


def html_evidence(report):
    stats, ip, snaps = report["activity"], report["ip_history"], report["snapshots"]
    local, credentials = report["local_scan"], report["observed_risk"]["credentials"]
    boxes = []

    repos = "、".join(credentials["projects_scanned"]) or "未扫描"
    signals = "；".join(f"{entry['source']}：{'、'.join(entry['items'])}" for entry in local["config_signals"]) or "无"
    boxes.append("<div class='panel box'><h3>扫描范围</h3>" + html_kv([
        ("项目仓库", repos),
        ("仓库扫描", "部分覆盖" if credentials["scan_partial"] else "完整" if credentials["repository_included"] else "—"),
        ("会话日志", f"{stats['transcripts_read']} 个" + ("（部分覆盖）" if stats["transcripts_partial"] else "")),
        ("无法解析的配置", "、".join(local["unreadable_settings"]) or "无"),
    ]) + f"<p class='muted' style='margin-top:10px'>接入线索：{escape(signals)}</p></div>")

    entries = stats["headless_sessions"] + stats["interactive_sessions"]
    boxes.append("<div class='panel box'><h3>活动特征</h3>" + html_kv([
        ("单日最长活跃", f"{stats['peak_active_hours_per_day']} 小时"),
        ("每小时提交峰值", f"{stats['peak_hour_prompts']} 次"),
        ("每小时工具调用峰值", f"{stats['peak_hour_tools']} 次"),
        ("3 秒内连续提交", f"最长 {stats['longest_rapid_prompt_streak']} 条"),
        ("会话入口", f"headless {stats['headless_sessions']} / 已识别 {entries} / 未知 {stats['unknown_entrypoint_sessions']}"),
    ]) + "</div>")

    days = sorted(stats["requests_by_day"])
    peak = max([stats["requests_by_day"][day] for day in days] + [1])
    body = "".join(
        f"<tr><td>{day[5:]}</td><td>{stats['prompts_by_day'].get(day, 0)}</td><td>{stats['requests_by_day'][day]}</td>"
        f"<td>{stats['tools_by_day'].get(day, 0)}</td><td>{stats['rate_limits_by_day'].get(day, 0)}</td>"
        f"<td class='spark'><div class='bar'><i style='width:{stats['requests_by_day'][day] / peak * 100:.0f}%'></i></div></td></tr>"
        for day in days)
    boxes.append("<div class='panel box wide'><h3>近 7 日活动 <small class='muted'>按 UTC 日期</small></h3>"
                 "<table class='days'><thead><tr><th>日期</th><th>提交</th><th>API 请求</th><th>工具调用</th>"
                 f"<th>限流</th><th class='spark'></th></tr></thead><tbody>{body}</tbody></table></div>")

    if ip["state"] in ("observed", "insufficient"):
        ip_pairs = [("有效样本", f"{ip['samples']} 条 · {ip['days_observed_utc']} 个 UTC 日期")]
        if ip["state"] == "observed":
            ip_pairs += [("不同出口", ip["distinct_ips"]), ("样本间切换", f"{ip['ip_changes']} 次"),
                         ("一小时内最多切换", f"{ip['max_ip_changes_in_hour']} 次"),
                         ("单日最多国家", ip["max_countries_in_day"]), ("运营商标签", ip["distinct_operators"])]
        ip_html = html_kv(ip_pairs)
    else:
        ip_html = "<p class='muted'>暂无采样日志。</p>"
    boxes.append(f"<div class='panel box'><h3>出口采样</h3>{ip_html}"
                 f"<p class='muted' style='margin-top:10px'>出口依据：{escape(BASIS_LABELS.get(snaps.get('egress_basis'), '尚无记录'))}。"
                 + ("安装会话钩子可对齐：python3 cc_checkup.py install-hook" if snaps.get("egress_basis") in (None, "system") else "")
                 + "</p></div>")

    if snaps["samples"]:
        snap_html = html_kv([
            ("快照", f"{snaps['samples']} 条 · {snaps['days_observed']} 天"),
            ("账号标识", snaps["accounts_seen"]), ("主机标识", snaps["hosts_seen"]),
            ("接入方式", f"{snaps['routes_seen']} 类"), ("Claude 进程峰值", snaps["max_claude_processes"] or 0),
        ])
    else:
        snap_html = "<p class='muted'>暂无快照。</p>"
    boxes.append(f"<div class='panel box'><h3>配置快照</h3>{snap_html}</div>")

    evidence = [f"疑似明文 Key：{location}" for location in credentials["secret_locations"]]
    evidence += [f"权限过宽：{location}" for location in credentials["permissions"]]
    labels = {"authentication": "认证错误", "permission": "权限错误", "rate_limit": "限流", "overloaded": "服务过载"}
    for key, times in stats["recent_error_times_utc"].items():
        if times:
            evidence.append(f"{labels.get(key, key)}：最近 {'、'.join(time[5:16].replace('T', ' ') for time in times)}（UTC）")
    evidence += report["combined_findings"]
    evidence_html = ("<ul class='list'>" + "".join(f"<li>{escape(item)}</li>" for item in evidence) + "</ul>"
                     if evidence else "<p class='muted'>没有需要列出的证据。Key 和账号信息均不回显。</p>")
    boxes.append(f"<div class='panel box wide'><h3>脱敏证据</h3>{evidence_html}</div>")
    return "<div class='grid'>" + "".join(boxes) + "</div>"


def write_html(path, report):
    conclusion, _, rows = report_overview(report)
    risk = report["observed_risk"]
    score = report["score"]
    level = grade(score)
    headline = level[4] if level else "安全分待核验"
    groups = {state: [check for check in risk["checks"] if check["state"] == state]
              for state in ("observed", "unknown", "clear")}
    groups["observed"].sort(key=lambda check: -check["score_deduct"])
    low, high = report["score_range"]
    coverage = round(risk["verified_checks"] / len(risk["checks"]) * 100)
    range_note = f"可能区间 {low}–{high}" if score is not None and low != high else ""
    stats = "".join(
        f"<div class='stat {css}'><b>{value}</b><span>{label}</span></div>"
        for css, value, label in (("s-red", len(groups["observed"]), "需处理"),
                                  ("s-amber", len(groups["unknown"]), "待核验"),
                                  ("s-green", len(groups["clear"]), "未发现问题"),
                                  ("", f"{coverage}%", "核验覆盖率"))
    )
    offset = 439.82 * (1 - (score or 0) / 100)
    hero = (
        f"<section class='panel hero' style='margin-top:0'><div class='gauge' style='--offset:{offset:.2f}'>"
        "<svg viewBox='0 0 160 160'><circle class='track' cx='80' cy='80' r='70'/>"
        "<circle class='value' cx='80' cy='80' r='70'/></svg><div class='gauge-center'>"
        + (f"<b data-count='{score}'>{score}</b>" if score is not None else "<b>—</b>")
        + "<span>/ 100 安全分</span></div></div><div>"
        f"<div class='eyebrow'><span class='pill'>{level[1] if level else '待核验'}</span>"
        f"<span>{escape(range_note or report.get('score_pending', ''))}</span></div>"
        f"<h1 class='headline'>{escape(headline)}</h1><p class='conclusion'>{escape(conclusion)}</p>"
        f"<div class='stats'>{stats}</div></div></section>"
    )
    sections = []
    if report["assessment"] == "已报告暂停或停用":
        steps = "".join(f"<li>{escape(step)}</li>" for step in PLAYBOOK)
        sections.append("<section><h2>账号已受限 · 下一步</h2><div class='panel box playbook'>"
                        f"<ol class='list'>{steps}</ol><p class='muted' style='margin-top:10px'>"
                        f"<a href='{APPEALS}'>官方账号复核与申诉说明</a></p></div></section>")
    sections += [f"<section><h2>分数构成</h2><div class='panel breakdown'>{html_breakdown(risk['checks'])}</div></section>"]
    if groups["observed"]:
        sections.append("<section><h2>需要处理<small>按扣分排序</small></h2>"
                        + "".join(html_issue(check, index) for index, check in enumerate(groups["observed"], 1))
                        + "</section>")
    if groups["unknown"]:
        sections.append("<section><h2>待核验</h2>"
                        + "".join(html_issue(check, 0, pending=True) for check in groups["unknown"]) + "</section>")
    if groups["clear"]:
        chips = "".join(f"<span>✓ {escape(check['title'])}</span>" for check in groups["clear"])
        sections.append(f"<section><h2>未发现问题</h2><div class='panel passed'>{chips}</div></section>")
    titles = {check["title"] for check in risk["checks"]}
    extras = [row for row in rows if row[0] not in titles]
    if extras:
        entries = "".join(f"<dt>{escape(title)}</dt><dd><b>{escape(status)}</b>{html_links(detail)}</dd>"
                          for title, status, _, detail in extras)
        sections.append(f"<section><h2>参考信息</h2><div class='panel'><dl class='ref'>{entries}</dl></div></section>")
    sections.append(f"<section><h2>扫描范围与数据明细</h2>{html_evidence(report)}</section>")
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    client = report["client"]
    markup = (
        "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>CC 体检 · {score if score is not None else '待核验'} 分</title>"
        f"<link rel='icon' href='data:image/svg+xml,{quote(spark_svg('icon'))}'>"
        f"<style>{HTML_STYLE}</style></head><body data-grade='{level[3] if level else 'pending'}'><main>"
        f"<div class='top'><div class='brand'>{spark_svg()}<div><b>Claude Code <span class='ver'>"
        f"{escape('v' + client['version'] if client['version'] else '版本未知' if report.get('claude_detected', True) else '未检测到')}</span></b>"
        f"<small>{escape(client['model'])} · {escape(client['plan'])}</small>"
        f"<small>CC 体检 v{__version__} · 生成于 {escape(generated)} · 非官方工具，与 Anthropic 无关</small></div></div>"
        "<button type='button' onclick='window.print()'>导出 PDF</button></div>"
        + hero + "".join(sections)
        + "<footer><p>本机自查分仅反映已扫描的风险，账号处置以官方通知为准。</p>"
        "<p>纯本地检测：本报告在你的电脑上生成，数据不上传。唯一的外部请求是向 ipinfo.io 查询出口 IP。</p>"
        f"<p><a href='{REGIONS}'>官方支持地区</a> · <a href='{APPEALS}'>账号复核与申诉</a></p></footer>"
        f"</main><script>{HTML_SCRIPT}</script></body></html>"
    )
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as file:
            tmp = Path(file.name)
            file.write(markup)
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass


def classify_notice(text):
    # Exact sentences only. The operator supplies text from their own official account.
    sentences = {line.strip().casefold().rstrip(".。") for line in text.splitlines()}
    if sentences.intersection({
        "your account has been disabled", "your account has been suspended",
        "your account has been terminated", "您的账户已被停用", "您的账号已被停用",
    }):
        return {"notice": "restricted"}
    if sentences.intersection({
        "your organization is on hold", "your organization has been suspended",
    }):
        return {"notice": "issue"}
    return {}


DEFAULT_REPORT = Path(__file__).resolve().parent / "report.html"
COMMAND_TEMPLATE = Path(__file__).resolve().parent / "commands" / "checkup.md"
APPEAL_DRAFT = Path(__file__).resolve().parent / "appeal-draft.md"


def install_command():
    """Install /checkup as a personal Claude Code slash command pointing at this tool."""
    target = Path(os.getenv("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser() / "commands" / "checkup.md"
    text = COMMAND_TEMPLATE.read_text(encoding="utf-8")
    text = text.replace("{{TOOL_DIR}}", str(COMMAND_TEMPLATE.parent.parent)).replace("{{PYTHON}}", sys.executable)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"已安装 /checkup 到 {target}。在 Claude Code 里输入 /checkup 即可使用。")


def write_appeal():
    """Draft an honest appeal from a fresh local check. The file holds the account email, so keep it private."""
    result = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--local-only",
                             "--recent-projects", "--json"], capture_output=True, text=True, timeout=180, check=False)
    try:
        report = json.loads(result.stdout)
    except ValueError:
        raise ValueError("检测未能完成，无法生成申诉草稿。")
    claude_json = (Path(os.environ["CLAUDE_CONFIG_DIR"]) / ".claude.json" if os.getenv("CLAUDE_CONFIG_DIR")
                   else Path.home() / ".claude.json")
    account = object_or_empty(read_json(claude_json).get("oauthAccount"))
    email = account.get("emailAddress") or "【你的账号邮箱】"
    created = str(account.get("accountCreatedAt") or "")[:10] or "【账号注册日期】"
    billing = {"apple_subscription": "Apple App Store", "stripe_subscription": "网页订阅"}.get(
        account.get("billingType"), "【订阅渠道】")
    client, risk, stats = report["client"], report["observed_risk"], report["activity"]
    relay = report["local_scan"]["relay"]
    route = (f"发现非官方端点 {'、'.join(relay['hosts'])}" if relay["hosts"] else "未发现非官方端点，使用官方客户端登录")
    findings = [f"- {check['title']}：{check['detail']}" for check in risk["checks"] if check["state"] == "observed"]
    lines = [
        "# Claude 账号申诉草稿", "",
        f"> 生成于 {datetime.now().astimezone():%Y-%m-%d %H:%M %Z}。草稿含账号邮箱，仅供你本人整理材料，不要公开分享。",
        "> 所有【】内容请按实际情况填写。用途、所在地和经过必须如实，不要编造。", "",
        "## 一、提交前确认", "",
        *[f"- [ ] {step}" for step in PLAYBOOK[:2]],
        "- [ ] 没有注册新账号或借用他人账号继续使用", "",
        "## 二、提交渠道", "",
        f"- 官方说明：{APPEALS}",
        "- 申诉入口：通知邮件或账号页里的申诉链接；也可以通过 https://support.claude.com 联系支持", "",
        "## 三、账号信息", "",
        "| 项目 | 内容 |", "|---|---|",
        f"| 账号邮箱 | {email} |", f"| 订阅 | {client['plan']}（{billing}） |",
        f"| 注册日期 | {created} |", f"| Claude Code 版本 | {client['version'] or '未知'} |",
        "| 收到通知的日期与原文 | 【填写】 |", "",
        "## 四、本机自查摘要（核实后可选择附上）", "",
        f"- 本机安全分：{report['score'] if report['score'] is not None else '待核验'}",
        f"- 接入方式：{route}",
        f"- 近 7 日：提交 {sum(stats['prompts_by_day'].values())} 次，API 请求 {sum(stats['requests_by_day'].values())} 次，"
        f"单日最长活跃 {stats['peak_active_hours_per_day']} 小时",
        *(findings or ["- 本机检查未发现需处理的项目"]), "",
        "## 五、申诉信草稿（英文，提交前替换所有【】，删掉不属实的句子）", "",
        f"Subject: Request for account review – {email}", "",
        "Hello Anthropic team,", "",
        f"My Claude account ({email}, {client['plan']}) was 【suspended / disabled】 on 【date】. "
        "I believe this may have been a mistake and would like to request a review.", "",
        "I mainly use Claude Code for 【describe your actual work, e.g. developing my own software projects】. "
        "I access it through 【the official Claude Code CLI with my own login】 from 【your actual country or region】.", "",
        "【If you found and fixed problems, say so honestly, e.g. 'I have since stopped using a third-party API relay "
        "and now only use the official client.'】", "",
        "【Keep only if true:】 I am the only person who uses this account and I have not shared my credentials.", "",
        "I am happy to provide any additional information that would help the review.", "",
        "Thank you,", "【your name】", "",
    ]
    APPEAL_DRAFT.write_text("\n".join(lines), encoding="utf-8")
    if os.name != "nt":
        APPEAL_DRAFT.chmod(0o600)
    print(f"已生成申诉草稿：{APPEAL_DRAFT}")
    print("草稿含账号邮箱，请勿公开分享。提交前逐项核实，所有内容必须如实。")


COLLECTOR_COMMANDS = {"status": collector_status, "stop": collector_stop, "hook-config": hook_config,
                      "install-hook": install_hook, "install-command": install_command, "appeal": write_appeal}


def open_report(path):
    path = path.resolve()
    if on_wsl():
        try:
            if shutil.which("wslview"):
                subprocess.run(["wslview", str(path)], timeout=10, check=False)
                return
            windows_path = subprocess.run(["wslpath", "-w", str(path)], capture_output=True, text=True,
                                          timeout=5, check=False).stdout.strip()
            if windows_path:
                subprocess.run(["explorer.exe", windows_path], timeout=10, check=False)
                return
        except (OSError, subprocess.SubprocessError):
            pass
    if not webbrowser.open(path.as_uri()):
        print(f"请手动打开 {path}")


def offer_report(path):
    try:
        answer = input("\n按回车打开 HTML 报告，输入 q 后回车直接退出：")
    except (EOFError, KeyboardInterrupt):
        return
    if answer.strip().lower() != "q":
        open_report(path)


def main():
    argv = sys.argv[1:]
    if argv[:1] and argv[0] in COLLECTOR_COMMANDS:
        try:
            COLLECTOR_COMMANDS[argv[0]]()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            sys.exit(str(error) if isinstance(error, ValueError) else "采集任务操作失败。")
        return
    # No arguments: the full check that the double-click launchers used to spell out.
    full_check = not argv
    if full_check:
        argv = ["--local-only", "--recent-projects", "--auto-collect", "--html", str(DEFAULT_REPORT)]
    parser = argparse.ArgumentParser(
        description="CC 体检：Claude Code 账号风险本机自查（非官方）。不带参数运行即完整检测并生成 HTML 报告。",
        epilog="子命令：status 采集进度 · stop 停止采集 · install-hook 安装会话钩子 · "
               "install-command 安装 /checkup 斜杠命令 · appeal 生成申诉草稿 · hook-config 打印钩子配置")
    parser.add_argument("--version", action="version", version=f"cc-checkup {__version__}")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--project", type=Path, help="Claude Code 的项目目录，默认为当前目录")
    scope.add_argument("--local-only", action="store_true", help="只检查进程、用户和本机管理设置")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--diagnose", action="store_true", help="另行检查 CLI、认证和公开服务状态")
    modes.add_argument("--survey", action="store_true", help="询问账号、地区、渠道和使用情况")
    parser.add_argument("--evidence", type=Path, help="读取当前账号官方页面提示的纯文本文件")
    parser.add_argument("--html", type=Path, help="保存脱敏 HTML 报告")
    parser.add_argument("--recent-projects", action="store_true",
                        help="自动扫描最近 15 天会话用过的项目仓库（最多 10 个）")
    parser.add_argument("--auto-collect", action="store_true", help="查询当前出口，无有效 IP 样本时自动开启限时采集")
    parser.add_argument("--check-egress", action="store_true", help="向 IPinfo 查询当前出口国家，不启动采集")
    parser.add_argument("--system", action="store_true", help="汇总当前远程登录和监听线索")
    parser.add_argument("--ip-history", type=Path, help="指定出口 IP 采样日志")
    parser.add_argument("--offline", action="store_true", help="跳过公开服务状态和 CLI 认证探测")
    parser.add_argument("--json", action="store_true", help="输出 JSON 报告")
    args = parser.parse_args(argv)
    if args.auto_collect and (args.diagnose or args.ip_history):
        parser.error("--auto-collect 仅用于默认出口采样日志的账号风险自查")
    if args.diagnose and (args.html or args.system or args.check_egress):
        parser.error("--html 和 --system 用于账号风险自查")
    if args.diagnose and args.evidence:
        parser.error("--evidence 用于账号风险自查")
    if args.offline and not args.diagnose:
        parser.error("--offline 搭配 --diagnose 使用，默认风险自查本身只读本地")
    # A missing CLI is often a PATH issue (nvm, volta, custom prefix), so the config checks still run.
    cli = find_claude()

    project = None if args.local_only else (args.project or Path.cwd()).expanduser()
    if project is not None and not project.is_dir():
        parser.error("项目目录不存在或不可读")
    now = int(time.time())
    config = Path(os.getenv("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser()
    projects = [project] if project is not None else (
        recent_projects(config, now) if args.recent_projects else [])
    local = scan(projects, cli)
    if args.diagnose:
        report = environment_diagnostics(project, local, args.offline, cli)
        if args.json:
            print(json.dumps({"diagnostic": "environment", **report}, ensure_ascii=False, indent=2))
        else:
            print_environment(report)
        return
    signals = {}
    if args.evidence:
        try:
            with args.evidence.open(encoding="utf-8-sig") as evidence:
                text = evidence.read(65537)
            if len(text) > 65536:
                parser.error("提示文本过长，请仅粘贴当前账号的官方提示")
            signals = classify_notice(text)
        except (OSError, UnicodeError):
            parser.error("无法读取提示文本，请使用 UTF-8 文本文件")
    answers = questionnaire(local) if args.survey else {}
    report = assess({**answers, **signals}, signals)
    report["diagnostic"] = "account_risk"
    if args.evidence:
        report["notice_import"] = "matched" if signals else "unrecognized"
        if not args.json and not signals:
            print("输入中未识别到明确的账号处置提示。")
    report["local_scan"] = local
    history = args.ip_history or Path.home() / ".claude" / "ip-history.log"
    default_dir = Path.home() / ".claude"
    report["ip_history"] = analyze_ip_history(history.expanduser(), now)
    ip_report = report["ip_history"]
    if args.auto_collect or args.check_egress:
        report["current_egress"] = probe_egress(now)
    report["collector"] = collection_status()
    # Renew when nothing is collecting and the samples are not fresh enough to score, or are a day old.
    last = ip_report.get("last_sample")
    stale = ip_report["state"] != "observed" or last is None or now - last > 86400
    if args.auto_collect and report["collector"]["state"] in ("stopped", "expired", "not_loaded") and stale:
        try:
            collection_state = ensure_collection()
        except (OSError, ValueError, subprocess.SubprocessError):
            collection_state = "failed"
        report["collection"] = {"state": collection_state}
        report["collector"] = collection_status()
    report["activity"] = activity(config, now)
    report["snapshots"] = summarize(default_dir / SNAPSHOT_LOG, now)
    report["observed_risk"] = security_score(local, scan_credentials(config, projects),
                                            report["assessment"] == "已报告暂停或停用",
                                            report["activity"], report["snapshots"], report["ip_history"])
    for check in report["observed_risk"]["checks"]:
        if check["state"] == "unknown" and check["id"] in ("multi_egress", "account_switch"):
            needed = max(0, 3 - ip_report.get("days_observed_utc", 0)) if check["id"] == "multi_egress" else None
            check["collection"] = collection_note(report["collector"], ip_report, now, needed,
                                                  report["snapshots"].get("egress_basis"))
    report["client"] = client_info(cli, config, report["observed_risk"]["credentials"]["projects_scanned"])
    report["claude_detected"] = cli is not None
    if cli is None:
        report["recommendation"] = dict(RECOMMENDATION)
    report["hook_installed"] = hook_installed()
    report["playbook"] = list(PLAYBOOK)
    snap = report["snapshots"]
    ip = report["ip_history"]
    clues = []
    relevant_days = set(ip.get("days_with_multiple_countries", ())) & set(
        snap["days_with_multiple_accounts_and_concurrency"])
    if ip.get("state") == "observed" and relevant_days:
        date_list = "、".join(datetime.fromtimestamp(day * 86400, timezone.utc).strftime("%Y-%m-%d")
                            for day in sorted(relevant_days))
        clues.append(f"{date_list}（UTC）同日出现多出口地区、多个进程与多个账号标识。请核对网络和授权。")
    if snap["routes_seen"] > 1 or snap["domains_seen"] > 1 or snap["token_presence_states"] > 1:
        clues.append("接入渠道或 Token 存在状态出现变化。请核对实际使用的配置。")
    stats = report["activity"]
    if (stats["hourly_baseline_ratio"] or 0) >= 5:
        clues.append("提交时段峰值超过较早活跃时段均值的 5 倍，请核对是否来自预期任务。")
    if (stats["last_complete_day_usage_ratio"] or 0) >= 3:
        clues.append("最近完整日的缓存用量达到历史均值的 3 倍，请核对预期用量或账单。")
    report["combined_findings"] = clues
    if not args.survey and not signals:
        current = report["observed_risk"]
        report["account_checks"] = report["checks"]
        report["checks"] = current["checks"]
        report.update(score=current["score"], score_range=current["score_range"],
                      assessment="按可核验的本机风险计分",
                      coverage_percent=round(current["verified_checks"] / len(current["checks"]) * 100))
    if report["assessment"] != "已报告暂停或停用":
        egress_state = report.get("current_egress", {}).get("state")
        if egress_state in {"mainland_china", "unlisted"}:
            report["score_pending"] = "当前出口地区需核验"
        if "score_pending" in report:
            report["score"] = None
    if args.system:
        report["system"] = inspect_system()
    if args.html:
        try:
            write_html(args.html.expanduser(), report)
        except OSError:
            parser.error("无法保存 HTML，请检查目标目录与访问权限。")
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print_report(report, args.html.expanduser() if args.html else None)
        if full_check and sys.stdin.isatty():
            offer_report(args.html)


if __name__ == "__main__":
    main()

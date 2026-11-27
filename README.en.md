# cc-checkup

[中文](README.md) | English

A local risk self-check for Claude Code accounts: it looks for compliance and credential issues that can get an account restricted, then gives a 0–100 safety score with fixes for each finding.

**Unofficial tool, not affiliated with Anthropic.** It only checks risks you can remove by using Claude Code within the rules, and offers no way to evade risk controls. The score is a self-check reference; your account status is whatever Anthropic's official notices say.

> **Runs locally, nothing leaves your machine.** No data is uploaded. The only outbound request asks `ipinfo.io` for your egress IP. Python standard library only, no third-party dependencies.

## Usage

Requires Python 3.7+ and Git. Run from the tool directory:

```sh
python3 cc_checkup.py        # Windows: py cc_checkup.py
```

It scans recently used projects, manages background sampling, writes `report.html`, and opens it in your browser when you press Enter. On macOS and Windows you can also double-click `checkup.command` / `checkup.cmd`.

**Inside Claude Code**: run `python3 cc_checkup.py install-command`, then type `/checkup`. Claude runs the check and explains the results.

| Subcommand | Purpose |
|---|---|
| `status` | Show sampling progress |
| `stop` | Stop background sampling |
| `install-hook` | Install a session hook so sampling uses the same egress as Claude |
| `install-command` | Install the `/checkup` slash command |
| `appeal` | Draft an appeal if your account is restricted |

See `python3 cc_checkup.py --help` for all options. Reports and messages are in Chinese.

## Checks

| Check | Max deduction |
|---|---:|
| Third-party relay or shared credentials | 30 |
| Account switching | 15 |
| Multiple or rapidly changing egress locations | 15 |
| Automation intensity (long active hours, rapid prompts, headless) | 15 |
| Suspected hard-coded Claude key | 10 |
| Authentication or rate-limit errors | 10 |
| Credential file permissions | 5 |

Checks without enough data show as "pending" and deduct nothing. 90+ is safe, 70–89 needs attention, 40–69 is high risk, below 40 is critical. Egress and account checks rely on background sampling and need at least 3 days of data.

## If your account is restricted

1. Confirm in the official email or account page whether it is suspended or disabled.
2. Fix the items the report marks as needing action.
3. Appeal honestly through the [official channel](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals). The `appeal` subcommand drafts one (it contains your account email, so keep it private).
4. **Do not create a new account or use someone else's.** That breaks the terms of service and hurts your appeal.

## Background sampling

Each check starts a 7-day sampling job, and the next check renews it after it expires. It queries the egress IP at most every 5 minutes, and only while Claude Code is running. It uses a LaunchAgent on macOS, Task Scheduler on Windows, and crontab on Linux. None of them need admin rights or an open window.

Claude Code follows only proxy environment variables such as `https_proxy`, not system proxy settings. Run `install-hook` so sampling queries the egress through the same proxy as your Claude sessions; otherwise the results may not match.

## Privacy and data

| Network request | When |
|---|---|
| `GET ipinfo.io/json` (it only sees your egress IP) | Once per check; at most every 5 minutes while sampling |
| `GET status.claude.com` (no local data) | Only with `--diagnose` |

Data stays on your machine: `report.html` (no email or keys), `appeal-draft.md` (contains your email), and `ip-history.log` plus `cc-checkup-activity.*` under `~/.claude/` (accounts and machines are stored only as hashed IDs, file mode 600). `.gitignore` excludes the report and the appeal draft. To remove all data, run `stop` and delete these files.

## License

[MIT](LICENSE). Claude, Claude Code and Anthropic are trademarks of Anthropic PBC. This project is not affiliated with Anthropic, and the MIT license grants no trademark rights.

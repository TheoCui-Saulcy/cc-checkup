# CC 体检 · cc-checkup

中文 | [English](README.en.md)

Claude Code 账号风险本机自查：检查可能导致账号受限的合规与凭据问题，给出 0–100 安全分和整改建议。

**非官方工具，与 Anthropic 无关。** 只检查合规就能消除的风险，不提供任何规避风控的做法。分数是自查参考，账号状态以官方通知为准。

> **纯本地运行，数据不出本机。** 不上传任何数据，唯一的外部请求是向 `ipinfo.io` 查询出口 IP。只用 Python 标准库，无第三方依赖。

## 使用

需要 Python 3.7+ 和 Git。在工具目录运行：

```sh
python3 cc_checkup.py        # Windows：py cc_checkup.py
```

会扫描最近用过的项目、自动管理后台采集、生成 `report.html`，按回车即可在浏览器打开。macOS 和 Windows 也可以双击 `checkup.command` / `checkup.cmd`。

**在 Claude Code 里用**：运行 `python3 cc_checkup.py install-command`，之后输入 `/checkup`，由 Claude 运行检测并解读结果。

| 子命令 | 作用 |
|---|---|
| `status` | 查看采集进度 |
| `stop` | 停止后台采集 |
| `install-hook` | 安装会话钩子，让采集出口与 Claude 一致 |
| `install-command` | 安装 `/checkup` 斜杠命令 |
| `appeal` | 账号受限时生成申诉草稿 |

更多参数见 `python3 cc_checkup.py --help`。

## 检查项

| 检查项 | 最多扣分 |
|---|---:|
| 第三方中转或共享凭据 | 30 |
| 账号切换 | 15 |
| 多地或频繁切换出口 | 15 |
| 自动化强度（长时活跃、高频提交、headless） | 15 |
| 疑似硬编码的 Claude Key | 10 |
| 认证或限流异常 | 10 |
| 凭据文件权限 | 5 |

数据不足的项目显示"待核验"，不扣分。90 分以上为安全，70–89 注意，40–69 高风险，40 以下危险。出口和账号相关的检查依赖后台采集，至少需要覆盖 3 天。

## 账号受限后

1. 在官方邮件或账号页确认是暂停还是停用。
2. 先整改报告中"需处理"的项目。
3. 通过[官方渠道](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)如实申诉，`appeal` 子命令可生成草稿（含账号邮箱，请勿公开）。
4. **不要注册新号或借用他人账号**，这违反服务条款，也会影响申诉。

## 后台采集

检测时自动启动 7 天采集，到期后下次检测自动续期。只在 Claude Code 运行时每 5 分钟查询一次出口。macOS 用 LaunchAgent，Windows 用计划任务，Linux 用 crontab，都不需要管理员权限，也不用开着窗口。

Claude Code 只认 `https_proxy` 等环境变量，不读系统代理。建议运行 `install-hook`，让采集按 Claude 会话的代理查询出口，否则结果可能对不上。

## 隐私与数据

| 网络请求 | 时机 |
|---|---|
| `GET ipinfo.io/json`（对方只能看到你的出口 IP） | 检测时一次；采集期间每 5 分钟最多一次 |
| `GET status.claude.com`（不含本机信息） | 仅 `--diagnose` |

数据只保存在本机：`report.html`（不含邮箱和 Key）、`appeal-draft.md`（含邮箱），以及 `~/.claude/` 下的 `ip-history.log` 和 `cc-checkup-activity.*`（账号和机器只存散列标识，权限 600）。`.gitignore` 已排除报告和申诉草稿。运行 `stop` 后删除这些文件即可清除全部数据。

## 许可

[MIT](LICENSE)。Claude、Claude Code 和 Anthropic 是 Anthropic PBC 的商标；本项目与 Anthropic 无关，MIT 协议不涉及商标授权。

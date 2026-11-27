# CC 体检 · cc-checkup

Claude Code 账号风险本机自查。**非官方工具，与 Anthropic 无关。**

在本机检查可能导致 Claude Code 账号被限制的合规与凭据问题，给出 0–100 的安全分（越高越安全）和逐项整改建议。只检查你能自己核实、合规就能消除的风险，不提供任何规避风控的做法。安全分是自查规则分，不代表 Anthropic 的实际判定；账号是否受限以官方通知为准。

## 快速使用

需要 Python 3.7 或更高版本，扫描仓库需要本机 Git。保留整个目录，在终端里进入该目录运行：

| 平台 | 命令 | 也可以双击 |
|---|---|---|
| macOS | `python3 cc_checkup.py` | `checkup.command`（首次需右键 → 打开） |
| Windows | `py cc_checkup.py` | `checkup.cmd`（如被 SmartScreen 拦截，点"更多信息 → 仍要运行"） |
| Linux / WSL | `python3 cc_checkup.py` | — |

不带参数运行即完整检测：扫描最近 15 天会话用过的项目仓库，查询一次当前出口，自动启动或续期后台采集，生成 `report.html`，最后按回车用浏览器打开。双击文件只是这条命令的包装。从终端运行最准确，因为能读到你 shell 里的 PATH 和代理设置。

### 在 Claude Code 里使用

```sh
python3 cc_checkup.py install-command
```

之后在 Claude Code 会话里输入 `/checkup`，Claude 会运行检测并用自然语言解读结果，可以继续追问"这项为什么扣分""怎么改"。

### 子命令

| 命令 | 作用 |
|---|---|
| `status` | 采集进度：样本数、覆盖日期、预计何时可计分、出口依据 |
| `stop` | 停止后台采集，保留已有数据 |
| `install-hook` | 安装会话钩子，让采集出口与 Claude 一致（修改前自动备份 `settings.json`） |
| `install-command` | 安装 `/checkup` 斜杠命令到 `~/.claude/commands/` |
| `appeal` | 账号被暂停或停用时，生成如实的申诉草稿 `appeal-draft.md` |
| `hook-config` | 只打印钩子配置，便于手动合并 |

带参数时按参数执行，例如 `--project 路径` 只检查指定项目，`--json` 输出 JSON，`--html 路径` 指定报告位置，`--check-egress` 只查询出口不启动采集，`--evidence 文件` 导入官方账户提示文本。`python3 cc_checkup.py --help` 查看全部参数。

## 评分

满分 100，按下表累计扣分：

| 检查项 | 扣分规则 | 上限 |
|---|---|---:|
| 第三方中转或共享凭据 | 任一配置来源有非官方端点（官方指 api.anthropic.com 及 Bedrock / Vertex / Foundry 官方域名），且任一来源有认证凭据 | 30 |
| 疑似硬编码 Claude 凭据 | 仓库或 shell 配置中发现疑似真实的明文 Key | 10 |
| 凭据文件权限 | 凭据文件或含 Key 的本机配置向组或其他用户开放 | 5 |
| 账号切换 | 采集快照中出现多个账号标识或同主机切换 | 15 |
| 多地或频繁切换出口 | 同日多个国家 10，一小时内切换 ≥3 次 5 | 15 |
| 自动化强度 | 单日活跃 ≥20 小时 8，速率达基线 5 倍或 3 秒内连续提交 ≥20 条 4，headless 占比 >80% 3 | 15 |
| 认证或限流异常 | 认证或权限错误 5，单日限流 ≥5 次 5 | 10 |

- 数据不足的项目不扣分，显示为"待核验"，并计入分数区间的下限。出口样本不足时照常出分。
- 等级：90 分以上"安全"，70–89"注意"，40–69"高风险"，40 以下"危险"。
- 当前查询出口在中国大陆或不在官方政策清单内时，安全分显示待核验。地区清单随附在 `data/supported_countries.txt`，核对日期 2026-11-27，过期后会提示更新。[Anthropic 支持地区政策](https://www.anthropic.com/legal/supported-regions)
- 仓库检查范围：工作区、暂存区和当前分支最近 200 个提交，上限 10000 个文件、64 MiB；超过 1 MiB 的单文件视为二进制跳过。Key 需符合真实格式（前缀后约 95 个随机字符），测试用的假 Key 不计入。`~/.claude/settings.json` 等本机配置中的 Key 属于正规用法，只检查文件权限。

## 账号受限后

用 `--evidence` 导入官方通知原文（例如 "Your account has been disabled."）后，报告顶部会显示应对步骤：

1. 在官方邮件或账号页确认是暂停（Suspended）还是停用（Disabled），记下通知原文和日期。
2. 先整改报告中"需处理"的项目。
3. 通过官方渠道申诉，如实说明用途和经过。`python3 cc_checkup.py appeal` 可生成草稿，内容包括确认清单、申诉入口、账号信息、本机自查摘要和英文申诉信模板；所有需要你填写的地方用【】标出。草稿含账号邮箱，请勿公开分享。
4. **不要注册新账号或借用他人账号继续使用**，这违反服务条款，还会影响申诉结果。
5. 订阅扣费或退款问题，通过 support.claude.com 或原购买渠道处理。

[Anthropic 官方账号复核与申诉说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)

## 后台采集

检测时自动启动 7 天后台采集，到期或中断后下次检测会自动续期，不需要单独操作。每 5 分钟检查一次，只有当前用户有 Claude Code 进程在运行时才采样。

| 平台 | 后台方式 | 说明 |
|---|---|---|
| macOS | 当前用户的 LaunchAgent（`local.cc-checkup.ip-collector`） | 关闭终端后继续，睡眠时不采样 |
| Windows | 当前用户的计划任务（`cc-checkup-ip-collector`），用 `pythonw` 运行 | 不弹窗、不需要管理员；注销后暂停，重新登录继续 |
| Linux | 当前用户的 crontab（带 `# cc-checkup-ip-collector` 标记） | 没有 crontab 时可用 `python3 -B ip_collector.py run 7` 前台采集；WSL 需先 `sudo service cron start` |

- **IP 样本**保存到 `~/.claude/ip-history.log`（时间、出口 IP、国家、运营商），只请求 `https://ipinfo.io/json`。计分至少需要 5 条样本、覆盖 3 个 UTC 日期。
- **出口依据**：Claude Code 只认 `https_proxy` 等环境变量，不读系统代理。装了会话钩子后，每次 Claude 会话启动会记下它使用的代理（只记 host:port），后台采集按同一代理查询；Claude 没设代理时采集也直连。没装钩子时退回系统代理，`status` 和报告会提示"可能与 Claude 出口不同"。[Claude Code hooks](https://code.claude.com/docs/en/hooks)
- **活动快照**保存到 `~/.claude/cc-checkup-activity.jsonl`：时间、进程数、接入域名、Token 是否存在、出口依据。账号和机器用本机密钥（`cc-checkup-activity.key`）散列；机器标识取硬件 ID（macOS IOPlatformUUID、Linux machine-id、Windows MachineGuid），不随网络变化。原始邮箱、主机名、凭据、提示词和完整 URL 不落盘。
- **可选系统观察**：`python3 -B ip_collector.py start 7 --system` 额外汇总 `who`、最近 20 条 `last` 中的远程登录线索和 Claude/Node 非回环监听数量，报告不打印用户名、地址、端口或命令行。
- Windows 版按当前会话检测原生 Claude 进程；WSL 里安装的 Claude 请在该发行版内运行。Windows 的 NTFS 权限和系统观察显示待核验。
- 停止采集后保留已有数据，可按需删除上述文件。从旧名 claude-score 升级时，采集任务和数据文件会自动迁移。

## 本地活动统计

检测会从本机的 `history.jsonl`、近期会话日志、`stats-cache.json`、`daemon.log` 和 `daemon-auth-status.json` 提取统计，不回显对话、工具输入或错误原文。按 UTC 汇总近 7 个日期的提交数、请求事件、工具调用、活跃小时、入口类型，以及认证、权限、限流和过载线索。提交速率以较早 7 天的活跃小时作为基线，用量以最近完整日对比之前 7 天；样本不足时显示"基线不足"。

## 隐私

- 默认检测除查询出口的 `ipinfo.io` 外不访问任何网络，不上传任何数据；可选的 `--diagnose` 还会读取 status.claude.com 的公开状态。
- `report.html` 含本机真实统计，`appeal-draft.md` 含账号邮箱，分享前请确认。HTML 报告不含邮箱和姓名。

## 参考

- [Anthropic 支持地区政策](https://www.anthropic.com/legal/supported-regions)
- [Anthropic 官方账号复核和申诉](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)
- [Claude Code 监控字段](https://code.claude.com/docs/en/monitoring-usage)
- [Claude Code 网关配置](https://code.claude.com/docs/en/llm-gateway)
- [IPinfo 公共接口](https://support.ipinfo.io/hc/en-us/articles/30792479436562-What-Is-the-Difference-Between-Using-the-Authenticated-Free-Plan-and-the-Public-API-With-No-Account/)

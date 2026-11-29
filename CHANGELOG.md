# Changelog

## v0.1.0 - 2026-11-29

首个版本。

- 本机自查 Claude Code 账号风险，输出 0–100 安全分和整改建议，生成 `report.html`。
- 检查项：第三方中转或共享凭据、账号切换、出口变化、自动化强度、硬编码 Key、认证或限流异常、凭据文件权限。
- 后台出口采集（macOS LaunchAgent / Windows 计划任务 / Linux crontab），无需管理员权限。
- 子命令：`status`、`stop`、`install-hook`、`install-command`（`/checkup` 斜杠命令）、`appeal`。
- 未检测到 Claude Code 时继续完成其余检查。
- 中英文 README，MIT 许可。

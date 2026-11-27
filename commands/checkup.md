---
description: CC 体检：Claude Code 账号风险本机自查，运行检测并解读结果
argument-hint: "[可选：追问或说明，例如 \"账号被停用了\"]"
allowed-tools: Bash({{PYTHON}} -B {{TOOL_DIR}}/cc_checkup.py:*)
---

你在帮用户运行 CC 体检（cc-checkup），对 Claude Code 账号做风险自查。工具位于 `{{TOOL_DIR}}`，只做合规层面的本机检查。

用户补充：$ARGUMENTS

## 步骤

1. 运行检测，拿到 JSON（命令会顺带刷新 HTML 报告，并在需要时启动后台采集）：

   ```
   {{PYTHON}} -B {{TOOL_DIR}}/cc_checkup.py --local-only --recent-projects --auto-collect --html {{TOOL_DIR}}/report.html --json
   ```

2. 用用户的语言简要汇报，不要整段粘贴 JSON：
   - 先给结论：`score`（为 null 时说明 `score_pending`）、`score_range`，以及 `observed_risk.checks` 中 `state` 为 `observed` 的项目数。
   - 逐条说明 `observed` 项：`title`、`score_deduct`、`detail`，再给 `advice`；有 `command` 时原样给出命令。
   - `unknown` 项一句带过；有 `collection` 字段时转述其中的采集状态。
   - 最后告诉用户完整报告在 `{{TOOL_DIR}}/report.html`。

3. 如果 JSON 中 `hook_installed` 为 false：说明会话钩子能让后台采集按 Claude 会话自己的代理去查出口，没装时出口可能对不上。**先询问用户**，同意后才运行：

   ```
   {{PYTHON}} -B {{TOOL_DIR}}/cc_checkup.py install-hook
   ```

   它会在修改 `~/.claude/settings.json` 前自动备份原文件。

4. 如果 `assessment` 为“已报告暂停或停用”，或用户说账号被暂停、停用、封禁：按 JSON 里的 `playbook` 逐步说明下一步，并提议运行下面的命令生成申诉草稿。草稿里含账号邮箱，提醒用户不要公开分享：

   ```
   {{PYTHON}} -B {{TOOL_DIR}}/cc_checkup.py appeal
   ```

## 边界

- 只给合规建议：停用第三方中转和共享凭据、轮换泄露的 Key、收紧文件权限、降低自动化强度，以及走官方申诉渠道。
- 不提供任何规避风控的做法，包括伪装 IP 或地区、修改时区或语言、指纹浏览器、注册新号或使用他人账号。用户问起时说明这不在本工具范围内。
- 申诉内容必须如实，不替用户编造用途、所在地或经过。

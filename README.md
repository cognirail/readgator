# readGator

AI 编程工具读文件、跑命令时，把结果里的密钥换成占位符，模型只看到名字，看不到值：

```text
GH=mock_github_masked
```

磁盘上的文件不变，程序运行时读到的仍是真实值。支持 Claude Code、Codex、Antigravity CLI（`agy`）、Pi。没有运行时依赖，不联网，不写日志。

## 做什么

| 情况                                                 | 模型看到什么                                       |
| ---------------------------------------------------- | -------------------------------------------------- |
| 普通文件、命令输出、MCP 结果里有密钥                 | 只有密钥变成 `mock_<规则名>_masked`，其他内容不变  |
| 读 `.env`、`~/.aws/credentials`、`*.tfvars` 这类文件 | 每个值都变成 `mock_value_masked`，只留名字         |
| 内容太大没查完                                       | 整段变成 `mock_hidden_masked`                      |
| 遮盖程序启动不了                                     | 工具和命令都不执行，并说明原因                     |
| 模型要把占位符写进文件（会把真实值盖掉）             | 写入被拒绝，并说明原因；文件里本来就有占位符的不拦 |

`source .env`、`cp .env .env.bak`、`node --env-file=.env` 这类不打印内容的命令照常执行。

## 安装

要求 Node.js 24.22.2 以上；Claude Code 还要有 `/bin/zsh`（macOS 自带，Linux 要自己装）。克隆本仓即可，不用装依赖。下面的 `<本仓>` 换成绝对路径；配置文件里已有的内容保留，把这几段合并进去。改完要重开会话。

### Claude Code：`~/.claude/settings.json`

```json
{
  "env": { "CLAUDE_CODE_SHELL_PREFIX": "<本仓>/bin/claude-shell" },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Read|Grep|WebFetch|TaskOutput|LSP|Write|Edit|NotebookEdit|mcp__.*",
        "hooks": [
          { "type": "command", "command": "<本仓>/bin/hook claude before", "onFailure": "block" }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Read|Grep|WebFetch|TaskOutput|LSP|mcp__.*",
        "hooks": [{ "type": "command", "command": "<本仓>/bin/hook claude after" }]
      }
    ]
  }
}
```

Bash 与 `!` 命令走 `CLAUDE_CODE_SHELL_PREFIX`，边输出边遮，后台任务写进文件的内容也是遮过的；其他工具走 hook。执行前的那个 hook 做两件事：拦下写占位符的调用；遮盖程序启动不了时不让工具执行，这样就读不到原文。

### Codex：`~/.codex/hooks.json`

```json
{
  "hooks": {
    "PreToolUse": [{ "hooks": [{ "type": "command", "command": "<本仓>/bin/hook codex before" }] }],
    "PostToolUse": [{ "hooks": [{ "type": "command", "command": "<本仓>/bin/hook codex after" }] }]
  }
}
```

改完在 Codex 里用 `/hooks` 信任新的 hook，否则不会执行。

### Antigravity CLI：`~/.gemini/config/hooks.json`

```json
{
  "readgator": {
    "PreToolUse": [
      { "matcher": "", "hooks": [{ "type": "command", "command": "<本仓>/bin/hook agy before" }] }
    ],
    "PostToolUse": [
      { "matcher": "", "hooks": [{ "type": "command", "command": "<本仓>/bin/hook agy after" }] }
    ]
  }
}
```

### Pi：新建 `~/.pi/agent/extensions/readgator.ts`

```ts
export { default } from '<本仓>/src/pi.ts';
```

### 检查是否生效

让 agent 执行下面这条命令。输出是 `mock_github_masked` 就是生效了：

```sh
printf 'ghp''_%036d\n' 0
```

### 卸载

删掉上面加的内容，重开会话。先改配置再删本仓：Claude Code 的命令前缀指向不存在的文件时，所有 Bash 命令都会失败。

## 挡不住什么

它防的是 AI 无意中读到密钥，不防有意绕过。下面这些情况模型仍会看到原文：

- **没有格式的密码，命令里看不出来自哪个文件**：`source .env; echo $DB_PASSWORD`、`ls .env* | xargs cat`、`cat ~/.aws/*`、已经入库的 `*.tfvars` 出现在 `git diff` 或 `git show` 里、`rg --heading` 的结果。有格式的密钥（`ghp_`、`sk-` 等）在这些情况下照样遮。
- **没有行号的搜索结果，而那个文件在本机找不到**：历史版本里已删除的文件、远程机器或容器里的文件。这时只遮写成 `名字=值` 或 `路径:名字: 值` 的行。带行号（`-n`）的不受影响。
- **不经过工具结果的内容**：用 `@` 引用的文件、「文件被改动」的系统提醒、工具失败时的错误信息。
- **只读了私钥的中间一段**，没有带上开头那一行。
- **编码过的密钥**：base64、十六进制、逐字符拆开。
- **脚本把敏感文件打印到标准错误**：`bash -x .env`、`console.error` 等没有格式的密码会露出。
- **hook 超时或被系统杀掉**：没有实测过，按会露出原文对待。

Codex 与 Pi 只有模型看到的内容是遮过的：Codex 的界面与 `--json` 事件、Pi 运行中的命令输出（`tool_execution_update` 事件）仍是原文。

写占位符的拦截认得编辑工具、重定向、`tee`、`sed -i`，以及同一条命令里的 `mv`、`cp`；用脚本写文件（`python3 -c`、`node -e`），或分两条命令先写临时文件再 `mv`，拦不住。命令只有写到 `.env` 这类文件、或写到现在就含密钥、不超过 1MB 的文件时才拦，写新文件和普通文件不拦。

没有实测过的组合：Codex、Antigravity CLI、Pi 的 MCP 结果，Claude Code 的 Monitor。

## 代价

Claude Code 的每条 Bash 命令多约 75 毫秒；hook 与 MCP 的启动命令多约 8 毫秒。读 `.env` 这类文件的命令要等它结束才一次给出输出。

## 规则从哪来

检测规则在 [gator-rules](https://github.com/cognirail/gator-rules)，与 gitGator 共用：一部分自己维护，一部分取自 [betterleaks](https://github.com/betterleaks/betterleaks)（MIT，许可原文见 `src/gator-rules/LICENSE-betterleaks`）。`src/gator-rules/` 是原样复制的副本，不在这里改；更新时在 gator-rules 仓里跑：

```sh
scripts/copy-to.sh <本仓>/src/gator-rules
```

## 开发

```sh
pnpm install
pnpm check
```

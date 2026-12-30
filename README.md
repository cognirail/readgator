# readGator

AI 编程工具读文件、跑命令时，把结果里的密钥换成占位符，模型只看到名字，看不到值：

```text
GH=mock_github_masked
```

磁盘上的文件不变，程序运行时读到的仍是真实值。支持 Claude Code、Codex、Antigravity CLI（`agy`）、Pi。没有运行时依赖，不联网；读取日志默认关闭，开启后只存密文。

## 做什么

| 情况                                                          | 模型看到什么                                               |
| ------------------------------------------------------------- | ---------------------------------------------------------- |
| 普通文件、命令输出、MCP 结果里有密钥                          | 只有密钥变成 `mock_<规则名>_masked`，其他内容不变          |
| 读 `.env`、`~/.aws/credentials`、`*.tfvars` 这类文件          | 每个值都变成 `mock_value_masked`，只留名字                 |
| `git show`、`git diff` 的结果里有这类文件                     | 这些文件的行只留名字，其他文件的行不变                     |
| 名字含 password、secret、token、api key 等，值像随机串        | 只有值变成 `mock_value_masked`，不管来自哪个文件、是哪家的 |
| 内容是 Kubernetes Secret，不管用什么命令读的                  | 每个值都变成 `mock_value_masked`，只留名字                 |
| 写明了要打印 `*.secret.yaml`，或 `kubectl get secret -o yaml` | 不执行，并说明原因                                         |
| 内容太大没查完                                                | 整段变成 `mock_hidden_masked`                              |
| 遮盖程序启动不了                                              | 工具和命令都不执行，并说明原因                             |
| 模型要把占位符写进文件（会把真实值盖掉）                      | 写入被拒绝，并说明原因；文件里本来就有占位符的不拦         |

`source .env`、`cp .env .env.bak`、`node --env-file=.env` 这类不打印内容的命令照常执行；`*.secret.yaml` 也一样，`git add`、`grep -c`、`kubectl apply -f` 都不拦。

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
        "matcher": "Read|Grep|WebFetch|TaskOutput|LSP|Write|Edit|NotebookEdit|mcp__.*",
        "hooks": [{ "type": "command", "command": "<本仓>/bin/hook claude after" }]
      }
    ]
  }
}
```

Bash 与 `!` 命令走 `CLAUDE_CODE_SHELL_PREFIX`，边输出边遮，后台任务写进文件的内容也是遮过的；其他工具走 hook。执行前的那个 hook 做三件事：拦下写占位符的调用；拦下读 Kubernetes Secret 的调用；遮盖程序启动不了时不让工具执行，这样就读不到原文。执行后的 hook 也要管编辑工具：Claude Code 会把改前的整份文件存进本地会话记录。交互会话另在 `~/.claude/file-history/` 留一份改前备份，这份遮不了，密钥文件最好在自己的编辑器里改。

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

## 名字像密钥的值怎么判

值至少 16 个字符、有 8 种以上不同字符，并且字母数字混在一起的段加起来至少 12 个字符，才算随机串；变量、模板和网址不算。规则在 `src/named-secret.ts`。它只管遮盖，不在 gator-rules 里：gitGator 误拦一处就推不了代码。文件哈希这类值，名字里正好有 token、secret 时会被误遮。

名字和值要在同一行；例外有两种：Kubernetes 的 `- name: API_KEY` 加下一行 `value: …`；`apiKey =` 在行尾，带引号的值单独占下一行。随机串也会漏掉一小部分：16 位的约 6%，32 位以上几乎没有。没加引号、又带 `, ; & | ( ) { } < >` 的密码多半认不出，或只遮前半截；`setApiKey("…")`、`getenv("API_KEY", "…")` 这类写在函数参数里的也认不出。

`Bearer`、`Basic` 后面的随机串，前面叫什么名字都遮。数组写在一行里时，加了引号的每一项都遮。

下面这些写法也认不出：

- 单行的 `{"name": "DB_PASSWORD", "value": "…"}`，AWS 那种大写的 `"Name"`、`"Value"`。
- `config['apiKey'] = "…"`、`<password>…</password>`、表格。
- 数组分成几行写、项没加引号，或者前面某一项里带 `]`。
- 名字里没有上面那些词的：`DB_PASS`、`passphrase`、`SIGNING_KEY`、`encryptionKey`，以及 `postgres://用户:密码@主机` 里的密码。

## 挡不住什么

它防的是 AI 无意中读到密钥，不防有意绕过。下面这些情况模型仍会看到原文：

- **没有格式的密码，命令里看不出来自哪个文件**：`source .env; echo $DB_PASSWORD`、`ls .env* | xargs cat`、`cat "$DIR"/*`、`rg --heading` 的结果。有格式的密钥（`ghp_`、`sk-` 等），以及前面带着名字的随机串，在这些情况下照样遮；下面几条说的「露出」也都指短密码、单词拼的密码，或没带名字的值。
- **Kubernetes Secret 只截了一段**：命令里看不出文件，输出里值的前面又没有 `apiVersion: v1`、`kind: Secret` 或 `stringData:` 这几行之一。例如脚本只打印一个密码、`grep KEY "$f"`、`tail "$f"`。两个进程同时输出、别的内容插进了 Secret 中间也一样。
- **看不出是哪个文件的 diff**：文件名那几行被截掉（`git show | tail`、`git show | grep KEY`），或行首不是增减号（`--word-diff`、`--graph`、加了行号）。这时没有格式的密码会露出。
- **没有行号的搜索结果，而那个文件在本机找不到**：历史版本里已删除的文件、远程机器或容器里的文件。这时只遮写成 `名字=值` 或 `路径:名字: 值` 的行。带行号（`-n`）的不受影响。
- **不经过工具结果的内容**：用 `@` 引用的文件、「文件被改动」的系统提醒、工具失败时的错误信息。
- **只读了私钥的中间一段**，没有带上开头那一行。
- **编码过的密钥**：base64、十六进制、逐字符拆开。
- **脚本把敏感文件打印到标准错误**：`bash -x .env`、`console.error` 等没有格式的密码会露出。
- **hook 超时或被系统杀掉**：没有实测过，按会露出原文对待。

Codex 与 Pi 只有模型看到的内容是遮过的：Codex 的界面与 `--json` 事件、Pi 运行中的命令输出（`tool_execution_update` 事件）仍是原文。

写占位符的拦截认得编辑工具、重定向、`tee`、`sed -i`，以及同一条命令里的 `mv`、`cp`；用脚本写文件（`python3 -c`、`node -e`），或分两条命令先写临时文件再 `mv`，拦不住。命令只有写到 `.env` 这类文件、或写到现在就含密钥、不超过 1MB 的文件时才拦，写新文件和普通文件不拦。

没有实测过的组合：Codex、Antigravity CLI、Pi 的 MCP 结果，Claude Code 的 Monitor。

## 读取日志：看遮得准不准

要 Apple 芯片的 macOS。只跑一次就开启，四家 agent 共用：

```sh
bin/log-setup
```

之后每次读取记一条：时间、哪家 agent、读了什么、每种规则遮了几处，以及两种行：遮过的行（查误遮）、名字像密钥却没遮的行（查漏遮）。密钥的值不写进去，只写「16 位：小写+数字」。这两种行里的值另外写头尾各几个字符，如「40 位：小写+大写+数字+符号，ghp_…3zA5」，抽查时靠它判断是不是真密钥：头尾各最多 4 个字符，两头合计不超过四分之一，不到 8 位的不露；中间有空白或分隔符（= : , ; |）的不算单独一个值，也不露。遮过的值是拿遮之前的原文逐行对出来的，对不上的、整行只剩占位符的，那一行只有占位符。没遮的值要认全了才写头尾：没引号的要一直到行尾，有引号的要紧跟同一种引号；值后面还连着别的内容时只写几位和有哪些字符。命令和没有名字的长串从不露头尾。

```sh
bin/report      # 只出计数
bin/report 30   # 抽 30 条，逐条由你判对错，算出误遮和漏遮的比例；只能在终端里跑
```

- **加密**：每条单独加密，磁盘上只有公钥，所以 agent 写得进、读不出。私钥由本机安全芯片加密保管，`bin/report` 会请你按指纹或输登录密码；换一台机器解不开。别的程序请你「解开 readGator 的读取日志」时，点取消。
- **位置**：`~/.local/state/readgator/`，保留 30 天。判断结果 `verdicts.jsonl` 只有编号和对错，不加密。
- **关闭**：删掉那里的 `public.pem`。
- **记不全的**：漏遮只查名字像密钥的行，没有名字的查不到；不经过工具结果的内容、命令结束后后台进程再输出的内容，没有记录；日志写不成时不影响遮盖，那一次不记。日志防读，不防删。

## 代价

Claude Code 的每条 Bash 命令多约 75 毫秒；hook 与 MCP 的启动命令多约 8 毫秒；开了读取日志，hook 每次再多约 5 毫秒。读 `.env` 这类文件的命令要等它结束才一次给出输出。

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

// 执行前拒绝：把 Kubernetes Secret 的内容打印出来的调用。只认写明了的，其余靠输出时遮盖。
import { splitWords, unquote, unwrapEval } from './file-lookup.ts';
import { isSensitivePath } from './gator-rules/index.ts';
import { findPlaceholderWrite } from './placeholder-write.ts';
import { COMMAND_KEYS, PATH_KEYS, pickStrings, type ToolInput } from './tool-result.ts';

const REASON =
  '[readGator] 已拒绝：这会把 Kubernetes Secret 的内容读进对话。只看键名或自己打码也不行。' +
  '查改动用 git log --stat；程序要用里面的值，就在脚本里读取、不打印；要改内容，用不回显的脚本，或请用户来改。';

const READ_TOOL = /^(?:read|view)(?:_?file)?$/i;
const READERS = new Set(
  (
    'awk base64 bat cat cut diff egrep envsubst fgrep grep head jq less more nl od rg sed sort ' +
    'strings tac tail xxd yq'
  ).split(' '),
);
const SEARCHERS = /^(?:egrep|fgrep|grep|rg)$/;
/** 只出数量、有没有、文件名 */
const QUIET_SEARCH = /^--(?:count|count-matches|files-with-matches|files-without-match|quiet)$/;
/** 搜索词写在选项里，后面的都是文件 */
const PATTERN_OPTION = /^(?:-e|--regexp|-f|--file)/;
/** 这些命令带上这个选项就不打印内容 */
const QUIET_OPTIONS: Readonly<Record<string, RegExp>> = {
  diff: /^(?:-q|--brief)$/,
  sed: /^(?:-i|--in-place)/,
  sort: /^(?:-o|--output)/,
  yq: /^(?:-i|--inplace)/,
};
const GIT_PRINTERS = new Set(['blame', 'cat-file', 'diff', 'grep', 'log', 'show']);
const GIT_PATCH = /^(?:-p|-u|--patch)$/;
/** 只出文件名、行数或提交信息；-e、-t 是 cat-file 的 */
const GIT_SUMMARY =
  /^(?:-s|-e|-t|--(?:check|name-only|name-status|no-patch|numstat|quiet|shortstat|stat|summary)\b)/;
/** 管道接到这些命令就不会打印内容 */
const SINKS = /^(?:md5|md5sum|pbcopy|sha256sum|shasum|wc)$/;
const TO_FILE = /(?:(?<![\d&>])1?|&)>{1,2}\|?\s*(?!&)\S/;
const KUBECTL_CONTENT =
  /^(?:-o|--output)?=?(?:yaml|json|jsonpath|go-template|template|custom-columns)/;

function isSecretFile(word: string): boolean {
  return isSensitivePath(word) && /secrets?[^/]*\.ya?ml[^/]*$/i.test(word);
}

function isQuietSearch(words: readonly string[]): boolean {
  return words.some(
    (word) => QUIET_SEARCH.test(word) || (/^-[A-Za-z]+$/.test(word) && /[clq]/.test(word)),
  );
}

/** 搜索命令读的文件：去掉选项、-C 3 这类数字和搜索词 */
function findSearchedFiles(words: readonly string[]): string[] {
  const names = words.filter((word) => !/^(?:-.*|\d+)$/.test(word));
  return words.some((word) => PATTERN_OPTION.test(word)) ? names : names.slice(1);
}

function doesGitPrint(words: readonly string[]): boolean {
  const from = words.findIndex((word) => GIT_PRINTERS.has(word));
  const rest = words.slice(from + 1);
  if (words[from] === 'grep') {
    return findSearchedFiles(rest).some((word) => isSecretFile(word)) && !isQuietSearch(rest);
  }
  // 又要统计又要正文时，正文照样打印
  const hasPatch = rest.some((word) => GIT_PATCH.test(word));
  const isSummary = words[from] === 'log' || rest.some((word) => GIT_SUMMARY.test(word));
  return from !== -1 && rest.some((word) => isSecretFile(word)) && (hasPatch || !isSummary);
}

function doesKubectlPrint(words: readonly string[]): boolean {
  const from = words.indexOf('get');
  const rest = words.slice(from + 1);
  const isSecret = rest.some((word) =>
    /^(?:[\w.,]+,)?secrets?(?:\.v1\.?)?(?:[/,].*)?$/i.test(word),
  );
  const hasContent = rest.some(
    (word, index) =>
      (/^(?:-o|--output)/.test(word) && KUBECTL_CONTENT.test(word)) ||
      (/^(?:-o|--output)$/.test(rest[index - 1] ?? '') && KUBECTL_CONTENT.test(word)),
  );
  return from !== -1 && isSecret && hasContent;
}

function doesStagePrint(stage: string): boolean {
  const words = splitWords(stage).map((word) => unquote(word));
  const from = words.findIndex((word) => !/^(?:sudo|command|time|then|do|else|\w+=.*)$/.test(word));
  const [first = '', ...rest] = words.slice(Math.max(from, 0));
  const command = first.slice(first.lastIndexOf('/') + 1);
  if (command === 'kubectl') {
    return doesKubectlPrint(rest);
  }
  if (command === 'git') {
    return doesGitPrint(rest);
  }
  const isSearch = SEARCHERS.test(command);
  const files = isSearch ? findSearchedFiles(rest) : rest;
  const isQuiet = isSearch
    ? isQuietSearch(rest)
    : rest.some((word) => QUIET_OPTIONS[command]?.test(word) === true);
  return READERS.has(command) && !isQuiet && files.some((word) => isSecretFile(word));
}

function doesPipelinePrint(pipeline: string): boolean {
  const stages = pipeline.split(/\|&?/);
  const last = stages.at(-1) ?? '';
  const [sink = '', ...rest] = splitWords(last);
  const isSink =
    SINKS.test(sink) ||
    (SEARCHERS.test(sink) && isQuietSearch(rest)) ||
    (sink === 'kubectl' && rest.includes('apply'));
  return !TO_FILE.test(last) && !isSink && stages.some((stage) => doesStagePrint(stage));
}

/** heredoc 的正文是数据，不是命令 */
function dropHeredocs(command: string): string {
  let end: string | undefined;
  return command
    .split('\n')
    .filter((line) => {
      if (end !== undefined) {
        end = line.trim() === end ? undefined : end;
        return false;
      }
      end = /(?<!<)<<-?\s*["']?([A-Za-z_]\w*)/.exec(line)?.[1];
      return true;
    })
    .join('\n');
}

/** 引号里的空格与符号不是命令的分隔，换掉后每段引号正好是一个参数；里面有 $( ) 的照样会执行 */
function flattenQuoted(quoted: string): string {
  return quoted.startsWith('"') && /\$\(|`/.test(quoted)
    ? quoted.slice(1, -1)
    : quoted.slice(1, -1).replaceAll(/[\s"'`<>|&;(){}]/g, '_');
}

function doesCommandPrint(command: string): boolean {
  const plain = dropHeredocs(unwrapEval(command))
    .replaceAll(/'[^']*'|"[^"]*"/g, (quoted) => flattenQuoted(quoted))
    .replaceAll(/`([^`]*)`/g, '$($1)')
    // echo k=$( ) 会打印，不是赋值
    .replaceAll(/\b(?:echo|printf)\s[^\n;&|]*/g, (words) => words.replaceAll('=', ' '))
    // 存进变量的、整组写进文件的，不打印
    .replaceAll(/(?<=\w\+?=\(?)\$\([^()]*\)/g, '')
    .replaceAll(/[({][^(){}]*[)}](?=\s*[1&]?>{1,2}\|?\s*[^\s&])/g, '');
  return plain.split(/&&|\|\||[;\n(){}]|(?<![>&])&(?![>&\d])/).some((part) => {
    return doesPipelinePrint(part.trim());
  });
}

/** 该拒绝时返回原因 */
export function findSecretRead(toolName: string, input: ToolInput): string | undefined {
  const isRead =
    (READ_TOOL.test(toolName) &&
      pickStrings(input, PATH_KEYS).some((file) => isSecretFile(file))) ||
    pickStrings(input, COMMAND_KEYS).some((command) => doesCommandPrint(command));
  return isRead ? REASON : undefined;
}

/** 各家 agent 执行前共用的判断 */
export function findRefusal(toolName: string, input: ToolInput): string | undefined {
  return findPlaceholderWrite(toolName, input) ?? findSecretRead(toolName, input);
}

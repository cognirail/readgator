// 命令会不会把 .env 这类文件的内容打印出来。只看命令文本，是防误读，不防有意绕过。
import { isSensitivePath } from './gator-rules/index.ts';

/** 不打印文件内容的命令。不在表里的一律当作会打印 */
const QUIET_COMMANDS = new Set(
  '. [ basename chmod chown cp dirname echo export ln ls mkdir mv printf realpath rm rmdir source stat test touch wc'.split(
    ' ',
  ),
);
const QUIET_GIT_COMMANDS = new Set(
  'add branch check-ignore checkout commit fetch log ls-files mv pull push restore rm status switch'.split(
    ' ',
  ),
);
/** 第一个参数是搜索词，不是文件 */
const SEARCH_COMMANDS = new Set(['ack', 'ag', 'egrep', 'fgrep', 'grep', 'rg', 'ugrep']);
const READ_COMMANDS =
  /^(?:awk|base64|bat|cat|cut|diff|head|jq|less|more|nl|od|sed|sort|strings|tac|tail|xxd|yq)$/;

/** 包在真正命令外面的词 */
const WRAPPERS = /^(?:[\s"'!]+|(?:command|do|else|eval|exec|if|nohup|sudo|then|time|while)\s+)/;
/** 写进文件的重定向，和只把文件交给程序加载的参数：都不会打印内容 */
const NOT_PRINTED = /(?:>{1,2}\|?\s*|--env-file[= ]\s*)[^\s"']+/g;
const SEGMENT = /\$\(|[\n;|&`(){}]+/;
const WORD = /[^\s"'<>=]+/g;

function stripWrappers(segment: string): string {
  const stripped = segment.replace(WRAPPERS, '');
  return stripped === segment ? segment : stripWrappers(stripped);
}

function isSensitiveFile(word: string, isReading: boolean): boolean {
  // .env* 与 .env.* 都按 .env 算
  const path = word.replace(/\*$/, '').replace(/\.$/, '');
  // process.env 与 process.env.HOME 是代码；单独一个 secrets 可能只是普通单词，前面是 cat 这类命令才算文件
  return (
    isSensitivePath(path) &&
    !/(?:process|meta)\.env(?:\.[A-Z]\w*)?$/.test(path) &&
    (isReading || /\W/.test(path))
  );
}

function doesPrintContent(rawSegment: string): boolean {
  const segment = stripWrappers(rawSegment.replaceAll(NOT_PRINTED, ' '));
  const [first = '', ...rest] = segment.match(WORD) ?? [];
  const command = first.slice(first.lastIndexOf('/') + 1);
  if (
    QUIET_COMMANDS.has(command) ||
    (command === 'git' && QUIET_GIT_COMMANDS.has(rest[rest[0] === '-C' ? 2 : 0] ?? '')) ||
    (command === 'find' && !segment.includes('-exec'))
  ) {
    return false;
  }
  const isSearch = SEARCH_COMMANDS.has(command);
  const words = isSearch ? rest.filter((word) => !word.startsWith('-')).slice(1) : [first, ...rest];
  const isReading = isSearch || READ_COMMANDS.test(command);
  return words.some((word) => isSensitiveFile(word, isReading));
}

export function doesPrintSensitiveFile(command: string): boolean {
  return command.split(SEGMENT).some((segment) => doesPrintContent(segment));
}

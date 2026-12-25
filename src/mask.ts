// 遮盖一段文本，或遮盖工具结果里的每个字符串并保持结构不变。
import { stripVTControlCharacters } from 'node:util';

import {
  HIDDEN_RULE_ID,
  isSensitivePath,
  placeholderFor,
  redact,
  redactAssignments,
} from './gator-rules/index.ts';

/** 没查完或出错时代替整段内容 */
export const HIDDEN = placeholderFor(HIDDEN_RULE_ID);

/** 有行号的搜索结果分隔符：路径:行号:内容，或路径-行号-内容 */
const NUMBERED = /:\d+:|-\d+-/g;
/** 没有行号：路径:内容，或 grep -C 的上下文行 路径-内容 */
const UNNUMBERED = /[:-]/g;
const MAX_PATH = 300;

/** 有引号或括号、冒号后有空格（cat: .env）的都不是路径 */
const NOT_PATH = /["'`()<>,;=]|:\s/;

/** 搜索结果行首的路径。带空格的要有 /，否则「loaded .env: ok」这样的句子也算 */
function isPathLike(path: string): boolean {
  return (
    path === path.trimStart() &&
    !path.startsWith('-') &&
    !NOT_PATH.test(path) &&
    (!/\s/.test(path) || path.includes('/'))
  );
}

/** git grep 搜历史版本时，路径前面还有 HEAD:，所以每个冒号之后也试一次 */
function isSensitivePrefix(prefix: string): boolean {
  return prefix.split(':').some((_, index, parts) => {
    const path = parts.slice(index).join(':');
    return isPathLike(path) && isSensitivePath(path);
  });
}

/** 名字=值，或 名字: 值 */
function isAssignment(content: string): boolean {
  const body = content.trimStart().replace(/^export\s+/, '');
  return /^[\w.-]+\s*=/.test(body) || /^["']?[\w-]+["']?\s*:(?:\s|$)/.test(body);
}

/** 没有行号时，分隔符后面的部分像不像敏感文件里的一行 */
function isContent(prefix: string, separator: string, content: string): boolean {
  // 文件名里本来就常有 -：credentials-provider.ts
  return separator === '-'
    ? isAssignment(content)
    : // 只有一个文件名、后面又是空格的，更像「credentials: include」这样的普通内容
      !(/^\w+$/.test(prefix) && /^\s/.test(content));
}

/** 内容从哪里开始；不是来自 .env 这类文件的搜索结果就返回 undefined */
function findHitContent(line: string): number | undefined {
  const head = line.slice(0, MAX_PATH);
  for (const pattern of [NUMBERED, UNNUMBERED]) {
    for (const { 0: separator, index } of head.matchAll(pattern)) {
      const prefix = head.slice(0, index);
      const from = index + separator.length;
      if (
        isSensitivePrefix(prefix) &&
        (pattern === NUMBERED || isContent(prefix, separator, line.slice(from)))
      ) {
        return from;
      }
    }
  }
  return undefined;
}

function maskSearchHit(line: string): string {
  // --color=always 会在路径与行号之间插颜色码
  const plain = line.includes('\u{1B}') ? stripVTControlCharacters(line) : line;
  const from = findHitContent(plain);
  return from === undefined ? line : plain.slice(0, from) + redactAssignments(plain.slice(from));
}

/** 搜索结果里来自 .env 这类文件的行，值全部遮住 */
export function maskSearchHits(text: string): string {
  return text
    .split('\n')
    .map((line) => maskSearchHit(line))
    .join('\n');
}

export function maskText(text: string, isSensitiveSource: boolean): string {
  if (isSensitiveSource) {
    return redactAssignments(text);
  }
  const result = redact(text);
  return result.complete ? maskSearchHits(result.text) : HIDDEN;
}

/** 描述结构的字段：改了会让 agent 认不出这个结果，从而退回原文 */
const STRUCTURE_KEYS = new Set(['type', 'mode', 'filePath', 'mimeType']);

/** 图片、音频与 PDF 的 base64。data、blob 是常见的字段名，旁边写明了类型才算 */
function isBinary(owner: object, key: string, value: string): boolean {
  const isDeclared = 'mimeType' in owner || 'media_type' in owner;
  return (
    (key === 'base64' || (isDeclared && (key === 'data' || key === 'blob'))) &&
    value.length > 200 &&
    /^[\w+/=-]+$/.test(value)
  );
}

/** 对每个字符串调用 mask，结构与其他类型的值不变 */
export function mapStrings(value: unknown, mask: (text: string) => string): unknown {
  if (typeof value === 'string') {
    return mask(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => mapStrings(item, mask));
  }
  if (typeof value !== 'object' || value === null) {
    return value;
  }
  return Object.fromEntries(
    Object.entries(value).map(([key, item]: [string, unknown]) => [
      key,
      typeof item === 'string' && (STRUCTURE_KEYS.has(key) || isBinary(value, key, item))
        ? item
        : mapStrings(item, mask),
    ]),
  );
}

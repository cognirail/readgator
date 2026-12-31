// 遮盖一段文本，或遮盖工具结果里的每个字符串并保持结构不变。
import nodePath from 'node:path';
import { stripVTControlCharacters } from 'node:util';

import { DiffReader } from './diff-reader.ts';
import type { FileLookup } from './file-lookup.ts';
import {
  HIDDEN_RULE_ID,
  isSensitivePath,
  placeholderFor,
  redact,
  redactAssignments,
} from './gator-rules/index.ts';
import { NamedSecretMask } from './named-secret.ts';
import { SecretDocumentMask } from './secret-document.ts';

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

/** 名字=值，或 export 名字=值 */
function isEquals(content: string): boolean {
  return /^\s*(?:export\s+)?[\w.-]+\s*=/.test(content);
}

/** 名字: 值。引号要成对："scan:secrets:history": "…" 从冒号切开后只剩右引号，不是文件里的一行 */
function isColon(content: string): boolean {
  return /^\s*(["']?)[\w-]+\1\s*:(?:\s|$)/.test(content);
}

interface Hit {
  readonly separator: string;
  readonly content: string;
  readonly toFile: FileLookup;
}

/** 没有行号时，看着像搜索结果、其实不是的 */
function isMessage(path: string, separator: string, content: string): boolean {
  if (separator === '-') {
    // 文件名还没完：.env-example has default PORT=3000。.env 里的行不是赋值就是注释
    return nodePath.basename(path).includes('.env') && /^\w/.test(content) && !isEquals(content);
  }
  return /^\w+$/.test(path)
    ? /^ \S/.test(content) // credentials: include
    : /^ [A-Z][a-z]+ [a-z]/.test(content); // secrets.json: Unexpected token
}

function isAssignment(path: string, separator: string, content: string): boolean {
  // 文件名里本来就常有 -，后面又常跟冒号：credential-helper: command not found
  const canBeColon =
    separator === ':' || nodePath.basename(path).includes('.') || /^\s/.test(content);
  return isEquals(content) || (canBeColon && isColon(content));
}

/** 有行号就够确定；没有行号时，这个文件要在磁盘上，找不到的只认写成赋值的行 */
function isHit(path: string, { separator, content, toFile }: Hit): boolean {
  if (!isSensitivePath(path)) {
    return false;
  }
  if (separator.length > 1) {
    return isPathLike(path);
  }
  return (
    !isMessage(path, separator, content) &&
    ((isPathLike(path) && isAssignment(path, separator, content)) || toFile(path) !== undefined)
  );
}

/** 内容从哪里开始；不是来自 .env 这类文件的搜索结果就返回 undefined */
function findHitContent(line: string, toFile: FileLookup): number | undefined {
  const head = line.slice(0, MAX_PATH);
  for (const pattern of [NUMBERED, UNNUMBERED]) {
    for (const { 0: separator, index } of head.matchAll(pattern)) {
      const from = index + separator.length;
      const hit = { separator, content: line.slice(from), toFile };
      // git grep 搜历史版本时，路径前面还有 HEAD:，所以每个冒号之后也试一次
      const parts = head.slice(0, index).split(':');
      if (parts.some((_, start) => isHit(parts.slice(start).join(':'), hit))) {
        return from;
      }
    }
  }
  return undefined;
}

/**
 * 搜索结果与 diff 里来自 .env 这类文件的行、内容是 Kubernetes Secret 的部分，值全部遮住；
 * 其他行只遮名字像密钥、值像随机串的。
 * 一份输出用同一个：diff 的文件名和内容、Secret 的各行可能分几次到。
 */
export class LinesMask {
  private readonly diff = new DiffReader();
  private readonly named = new NamedSecretMask();
  private readonly documents = new SecretDocumentMask();
  private readonly toFile: FileLookup;

  constructor(toFile: FileLookup) {
    this.toFile = toFile;
  }

  private maskLine(line: string): string {
    // --color=always 会在路径与行号之间插颜色码
    const plain = line.includes('\u{1B}') ? stripVTControlCharacters(line) : line;
    const from = this.diff.next(plain) ?? findHitContent(plain, this.toFile);
    if (from !== undefined) {
      return plain.slice(0, from) + redactAssignments(plain.slice(from));
    }
    const masked = this.named.next(plain);
    return masked === plain ? line : masked;
  }

  push(text: string): string {
    const lines = text.split('\n').map((line) => this.maskLine(line));
    return this.documents.push(lines.join('\n'));
  }

  /** 取走攒着还没放出的 */
  flush(): string {
    return this.documents.flush();
  }
}

export function maskText(text: string, isSensitiveSource: boolean, toFile: FileLookup): string {
  if (isSensitiveSource) {
    return redactAssignments(text);
  }
  const result = redact(text);
  if (!result.complete) {
    return HIDDEN;
  }
  const lines = new LinesMask(toFile);
  return lines.push(result.text) + lines.flush();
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

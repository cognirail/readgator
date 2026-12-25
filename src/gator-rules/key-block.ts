// 私钥块的范围：规则只认得开头那一行，遮盖要盖住正文。

import { OWN_PATTERNS } from './own-rules.ts';

const HEADER = new RegExp(OWN_PATTERNS['secret:private-key'].source, 'g');
const FOOTER = /-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/;
const LONG_BASE64 = /[A-Za-z0-9+/=]{20}/;
const BASE64_WORD = /^[A-Za-z0-9+/=]+$/;
const HEADER_FIELD = /\b(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID): /;

/** diff 的增删号，前面可能还有行号。+ 也是 base64 字符，多去掉一个不影响判断 */
const DIFF_MARK = /^[-+]/;
/** 行号、注释号、拼接字符串的加号：只有数字和标点，不算词 */
const NOT_A_WORD = /^[\d+/=;-]*$/;

/** 像私钥正文的一行：空行、有 20 位以上连续 base64、PEM / PGP 头字段，或去掉行号、注释号与引号后只剩一个 base64 词（末行） */
function isBodyLine(line: string): boolean {
  if (LONG_BASE64.test(line) || HEADER_FIELD.test(line)) {
    return true;
  }
  const words = line
    .split(/[\s"'`,\\|>:→#*]+/)
    .map((word) => word.replace(DIFF_MARK, ''))
    .filter((word) => !NOT_A_WORD.test(word));
  return words.length === 0 || (words.length === 1 && BASE64_WORD.test(words[0] ?? ''));
}

interface KeyBlock {
  readonly start: number;
  readonly end: number;
  /** 没见到结尾标记，后面的行还可能属于这个块 */
  readonly isOpen: boolean;
}

/**
 * headerEnd 是开头标记之后的位置。逐行往下走，到结尾标记（含）或第一行不像正文的行（不含）为止。
 * 写成一行的（JSON 里 \n 转义）在同一行里找结尾标记，找不到就到行尾。
 */
function findBlockEnd(text: string, headerEnd: number): Omit<KeyBlock, 'start'> {
  let lineStart = headerEnd;
  for (;;) {
    const newline = text.indexOf('\n', lineStart);
    const line = text.slice(lineStart, newline === -1 ? text.length : newline);
    const footer = FOOTER.exec(line);
    if (footer !== null) {
      return { end: lineStart + footer.index + footer[0].length, isOpen: false };
    }
    if (lineStart !== headerEnd && !isBodyLine(line)) {
      return { end: lineStart - 1, isOpen: false };
    }
    if (newline === -1) {
      return { end: text.length, isOpen: true };
    }
    lineStart = newline + 1;
  }
}

/** 从前往后找，块里面再出现的开头标记不另算：同一行塞几万个开头也只扫一遍 */
export function* findKeyBlocks(text: string): Generator<KeyBlock> {
  let from = 0;
  for (const match of text.matchAll(HEADER)) {
    if (match.index >= from) {
      const block = findBlockEnd(text, match.index + match[0].length);
      from = block.end;
      yield { start: match.index, ...block };
    }
  }
}

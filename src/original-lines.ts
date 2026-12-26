// 遮之前的原文按行排着，对着遮过的行找出每个占位符原来的值。只给读取日志用，不参与遮盖。
import { stripVTControlCharacters } from 'node:util';

import { findPlaceholders, HIDDEN_RULE_ID } from './gator-rules/index.ts';

/** 私钥块、跨行的值遮完会少几十行；遮过的一行在原文里最多往后找这么多行 */
const LOOKAHEAD = 100;
/** 遮盖最多攒 8MB 再放出；原文排到这么多还没对上，后面就不再对 */
const MAX_QUEUED = 16 * 1024 * 1024;
/** 每行另算这么多：很短的行，占内存的主要是字符串对象本身 */
const LINE_COST = 64;

/** 遮盖认出搜索结果时会去掉颜色码，两边都去掉再比 */
function toPlain(line: string): string {
  return line.includes('\u{1B}') ? stripVTControlCharacters(line) : line;
}

/**
 * original 是不是 pieces 中间夹着值拼成的；不是就返回 undefined，是就返回各个值，没有占位符时要整行相同。
 * 中间的文字从左找最靠前的、从右找最靠后的，两种切法相同才算数：值里也有这段文字时分不清从哪里切，
 * 这时是这一行、但值拿不到，返回空数组。
 */
function splitValues(original: string, pieces: readonly string[]): string[] | undefined {
  const first = pieces[0] ?? '';
  if (pieces.length === 1) {
    return original === first ? [] : undefined;
  }
  const middle = pieces.slice(1, -1);
  const end = original.length - (pieces.at(-1) ?? '').length;
  if (!original.startsWith(first) || !original.endsWith(pieces.at(-1) ?? '')) {
    return undefined;
  }
  const starts: number[] = [];
  let from = first.length;
  for (const piece of middle) {
    // 值不能是空的
    const at = original.indexOf(piece, from + 1);
    if (at === -1) {
      return undefined;
    }
    starts.push(at);
    from = at + piece.length;
  }
  if (from >= end) {
    return undefined;
  }
  let until = end;
  for (let index = middle.length - 1; index >= 0; index--) {
    const length = middle[index]?.length ?? 0;
    if (original.lastIndexOf(middle[index] ?? '', until - 1 - length) !== starts[index]) {
      return [];
    }
    until = starts[index] ?? 0;
  }
  const values: string[] = [];
  let cursor = first.length;
  for (const [index, at] of starts.entries()) {
    values.push(original.slice(cursor, at));
    cursor = at + (middle[index]?.length ?? 0);
  }
  return [...values, original.slice(cursor, end)];
}

/** 一份输出用同一个：原文先到，遮过的行后到，顺序相同 */
export class OriginalLines {
  private lines: string[] = [];
  /** lines 里下一条还没对上的 */
  private from = 0;
  /** 最后一个换行之后、还没写完的一行 */
  private open = '';
  private queued = 0;
  private isOff = false;

  private stop(): void {
    this.lines = [];
    this.from = 0;
    this.open = '';
    this.isOff = true;
  }

  private skipTo(index: number): void {
    for (const line of this.lines.slice(this.from, index)) {
      this.queued -= line.length + LINE_COST;
    }
    this.from = index;
  }

  push(text: string): void {
    if (this.isOff) {
      return;
    }
    const [first = '', ...rest] = text.split('\n');
    const parts = [this.open + first, ...rest];
    this.open = parts.pop() ?? '';
    // 对上的行占到一半再清掉：每次都清，排着很多行时就是每来一块搬一遍
    if (this.from > 0 && this.from * 2 >= this.lines.length) {
      this.lines = this.lines.slice(this.from);
      this.from = 0;
    }
    for (const part of parts) {
      const line = toPlain(part);
      // 空行两边都不看
      if (line.trim() !== '') {
        this.lines.push(line);
        this.queued += line.length + LINE_COST;
      }
    }
    if (this.queued + this.open.length > MAX_QUEUED) {
      this.stop();
    }
  }

  /**
   * 遮过的一行里每个占位符原来的值，按先后；原文里对不上就是 undefined。
   * 没有占位符的行也要拿来对：原文跟着往前走，后面的行才对得准。
   */
  take(masked: string): string[] | undefined {
    const line = toPlain(masked);
    const found = findPlaceholders(line);
    // 整段隐藏之后不会再有输出，也没有哪一行和它对应
    if (found.some(({ ruleId }) => ruleId === HIDDEN_RULE_ID)) {
      this.stop();
    }
    if (this.isOff || line.trim() === '') {
      return undefined;
    }
    const pieces = [
      ...found.map(({ start }, index) => line.slice(found[index - 1]?.end ?? 0, start)),
      line.slice(found.at(-1)?.end ?? 0),
    ];
    // 整行只剩占位符：原文哪一行都对得上，认不出是不是它。往前走一行，不给值
    if (pieces.every((piece) => piece.trim() === '')) {
      this.skipTo(Math.min(this.from + 1, this.lines.length));
      return undefined;
    }
    const end = Math.min(this.lines.length, this.from + LOOKAHEAD);
    for (let index = this.from; index < end; index++) {
      const values = splitValues(this.lines[index] ?? '', pieces);
      if (values !== undefined) {
        this.skipTo(index + 1);
        return values.length === found.length ? values : undefined;
      }
    }
    const last = end === this.lines.length ? splitValues(toPlain(this.open), pieces) : undefined;
    if (last !== undefined) {
      this.skipTo(end);
      this.open = '';
    }
    return last?.length === found.length ? last : undefined;
  }
}

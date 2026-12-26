// 遮之前的原文按行排着，对着遮过的行找出每个占位符原来的值。只给读取日志用，不参与遮盖。
import { stripVTControlCharacters } from 'node:util';

import { findPlaceholders, HIDDEN_RULE_ID } from './gator-rules/index.ts';

/** 私钥块、跨行的值遮完会少几十行；遮过的一行在原文里最多往后找这么多行 */
const LOOKAHEAD = 100;
/** 遮盖最多攒 8MB 再放出；原文排到这么多还没对上，后面就不再对 */
const MAX_QUEUED = 16 * 1024 * 1024;

/** 遮盖认出搜索结果时会去掉颜色码，两边都去掉再比 */
function toPlain(line: string): string {
  return line.includes('\u{1B}') ? stripVTControlCharacters(line) : line;
}

/** original 是不是 pieces 中间夹着值拼成的；是就返回各个值，没有占位符时要整行相同 */
function splitValues(original: string, pieces: readonly string[]): string[] | undefined {
  const [first = '', ...rest] = pieces;
  if (!original.startsWith(first)) {
    return undefined;
  }
  if (rest.length === 0) {
    return original === first ? [] : undefined;
  }
  const values: string[] = [];
  let from = first.length;
  for (const [index, piece] of rest.entries()) {
    const isLast = index === rest.length - 1;
    const tail = original.endsWith(piece) ? original.length - piece.length : -1;
    const at = isLast ? tail : original.indexOf(piece, from + 1);
    // 值不能是空的
    if (at <= from) {
      return undefined;
    }
    values.push(original.slice(from, at));
    from = at + piece.length;
  }
  return values;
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

  private skipTo(index: number): void {
    for (const line of this.lines.slice(this.from, index)) {
      this.queued -= line.length;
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
    // 空行两边都不看
    const added = parts.map((line) => toPlain(line)).filter((line) => line.trim() !== '');
    this.lines = [...this.lines.slice(this.from), ...added];
    this.from = 0;
    for (const line of added) {
      this.queued += line.length;
    }
    if (this.queued + this.open.length > MAX_QUEUED) {
      this.lines = [];
      this.open = '';
      this.isOff = true;
    }
  }

  /**
   * 遮过的一行里每个占位符原来的值，按先后；原文里对不上就是 undefined。
   * 没有占位符的行也要拿来对：原文跟着往前走，后面的行才对得准。
   */
  take(masked: string): string[] | undefined {
    const line = toPlain(masked);
    const found = findPlaceholders(line);
    // 整段隐藏的没有对应的那一行
    const isHidden = found.some(({ ruleId }) => ruleId === HIDDEN_RULE_ID);
    if (isHidden || this.isOff || line.trim() === '') {
      return undefined;
    }
    const pieces = [
      ...found.map(({ start }, index) => line.slice(found[index - 1]?.end ?? 0, start)),
      line.slice(found.at(-1)?.end ?? 0),
    ];
    const end = Math.min(this.lines.length, this.from + LOOKAHEAD);
    for (let index = this.from; index < end; index++) {
      const values = splitValues(this.lines[index] ?? '', pieces);
      if (values !== undefined) {
        this.skipTo(index + 1);
        return values;
      }
    }
    const last = end === this.lines.length ? splitValues(toPlain(this.open), pieces) : undefined;
    if (last !== undefined) {
      this.skipTo(end);
      this.open = '';
    }
    return last;
  }
}

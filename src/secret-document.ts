// 从内容认出 Kubernetes Secret，值全部遮住。文件名在变量里、由脚本打印、或来自 kubectl 时，命令里看不出读了什么。
import { stripVTControlCharacters } from 'node:util';

import { redactAssignments } from './gator-rules/index.ts';

/** Read、cat -n、grep -n 加的行号 */
const LINE_NUMBER = /^\s*\d+ *[\t:→|-]/;
/** 搜索结果行首的文件名，后面可能有行号 */
const FILE_NAME = /^\S+\.(?:ya?ml|json)[:-](?:\d+[:-])?/;
/** diff 的增减号；--- 是分隔线或文件头 */
const DIFF_SIGN = /^(?:\+|-(?!\s|--(?!-)))/;
/** @@ -5,4 +5,4 @@ stringData: 后面是这一段所在的字段 */
const HUNK = /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@ ?/;

/** 只有 diff 会有的行首 */
const DIFF_LINE = /^(?:\+|-[^\s-]|@@ -\d)/;

const API_VERSION = /^["']?apiVersion["']?\s*:/;
/** Secret 的 apiVersion 一定是 v1；别的不用攒 */
const CORE_VERSION = /^["']?apiVersion["']?\s*:\s*["']?v1["']?\s*(?:,|#.*)?$/;
const KIND = /^["']?kind["']?\s*:\s*["']?([A-Za-z]\w*)["']?\s*(?:,|#.*)?$/;
/** 只有 Secret 有这个字段 */
const STRING_DATA = /^(?:["']?stringData["']?\s*:\s*(?:#.*)?|"stringData"\s*:\s*\{)$/;
const DATA = /^["']?data["']?\s*:/;
const ANY_DATA = /^["']?(?:data|stringData)["']?\s*:/;
/** 开头被截掉的 Secret 从这里开始。只认单独一行的，事件流的 data: {…} 不算 */
const BARE_DATA = /^(?:data:|"data"\s*:\s*\{)$/;
/** kubectl 的列表：每一项各是一份文档 */
const ITEMS = /^["']?items["']?\s*:/;
/** 顶层还属于这份文档的行：名字、右括号、注释 */
const TOP_LEVEL = /^(?:["']?[\w./-]+["']?\s*:|[}\]#])/;
/** 写成一行的 JSON，引号可能是转义过的 */
const INLINE_KIND = /["']kind\\?["']\s*:\s*\\?["']Secret\\?["']/;
const INLINE_DATA = /["'](?:data|stringData)\\?["']\s*:/;

/** Secret 与 ConfigMap 都不超过 1MB；攒到这么多还没结束，就不是它们 */
const MAX_HELD = 2 * 1024 * 1024;

interface Line {
  /** 去掉行号、增减号、列表号之后，内容从第几列开始 */
  readonly column: number;
  readonly body: string;
  readonly isHunk: boolean;
  /** 前面有列表号 */
  readonly isItem: boolean;
}

function parseLine(raw: string, isPrefixed: boolean, isDiff: boolean): Line {
  const plain = stripVTControlCharacters(raw);
  const text = (isPrefixed ? plain.replace(FILE_NAME, '').replace(LINE_NUMBER, '') : plain)
    .trimEnd()
    // 增减号占一列，和没改的行对齐
    .replace(HUNK, ' ')
    .replace(DIFF_SIGN, ' ');
  const column = /^\s*(?:-\s+)*/.exec(text)?.[0].length ?? 0;
  return {
    column,
    body: text.slice(column),
    isHunk: HUNK.test(plain),
    isItem: text.slice(isDiff ? 1 : 0, column).includes('-'),
  };
}

/** 一份正在攒的文档。kubectl 按字母序输出，data 在 kind 前面，看到 kind 才知道前面的要不要遮 */
interface Held {
  readonly column: number;
  readonly isPrefixed: boolean;
  lines: string[];
  size: number;
  isStarted: boolean;
  hasVersion: boolean;
  hasKind: boolean;
  hasData: boolean;
  isSecret: boolean;
  /** 是 diff：行首的 - 是删除号，不是列表号 */
  isDiff: boolean;
  /** 确定不是 Secret */
  isOther: boolean;
}

function isPrefixedLine(raw: string): boolean {
  const plain = stripVTControlCharacters(raw);
  return LINE_NUMBER.test(plain) || FILE_NAME.test(plain);
}

function maskInline(line: string): string {
  return INLINE_KIND.test(line) && INLINE_DATA.test(line) ? redactAssignments(line) : line;
}

function startHeld(raw: string, isDiff: boolean): Held | undefined {
  const isPrefixed = isPrefixedLine(raw);
  const { column, body } = parseLine(raw, isPrefixed, isDiff);
  const isStart =
    CORE_VERSION.test(body) ||
    BARE_DATA.test(body) ||
    STRING_DATA.test(body) ||
    KIND.exec(body)?.[1] === 'Secret';
  return isStart
    ? {
        column,
        isPrefixed,
        lines: [],
        size: 0,
        isStarted: false,
        hasVersion: false,
        hasKind: false,
        hasData: false,
        isSecret: false,
        isDiff,
        isOther: false,
      }
    : undefined;
}

/** 文档到这一行之前就结束了：缩进比顶层浅，顶层却不是名字，或同一个字段又出现一次 */
function isOutside(held: Held, { column, body, isHunk, isItem }: Line): boolean {
  // 同一个文件的下一段，段头可能又是 data:
  if (isHunk && held.hasVersion && (held.isSecret || held.hasData)) {
    return false;
  }
  if (body === '' || column > held.column) {
    return false;
  }
  return (
    column < held.column ||
    !TOP_LEVEL.test(body) ||
    (held.hasVersion && API_VERSION.test(body)) ||
    (isItem && !held.isSecret && held.isStarted) ||
    // diff 里改 kind 会出现两行
    (held.hasKind && !held.isDiff && KIND.test(body)) ||
    (held.hasData && !held.isSecret && DATA.test(body))
  );
}

function addLine(held: Held, raw: string, { column, body, isHunk }: Line): void {
  held.lines.push(raw);
  held.isStarted = true;
  held.size += raw.length;
  // 两段之间省掉了几行，data: 可能就在里面
  held.hasData ||= isHunk && held.isSecret;
  if (column !== held.column) {
    return;
  }
  const kind = KIND.exec(body)?.[1];
  const isStringData = STRING_DATA.test(body);
  held.hasVersion ||= API_VERSION.test(body);
  held.hasData ||= ANY_DATA.test(body);
  held.hasKind ||= kind !== undefined;
  held.isSecret ||= isStringData || kind === 'Secret';
  held.isOther = !held.isSecret && (kind !== undefined || ITEMS.test(body));
}

/** 只引用 Secret 名字的没有 data，不遮。没等到 kind 就断了的，有 apiVersion: v1 和 data 就当是 */
function shouldMask({ isSecret, hasData, hasVersion }: Held, isCut: boolean): boolean {
  return hasData && (isSecret || (isCut && hasVersion));
}

/**
 * 行首的增减号换成等宽的空白再遮，否则认不出后面的名字、也分不清哪几行是同一个值。
 * 段头单独遮：它后面不一定紧接着下一行。
 */
function redactLines(text: string, isDiff: boolean): string {
  return text
    .split(/^(@@ -\d.*\n)/m)
    .map((part) => {
      const head = HUNK.exec(part)?.[0] ?? '';
      const body = part.slice(head.length).replaceAll(/^\+/gm, '\f');
      const plain = isDiff ? body.replaceAll(/^-/gm, '\v') : body;
      return head + redactAssignments(plain).replaceAll(/^\f/gm, '+').replaceAll(/^\v/gm, '-');
    })
    .join('');
}

/** 放出攒着的，还记得在哪份文档里：后面的行接着遮 */
function emit(held: Held, isCut: boolean): string {
  const { lines } = held;
  held.lines = [];
  held.size = 0;
  return shouldMask(held, isCut)
    ? redactLines(lines.join(''), held.isDiff)
    : lines.map((line) => maskInline(line)).join('');
}

/** 一份输出用同一个：文档可能分几次到，每次都是整行 */
export class SecretDocumentMask {
  private held: Held | undefined;
  private isDiff = false;
  /** 上一行是别的 kind 时，它在第几列：kind 写在 apiVersion 前面 */
  private otherColumn: number | undefined;

  private start(raw: string): Held | undefined {
    const held = startHeld(raw, this.isDiff);
    const { column, body, isItem } = parseLine(raw, isPrefixedLine(raw), this.isDiff);
    const isOther = column === this.otherColumn && !isItem && CORE_VERSION.test(body);
    this.otherColumn = held === undefined && KIND.test(body) ? column : undefined;
    return isOther ? undefined : held;
  }

  /** 这份文档结束。不是 Secret 的，除第一行外放回去重看：里面可能有，例如列表的各项 */
  private close(held: Held, pending: string[], isCut: boolean): string {
    this.held = undefined;
    if (!shouldMask(held, isCut)) {
      while (held.lines.length > 1) {
        pending.push(held.lines.pop() ?? '');
      }
    }
    return emit(held, isCut);
  }

  /** pending 里最后一个是下一行 */
  private run(pending: string[]): string {
    const output: string[] = [];
    for (let raw = pending.pop(); raw !== undefined; raw = pending.pop()) {
      this.isDiff ||= DIFF_LINE.test(raw);
      const held = this.held ?? this.start(raw);
      if (held === undefined) {
        output.push(maskInline(raw));
        continue;
      }
      this.held = held;
      held.isDiff = this.isDiff;
      const line = parseLine(raw, held.isPrefixed, held.isDiff);
      if (isOutside(held, line)) {
        pending.push(raw);
        // 右括号说明 JSON 写完了，没有 kind 就不是 Secret
        output.push(this.close(held, pending, !/^[}\]]/.test(line.body)));
        continue;
      }
      addLine(held, raw, line);
      if (held.isOther || (held.size > MAX_HELD && !held.isSecret)) {
        output.push(this.close(held, pending, false));
      } else if (held.size > MAX_HELD) {
        output.push(emit(held, false));
      }
    }
    return output.join('');
  }

  push(text: string): string {
    return this.run(text.split(/(?<=\n)/).toReversed());
  }

  /** 取走攒着的。之后还有输出时接着用 */
  flush(): string {
    const output: string[] = [];
    while (this.held !== undefined && this.held.lines.length > 0) {
      const { held } = this;
      if (held.isSecret || shouldMask(held, true)) {
        output.push(emit(held, true));
      } else {
        const pending: string[] = [];
        output.push(this.close(held, pending, true), this.run(pending));
        // 只看到 apiVersion: v1 的接着记：后面到的可能是 data
        this.held ??= held.hasVersion ? held : undefined;
      }
    }
    return output.join('');
  }
}

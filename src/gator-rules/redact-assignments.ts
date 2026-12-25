// 敏感文件（.env、credentials 等）专用：每个值都遮，不管像不像密钥。
// 不按格式逐种解析，只留下能确定是名字的部分；拿不准的整行遮，宁可多遮。
import { placeholderFor, VALUE_RULE_ID } from './placeholder.ts';

const PLACEHOLDER = placeholderFor(VALUE_RULE_ID);

/** 只有标点或空白 */
const PUNCTUATION = /^[\s{}[\](),;]*$/;
/** INI / TOML 的 [节名]。缩进的、带引号的、数字开头的不算：那可能是数组里的值 */
const SECTION = /^\[{1,2}[A-Za-z][\w .:-]*\]{1,2}\s*$/;
/** Read、cat -n、grep -n 加的行号。限 4 位：再长的数字可能是令牌的一部分（123456789:AA…） */
const LINE_NUMBER = /^\s*\d{1,4} *[\t:→|]/;
/** 缩进、注释号、列表号、export，每样都可以没有 */
const LEAD = /^(\s*)(?:[#;/]+(\s*))?(-\s+)?(?:(?:export|set)\s+)?/;
const COMMENT = /^\s*[#;/]/;
/** 名字后面是等号，或后面跟着空白的冒号 */
const NAME = /^[A-Za-z_][\w.-]{0,99}\s*(?:=|:(?=\s|$))\s*/;
/** 带引号的名字（JSON），冒号后可以直接接值 */
const QUOTED_NAME = /^(["'])[A-Za-z_][\w.-]{0,99}\1\s*[:=]\s*/;
const OPENING_QUOTE = /^(?:"""|'''|["'`])/;
/** base64 末行的结尾：补位的等号，后面可以跟逗号、分号或右括号 */
const BASE64_TAIL = /^[=\s)\]},;]*$/;
/** .netrc 允许值写在下一行，也不要求缩进 */
const NETRC_WORD = /(?:^|\s)(?:machine|login|password|account)\s*$/;

/**
 * 值还没完：到这个引号为止的行、下一行（行尾是反斜杠）、或缩进比它深的行，都还是值。
 * child 是 YAML 里冒号后面空着的：缩进更深的「名字: 值」是下一层，其余的是写到下一行的值。
 */
type OpenValue =
  | { readonly kind: 'quote'; readonly quote: string }
  | { readonly kind: 'next-line' | 'deeper' | 'child'; readonly indent: number };

interface MaskedLine {
  readonly text: string;
  readonly open?: OpenValue | undefined;
}

/** 反斜杠转义的引号不算闭合。.env 的单引号里反斜杠不转义，会多遮几行，不会少遮 */
function hasClosingQuote(text: string, quote: string): boolean {
  for (let index = 0; index < text.length; index++) {
    if (text[index] === '\\') {
      index++;
    } else if (text.startsWith(quote, index)) {
      return true;
    }
  }
  return false;
}

/** 大小写混着、又以 = 结尾：多半是一段 base64 的末行，不是变量名 */
function isLikelyBase64(name: string): boolean {
  return /[a-z]/.test(name) && /[A-Z]/.test(name);
}

function openValueOf(value: string, indent: number): OpenValue {
  const quote = OPENING_QUOTE.exec(value)?.[0];
  if (quote !== undefined && !hasClosingQuote(value.slice(quote.length), quote)) {
    return { kind: 'quote', quote };
  }
  const isContinued = value.trimEnd().endsWith('\\') || NETRC_WORD.test(value);
  return { kind: isContinued ? 'next-line' : 'deeper', indent };
}

/** 认出了名字的一行；name 连着后面的等号或冒号，indent 是名字所在的列 */
function maskNamed(line: string, name: string, value: string, indent: number): MaskedLine {
  const hasEquals = name.trimEnd().endsWith('=');
  const isBase64 = value.includes('=') || isLikelyBase64(name);
  if (hasEquals && isBase64 && BASE64_TAIL.test(value)) {
    return { text: PLACEHOLDER, open: { kind: 'deeper', indent } };
  }
  if (PUNCTUATION.test(value)) {
    const open: OpenValue = { kind: hasEquals ? 'deeper' : 'child', indent };
    return value === '' ? { text: line, open } : { text: line };
  }
  return {
    text: line.slice(0, line.length - value.length) + PLACEHOLDER,
    open: openValueOf(value, indent),
  };
}

/** 名字和写到下一行的值之间夹着的注释 */
function isChildComment(body: string, open: OpenValue | undefined): boolean {
  return open?.kind === 'child' && COMMENT.test(body);
}

function maskLine(line: string, open: OpenValue | undefined): MaskedLine {
  if (PUNCTUATION.test(line)) {
    return { text: line, open };
  }
  const body = line.replace(LINE_NUMBER, '');
  const lead = LEAD.exec(body);
  const [, indent = '', commentIndent = '', list = ''] = lead ?? [];
  // 注释号后面习惯空一格，那一格不算缩进
  const column = indent.length + Math.max(commentIndent.length - 1, 0);
  if (open?.kind === 'next-line') {
    return { text: PLACEHOLDER, open: openValueOf(line, Math.min(column, open.indent)) };
  }
  if (open?.kind === 'deeper' && column > open.indent) {
    return { text: PLACEHOLDER, open };
  }
  if (SECTION.test(body)) {
    return { text: line };
  }
  if (isChildComment(body, open)) {
    return { text: PLACEHOLDER, open };
  }
  const rest = body.slice(lead?.[0].length ?? 0);
  const name = NAME.exec(rest) ?? QUOTED_NAME.exec(rest);
  const hasEquals = name?.[0].trimEnd().endsWith('=') === true;
  const isChild = open?.kind === 'child' && column > open.indent;
  // 列表项里的、写到下一行的 a=b 分不清是名字还是值
  if (name === null || (hasEquals && (list !== '' || isChild))) {
    // 写到下一行的值可以有好几行，比名字缩进深的都是
    const from = isChild && list === '' ? open.indent : column;
    return { text: PLACEHOLDER, open: openValueOf(rest, from) };
  }
  // 名字前面有列表号时，和名字对齐的行是它的兄弟，不是值
  return maskNamed(line, name[0], rest.slice(name[0].length), column + list.length);
}

/** 只留名字、空行、括号和节名；认不出结构的行（含注释）整行遮掉 */
export function redactAssignments(text: string): string {
  const output: string[] = [];
  let open: OpenValue | undefined;
  for (const line of text.split('\n')) {
    if (open?.kind === 'quote') {
      open = hasClosingQuote(line, open.quote) ? undefined : open;
    } else {
      const masked = maskLine(line, open);
      open = masked.open;
      output.push(masked.text);
    }
  }
  return output.join('\n');
}

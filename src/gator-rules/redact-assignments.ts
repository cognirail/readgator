// 敏感文件（.env、credentials 等）专用：每个值都遮，不管像不像密钥。
// 不按格式逐种解析，只留下能确定是名字的部分；拿不准的整行遮，宁可多遮。
import { placeholderFor, VALUE_RULE_ID } from './placeholder.ts';

const PLACEHOLDER = placeholderFor(VALUE_RULE_ID);

/** 只有标点或空白 */
const PUNCTUATION = /^[\s{}[\](),;]*$/;
/** INI / TOML 的 [节名]。缩进的、带引号的、数字开头的不算：那可能是数组里的值 */
const SECTION = /^\[{1,2}[A-Za-z][\w .:-]*\]{1,2}\s*$/;
/** Read、cat -n、grep -n 加的行号。限 6 位：再长的数字可能是令牌的一部分（123456789:AA…） */
const LINE_NUMBER = /^\s*\d{1,6} *[\t:→|]/;
/** 缩进、注释号、列表号、export，每样都可以没有 */
const LEAD = /^(\s*)(?:[#;/]+(\s*))?(-\s+)?(?:(?:export|set)\s+)?/;
/** 名字后面是等号，或后面跟着空白的冒号 */
const NAME = /^[A-Za-z_][\w.-]{0,99}\s*(?:=|:(?=\s|$))\s*/;
/** 带引号的名字（JSON），冒号后可以直接接值 */
const QUOTED_NAME = /^(["'])[A-Za-z_][\w.-]{0,99}\1\s*[:=]\s*/;
const OPENING_QUOTE = /^(?:"""|'''|["'`])/;

/** 值还没完：到这个引号为止的行、下一行（行尾是反斜杠）、或缩进比它深的行，都还是值 */
type OpenValue =
  | { readonly kind: 'quote'; readonly quote: string }
  | { readonly kind: 'next-line' }
  | { readonly kind: 'deeper'; readonly indent: number };

interface MaskedLine {
  readonly text: string;
  readonly open?: OpenValue;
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
  return value.trimEnd().endsWith('\\') ? { kind: 'next-line' } : { kind: 'deeper', indent };
}

function maskLine(line: string, open: OpenValue | undefined): MaskedLine {
  if (PUNCTUATION.test(line)) {
    return open === undefined ? { text: line } : { text: line, open };
  }
  const body = line.replace(LINE_NUMBER, '');
  const lead = LEAD.exec(body);
  const [, indent = '', commentIndent = '', list = ''] = lead ?? [];
  // 注释号后面习惯空一格，那一格不算缩进
  const depth = indent.length + Math.max(commentIndent.length - 1, 0) + list.length;
  if (open?.kind === 'next-line') {
    return { text: PLACEHOLDER, open: openValueOf(line, depth) };
  }
  if (open?.kind === 'deeper' && depth > open.indent) {
    return { text: PLACEHOLDER, open };
  }
  if (SECTION.test(body)) {
    return { text: line };
  }
  const rest = body.slice(lead?.[0].length ?? 0);
  const name = NAME.exec(rest) ?? QUOTED_NAME.exec(rest);
  const hasEquals = name?.[0].trimEnd().endsWith('=') === true;
  // 列表项里的 a=b 分不清是名字还是值
  if (name === null || (hasEquals && list !== '')) {
    return { text: PLACEHOLDER, open: openValueOf(rest, depth) };
  }
  const value = rest.slice(name[0].length);
  if (PUNCTUATION.test(value)) {
    if (!hasEquals || value !== '') {
      return { text: line };
    }
    return {
      text: isLikelyBase64(name[0]) ? PLACEHOLDER : line,
      open: { kind: 'deeper', indent: depth },
    };
  }
  if (/^=+\s*$/.test(value)) {
    return { text: PLACEHOLDER };
  }
  return {
    text: line.slice(0, line.length - value.length) + PLACEHOLDER,
    open: openValueOf(value, depth),
  };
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

// 遮盖一段文本，或遮盖工具结果里的每个字符串并保持结构不变。
import {
  HIDDEN_RULE_ID,
  isSensitivePath,
  placeholderFor,
  redact,
  redactAssignments,
} from './gator-rules/index.ts';

/** 没查完或出错时代替整段内容 */
export const HIDDEN = placeholderFor(HIDDEN_RULE_ID);

/** 搜索结果的行首：路径:行号:内容、路径:内容、路径-行号-内容 */
const SEARCH_HIT = /^(?<path>[^\s:]{0,300}[./][^\s:]{0,300}?)(?::(?:\d+:)?|-\d+-)/;

/** 搜索结果里来自 .env 这类文件的行，值全部遮住 */
export function maskSearchHits(text: string): string {
  return text
    .split('\n')
    .map((line) => {
      const match = SEARCH_HIT.exec(line);
      return match !== null && isSensitivePath(match.groups?.path ?? '')
        ? match[0] + redactAssignments(line.slice(match[0].length))
        : line;
    })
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
/** 图片与 PDF 的 base64 */
const BINARY_KEYS = new Set(['base64', 'blob', 'data']);

function isBinary(key: string, value: string): boolean {
  return BINARY_KEYS.has(key) && value.length > 200 && /^[\w+/=-]+$/.test(value);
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
      typeof item === 'string' && (STRUCTURE_KEYS.has(key) || isBinary(key, item))
        ? item
        : mapStrings(item, mask),
    ]),
  );
}

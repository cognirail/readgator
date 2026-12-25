// 占位写法 mock_<规则名>_masked：看得出是哪类密钥，也认得出「这是遮过的」。
import { BETTERLEAKS_RULES } from './betterleaks-rules.ts';
import type { Finding } from './find-secrets.ts';
import { OWN_PATTERNS } from './own-rules.ts';

/** 敏感文件里没有格式特征的值 */
export const VALUE_RULE_ID = 'secret:value';
/** 使用方在没扫完或出错时，用来代替整段内容 */
export const HIDDEN_RULE_ID = 'secret:hidden';

export function placeholderFor(ruleId: string): string {
  const name = ruleId.replace(/^secret:/, '').replaceAll(/[^a-z0-9]+/g, '_');
  return `mock_${name}_masked`;
}

const RULE_ID_BY_PLACEHOLDER = new Map(
  [
    ...Object.keys(OWN_PATTERNS),
    ...BETTERLEAKS_RULES.map((rule) => rule.id),
    VALUE_RULE_ID,
    HIDDEN_RULE_ID,
  ].map((id) => [placeholderFor(id), id]),
);

/**
 * 规则名最长 60 来个字符；限长，免得一长串 mock_ 回溯成平方级。
 * 中间不许再有 mock_：mock_abc_mock_aws_masked 要认出里面那个 mock_aws_masked。
 */
const PLACEHOLDER = /mock_(?:(?!mock_)[a-z0-9_]){1,100}?_masked/g;

/** 找出占位符。写文件前用它拦下「把占位符写回文件」 */
export function findPlaceholders(text: string): Finding[] {
  if (!text.includes('mock_')) {
    return [];
  }
  const found: Finding[] = [];
  for (const match of text.matchAll(PLACEHOLDER)) {
    const ruleId = RULE_ID_BY_PLACEHOLDER.get(match[0]);
    if (ruleId !== undefined) {
      found.push({ ruleId, start: match.index, end: match.index + match[0].length });
    }
  }
  return found;
}

/** 占位符换成等长空格：遮过的内容不再命中，其他位置的下标不变 */
export function blankPlaceholders(text: string): string {
  return text.includes('mock_')
    ? text.replaceAll(PLACEHOLDER, (found) =>
        RULE_ID_BY_PLACEHOLDER.has(found) ? ' '.repeat(found.length) : found,
      )
    : text;
}

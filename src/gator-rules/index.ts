// 对外接口。约束：不读文件与环境变量、不写日志、不联网、没有运行时依赖。
export { type Finding, findSecrets, type FindResult } from './find-secrets.ts';
export {
  asciiLower,
  asciiTrim,
  type KeywordParseResult,
  type KeywordRule,
  parseKeywords,
} from './keywords.ts';
export { OWN_PATTERNS } from './own-rules.ts';
export { findPlaceholders, HIDDEN_RULE_ID, placeholderFor } from './placeholder.ts';
export { redact, Redactor, type RedactResult } from './redact.ts';
export { redactAssignments } from './redact-assignments.ts';
export { isSensitivePath } from './sensitive-path.ts';

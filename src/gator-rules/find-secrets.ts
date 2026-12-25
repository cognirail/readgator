// 找出文本里的密钥。逐行匹配；命中只给规则 id 和位置，不给命中的值。
import { BETTERLEAKS_RULES, type ImportedRule } from './betterleaks-rules.ts';
import { findKeyBlocks } from './key-block.ts';
import { OWN_PATTERNS } from './own-rules.ts';
import { blankPlaceholders } from './placeholder.ts';

/** start / end 是输入字符串里的下标，左闭右开 */
export interface Finding {
  readonly ruleId: string;
  readonly start: number;
  readonly end: number;
}

export interface FindResult {
  /** false：到了时间上限，后面的没查；不能当成没命中 */
  readonly complete: boolean;
  readonly findings: readonly Finding[];
}

export const TIME_LIMIT_MS = 5000;

/**
 * 超过这个长度的行切成重叠的段：上游规则的回溯是平方级的，4KB 一段最慢约 16ms，64KB 要 1 秒以上。
 * 每段多带 SEGMENT - STEP = 2048 个字符，大于所有有长度上限的规则的最长命中（2007）。
 * 没有长度上限的规则：值被段尾切断时由 findTokenEnd 补全；要看到结尾才命中的 JWT 另按整段文本匹配。
 * shortcut: 「厂商名 … 值」之间隔了 2048 个字符以上的长行、2048 个字符以上且要看到结尾才命中的其他密钥，
 * 都不命中，真出现漏检再加长重叠。
 */
const SEGMENT = 4096;
const STEP = 2048;

/** 私钥要连正文一起遮，单独由 findKeyBlocks 找 */
const OWN_RULES = Object.entries(OWN_PATTERNS)
  .filter(([id]) => id !== 'secret:private-key')
  .map(([id, pattern]) => ({ id, pattern: new RegExp(pattern.source, 'g') }));

/**
 * 带权限信息的 JWT 常有 2 到 6KB，会跨段，所以按整段文本匹配。
 * 开头只要求前面不是词字符：git diff 的删除行会让 - 紧贴着密钥。第一截里没有 - 和 .，所以仍是线性的。
 */
const JWT = {
  id: 'secret:jwt',
  pattern: /(?<!\w)ey[A-Za-z0-9]{17,}\.ey[\w/\\-]{17,}\.(?:[\w/\\-]{10,}={0,2})?/g,
};
/** 不切段、按整段文本匹配的规则 */
const TEXT_RULES = [...OWN_RULES, JWT];

/** 字符串里写成 \n、\r、\t 的空白，多层转义时有好几个反斜杠 */
const ESCAPED_WHITESPACE = /(?<!\\)\\+[nrt]/g;

/** 转义的空白换成等长的空格，否则 \n 的 n 会和后面的密钥连成一个词 */
function blankEscapes(text: string): string {
  return text.includes('\\')
    ? text.replaceAll(ESCAPED_WHITESPACE, (escape) => ' '.repeat(escape.length))
    : text;
}

/**
 * 反斜杠后面的 n、r、t 可能是换行，也可能是密钥的第一个字母（C:\nvapi-…），看不出来，两种读法都查。
 * 长度相同，下标通用；没有转义时只有一种。
 */
function readings(text: string): ReadonlySet<string> {
  return new Set([text, blankEscapes(text)]);
}

/** 找私钥块之前的整理，长度不变：占位符与转义的空白都换成空格 */
export function normalize(text: string): string {
  return blankEscapes(blankPlaceholders(text));
}

interface CompiledRule {
  readonly rule: ImportedRule;
  pattern: RegExp | undefined;
}

interface IndexedKeyword {
  readonly keyword: string;
  readonly rule: CompiledRule;
}

/** 三个字符各取低 5 位：字母大小写折叠到同一格，撞格的靠后面逐字比较排除 */
function gramAt(text: string, index: number): number {
  return (
    (((text.codePointAt(index) ?? 0) & 31) << 10) |
    (((text.codePointAt(index + 1) ?? 0) & 31) << 5) |
    ((text.codePointAt(index + 2) ?? 0) & 31)
  );
}

function indexKeywords(rules: readonly ImportedRule[]): ReadonlyMap<number, IndexedKeyword[]> {
  const index = new Map<number, IndexedKeyword[]>();
  for (const rule of rules) {
    const compiled: CompiledRule = { rule, pattern: undefined };
    for (const keyword of rule.keywords) {
      const gram = gramAt(keyword, 0);
      const bucket = index.get(gram);
      if (bucket === undefined) {
        index.set(gram, [{ keyword, rule: compiled }]);
      } else {
        bucket.push({ keyword, rule: compiled });
      }
    }
  }
  return index;
}

const KEYWORD_INDEX = indexKeywords(BETTERLEAKS_RULES);
/** 查数组比查 Map 快，绝大多数位置在这一步就排除 */
const GRAM_TABLE = new Uint8Array(1 << 15);
for (const gram of KEYWORD_INDEX.keys()) {
  GRAM_TABLE[gram] = 1;
}

/** 这段文本里出现了关键词的规则 */
function selectCandidates(text: string): ReadonlySet<CompiledRule> {
  const candidates = new Set<CompiledRule>();
  for (let index = 0; index + 2 < text.length; index++) {
    const gram = gramAt(text, index);
    if (GRAM_TABLE[gram] !== 1) {
      continue;
    }
    const bucket = KEYWORD_INDEX.get(gram) ?? [];
    for (const { keyword, rule } of bucket) {
      if (
        !candidates.has(rule) &&
        text.slice(index, index + keyword.length).toLowerCase() === keyword
      ) {
        candidates.add(rule);
      }
    }
  }
  return candidates;
}

/** 命中里要遮的那一段 */
function valueRange(match: RegExpExecArray, valueGroup: number | undefined): [number, number] {
  const whole: [number, number] = [match.index, match.index + match[0].length];
  if (valueGroup !== undefined) {
    return match.indices?.[valueGroup] ?? whole;
  }
  const groups = (match.indices ?? []).slice(1).filter((range) => range !== undefined);
  return groups.length === 0
    ? whole
    : [Math.min(...groups.map(([start]) => start)), Math.max(...groups.map(([, end]) => end))];
}

/** 值是「用户:密码」的规则 */
const CREDENTIAL_RULES: ReadonlySet<string> = new Set([
  'secret:curl-auth-user',
  'secret:mongodb-connection-string',
]);
const VARIABLE = /^\$(?:\{[^}]*\}|\([^)]*\)|\w+)$/;
const SAMPLE_WORD = /^(?:<[^>]*>|change(?:it|me)|pass(?:word)?|pwd|test|token|\*+|x+)$/i;
/** 外面的引号，最多两层（'"a:b"'）；中间的引号是密码的一部分 */
const OUTER_QUOTES = /^["']{1,2}|["']{1,2}$/g;

/** 20 位以上，带数字或大小写混着：令牌写在用户名位置，密码随便填（curl -u <令牌>:x） */
function isTokenLike(user: string): boolean {
  return (
    /^[\w.+/=%-]{20,}$/.test(user) &&
    (/\d/.test(user) || (/[a-z]/.test(user) && /[A-Z]/.test(user)))
  );
}

/** 密码里可以有 @，所以连接串的主机从最后一个 @ 算起；curl -u 的值里没有主机 */
function splitCredential(value: string): readonly [user: string, password: string] {
  const schemeEnd = value.indexOf('://');
  const hostStart = schemeEnd === -1 ? value.length : value.lastIndexOf('@');
  const credential = value.slice(schemeEnd === -1 ? 0 : schemeEnd + 3, hostStart);
  const colon = credential.indexOf(':');
  return [
    credential.slice(0, colon).replaceAll(OUTER_QUOTES, ''),
    credential.slice(colon + 1).replaceAll(OUTER_QUOTES, ''),
  ];
}

/** 整个密码就是变量、<占位> 或示例词：curl -u "$USER:$PASS"、mongodb://user:password@host；没写密码时看用户名 */
function isPasswordReference(ruleId: string, value: string): boolean {
  if (!CREDENTIAL_RULES.has(ruleId)) {
    return false;
  }
  const [user, password] = splitCredential(value);
  const secret = password === '' ? user : password;
  return VARIABLE.test(secret) || (SAMPLE_WORD.test(secret) && !isTokenLike(user));
}

/** 最后一种是 JSON 里转义的斜杠 */
const TOKEN_REST = /(?:[\w+/=%~-]|\.(?=\w)|\\\/)+/y;

/** 有的规则只匹配密钥的前一截，或被段尾切断：后面紧跟着的密钥字符一起算进来，免得遮了头露出尾 */
function findTokenEnd(text: string, from: number): number {
  TOKEN_REST.lastIndex = from;
  return from + (TOKEN_REST.exec(text)?.[0].length ?? 0);
}

interface Segment {
  readonly text: string;
  /** 在整段输入里的起点 */
  readonly offset: number;
  readonly isFirst: boolean;
  readonly isLast: boolean;
}

/** 先换转义再切段：转义可能正好跨在切口上 */
function* splitReadings(line: string, offset: number): Generator<Segment> {
  for (const reading of readings(line)) {
    yield* splitLine(reading, offset);
  }
}

function* splitLine(line: string, offset: number): Generator<Segment> {
  for (let start = 0; ; start += STEP) {
    const isLast = start + SEGMENT >= line.length;
    yield {
      text: line.slice(start, start + SEGMENT),
      offset: offset + start,
      isFirst: start === 0,
      isLast,
    };
    if (isLast) {
      return;
    }
  }
}

/**
 * 每个命中只归一段：起点在 (0, STEP] 的归本段，首段另含 0，末段另含 STEP 之后。
 * 段首的 0 不算，因为那里的 ^ 与 \b 是切出来的；同一处在上一段里是 STEP，左右都有真实的上下文。
 */
function findInSegment(compiled: CompiledRule, segment: Segment): Finding[] {
  const { id, source, valueGroup } = compiled.rule;
  const pattern = (compiled.pattern ??= new RegExp(source, 'dg'));
  const findings: Finding[] = [];
  pattern.lastIndex = 0;
  for (let match = pattern.exec(segment.text); match !== null; match = pattern.exec(segment.text)) {
    if (!segment.isLast && match.index > STEP) {
      break;
    }
    if (!segment.isFirst && match.index === 0) {
      pattern.lastIndex = 1;
      continue;
    }
    pattern.lastIndex = Math.max(match.index + match[0].length, match.index + 1);
    const [start, end] = valueRange(match, valueGroup);
    if (!isPasswordReference(id, segment.text.slice(start, end))) {
      findings.push({ ruleId: id, start: segment.offset + start, end: segment.offset + end });
    }
  }
  return findings;
}

function findOwn(text: string): Finding[] {
  const findings: Finding[] = [];
  const blocks = findKeyBlocks(blankEscapes(text));
  for (const { start, end } of blocks) {
    findings.push({ ruleId: 'secret:private-key', start, end });
  }
  for (const reading of readings(text)) {
    for (const { id, pattern } of TEXT_RULES) {
      for (const match of reading.matchAll(pattern)) {
        findings.push({ ruleId: id, start: match.index, end: match.index + match[0].length });
      }
    }
  }
  return findings;
}

function findImported(text: string, deadline: number): FindResult {
  const findings: Finding[] = [];
  let offset = 0;
  for (const line of text.split('\n')) {
    for (const segment of splitReadings(line, offset)) {
      if (performance.now() > deadline) {
        return { complete: false, findings };
      }
      for (const candidate of selectCandidates(segment.text)) {
        findings.push(...findInSegment(candidate, segment));
        if (performance.now() > deadline) {
          return { complete: false, findings };
        }
      }
    }
    offset += line.length + 1;
  }
  return { complete: true, findings };
}

/**
 * 每个命中延伸到整串密钥结束，重叠的合成一个；id 优先用自有规则的（allow 清单按它写），否则用起点最靠前、最长的。
 * 已经被前一个盖住的不再延伸：每个字符最多看一次，同一条密钥连着重复几十万次也是线性的。
 */
function mergeOverlaps(findings: readonly Finding[], text: string): Finding[] {
  const sorted = findings.toSorted((left, right) =>
    left.start === right.start ? right.end - left.end : left.start - right.start,
  );
  const merged: Finding[] = [];
  for (const finding of sorted) {
    const last = merged.at(-1);
    if (last === undefined || finding.start >= last.end) {
      merged.push({ ...finding, end: findTokenEnd(text, finding.end) });
      continue;
    }
    merged[merged.length - 1] = {
      ruleId:
        !Object.hasOwn(OWN_PATTERNS, last.ruleId) && Object.hasOwn(OWN_PATTERNS, finding.ruleId)
          ? finding.ruleId
          : last.ruleId,
      start: last.start,
      end: finding.end > last.end ? findTokenEnd(text, finding.end) : last.end,
    };
  }
  return merged;
}

export function findSecrets(text: string, timeLimitMs: number = TIME_LIMIT_MS): FindResult {
  const input = blankPlaceholders(text);
  const { complete, findings } = findImported(input, performance.now() + timeLimitMs);
  return { complete, findings: mergeOverlaps([...findOwn(input), ...findings], input) };
}

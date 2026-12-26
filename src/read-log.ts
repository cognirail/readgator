// 每次读取记一条加密日志，用来算遮得准不准。没跑过 bin/log-setup 就不记。
// 只写得进、读不出：这里只有公钥，私钥由本机安全芯片保管，解开要设备主人认证（见 enclave.swift）。
import {
  createCipheriv,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
import { appendFileSync, existsSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import { unwrapEval } from './file-lookup.ts';
import { findPlaceholders, redact } from './gator-rules/index.ts';
import { HIDDEN, mapStrings } from './mask.ts';
import { OriginalLines } from './original-lines.ts';
import { COMMAND_KEYS, PATH_KEYS, pickStrings, type ToolInput } from './tool-result.ts';

/** 和 enclave.swift 里的一致 */
const LOG_KEY_INFO = 'readgator-log';
const KEEP_DAYS = 30;
const LOG_FILE = /^reads-(\d{4}-\d{2}-\d{2})\.log$/;
/** 一次读取最多留这么多行样本；次数照样全部数 */
const MAX_SAMPLES = 40;
const MAX_LENGTH = 200;

/** 名字和值：DB_PASSWORD=…、"apiKey": "…" */
const ASSIGNMENT = /([\w.-]{1,100})(["']? {0,3}[:=] {0,3}["']?)([^\s"'`,;(){}<>$]{8,})/g;
const SECRET_NAME = /passw(?:or)?d|secret|token|credential|(?:api|access|private)[_-]?key/i;
/** 压缩过的代码一行有几 MB，只看开头 */
const MAX_SCANNED = 5000;
/** 没有名字的长串。样本行宁可多藏；命令和路径藏得少一点，否则看不出读了什么 */
const LONG_WORD = /[\w+/~-]{12,}/g;
const LONG_SOURCE_WORD = /[\w+~-]{20,}/g;

export function stateDirectory(): string {
  return process.env.READGATOR_STATE_DIR ?? path.join(homedir(), '.local/state/readgator');
}

/** 不写值，只写几位、有哪些字符；ends 是另外要露的头尾 */
function describeValue(value: string, ends = ''): string {
  const kinds = [
    [/[a-z]/, '小写'],
    [/[A-Z]/, '大写'],
    [/\d/, '数字'],
    [/[^a-zA-Z\d]/, '符号'],
  ] as const;
  const found = kinds.filter(([pattern]) => pattern.test(value)).map(([, name]) => name);
  return `<${String(value.length)} 位：${found.join('+')}${ends}>`;
}

/** 头尾各露几个字符：最多 4 个，两头合计不超过四分之一，所以不到 8 位的不露 */
const MAX_SHOWN = 4;
/**
 * 中间没有空白和分隔符（= : , ; |）的才当成单独一个值，结尾可以有 base64 补位的等号。
 * 整行遮掉的会连名字带值（NAME=1234、name,1234），照样露头尾会把短值整个露出来。
 */
const SINGLE_VALUE = /^[^\s=:,;|]+={0,2}$/;

/**
 * 抽查时靠它判断是不是真密钥：几位、有哪些字符，是单独一个值时再加头尾各几个字符。
 * 传进来的要是整个值：只是值的半截时，剩下那半截还留在行里，合起来就超过四分之一了。
 */
export function describeWithEnds(value: string): string {
  const shown = SINGLE_VALUE.test(value) ? Math.min(MAX_SHOWN, Math.floor(value.length / 8)) : 0;
  return describeValue(
    value,
    shown === 0 ? '' : `，${value.slice(0, shown)}…${value.slice(-shown)}`,
  );
}

function describeUnmasked(value: string, hasEnds = false): string {
  if (findPlaceholders(value).length > 0) {
    return value;
  }
  return hasEnds ? describeWithEnds(value) : describeValue(value);
}

/** 收尾的引号后面可以直接跟这些 */
const AFTER_CLOSING_QUOTE = new Set([',', ';', ')', '}', ']']);
/** 隔着空白只认名字和注释开头；+ . 或另一个引号开头的是接着拼下一段，值还没完 */
const NEXT_WORD = /^[\w#]/;

/**
 * 没遮的值认全了没有。没人替它划过边界：ASSIGNMENT 遇到空白、引号、$ 这些就停，停下的地方不一定是值的结尾。
 * before 是这一行里值前面的内容，rest 是值后面到行尾的内容。
 * 有引号的值要紧跟同一种引号；没引号的值要一直到行尾，行尾可以是包着整个赋值的那层引号。
 */
export function isWholeValue(before: string, value: string, rest: string): boolean {
  // 后面那个引号是转义的，值还没完
  if (value.endsWith('\\')) {
    return false;
  }
  const quote = before.at(-1) ?? '';
  if (quote === '"' || quote === "'") {
    const after = rest.slice(1);
    const next = after.trimStart();
    return (
      rest.startsWith(quote) &&
      (next === '' ||
        AFTER_CLOSING_QUOTE.has(next.charAt(0)) ||
        (next !== after && NEXT_WORD.test(next)))
    );
  }
  const tail = rest.trim();
  if (tail === '') {
    return true;
  }
  // 行尾只剩一个引号：前面有一个没合上的同种引号，它才是包着整个赋值的那层，否则是值自己的
  const isOpenBefore = before.split(tail).length % 2 === 0;
  return (tail === '"' || tail === "'") && rest.startsWith(tail) && isOpenBefore;
}

const QUOTES = new Set(['"', "'", '`']);
const AFTER_VALUE = new Set([...QUOTES, ',', ';']);

/** 两头的空白、引号和行尾的逗号分号不算值：头尾那几个字符留给值本身 */
function toBare(value: string): string {
  const text = value.trim();
  let start = 0;
  while (QUOTES.has(text[start] ?? '')) {
    start++;
  }
  let end = text.length;
  while (end > start && AFTER_VALUE.has(text[end - 1] ?? '')) {
    end--;
  }
  return text.slice(start, end);
}

/** 遮过的行里，每个占位符后面写上它原来的值是什么样 */
function withOriginals(line: string, values: readonly string[] | undefined): string {
  if (values === undefined) {
    return line;
  }
  let output = '';
  let from = 0;
  // 行太长被截短时占位符会少几个，有几个写几个
  for (const [index, { end }] of findPlaceholders(line).entries()) {
    const value = toBare(values[index] ?? '');
    const note = findPlaceholders(value).length > 0 ? '<原文就是占位符>' : describeWithEnds(value);
    output += line.slice(from, end) + (value === '' ? '' : note);
    from = end;
  }
  return output + line.slice(from);
}

/** 后面跟着等号或冒号的是名字；base64 结尾的等号除外 */
const AFTER_NAME = /^["']? {0,3}(?::|=[^\s=])/;

/**
 * 去掉一行里可能是密钥的值。hasEnds：名字像密钥的值认全了就写上头尾，样本行用；命令不用。
 * 没有名字的长串从不写头尾。
 */
function hideValues(line: string, longWord = LONG_WORD, hasEnds = false): string {
  return line
    .slice(0, MAX_SCANNED)
    .replaceAll(ASSIGNMENT, (whole, name: string, separator: string, value: string, at: number) => {
      if (!SECRET_NAME.test(name)) {
        return whole;
      }
      // 值后面的内容从整行里取：只扫了开头一段，值可能正好被截在那里
      const end = at + whole.length;
      const isWhole =
        hasEnds && isWholeValue(line.slice(0, end - value.length), value, line.slice(end));
      return name + separator + describeUnmasked(value, isWhole);
    })
    .replaceAll(longWord, (word, offset: number, whole: string) => {
      const next = whole.slice(offset + word.length, offset + word.length + 6);
      return AFTER_NAME.test(next) ? word : describeUnmasked(word);
    })
    .trim()
    .slice(0, MAX_LENGTH);
}

/** 名字像密钥，值却没遮 */
function isMissCandidate(line: string): boolean {
  return line
    .slice(0, MAX_SCANNED)
    .matchAll(ASSIGNMENT)
    .some(
      (match) => SECRET_NAME.test(match[1] ?? '') && findPlaceholders(match[3] ?? '').length === 0,
    );
}

export interface ReadRecord {
  readonly at: string;
  readonly agent: string;
  readonly tool: string;
  /** 读的文件或执行的命令 */
  readonly source: string;
  /** 每种规则遮了几处 */
  readonly masked: Readonly<Record<string, number>>;
  /** 名字像密钥却没遮的有几行 */
  readonly candidates: number;
  readonly maskedLines: readonly string[];
  readonly candidateLines: readonly string[];
}

/** 收集一次读取遮过之后的输出 */
export class ReadLog {
  private readonly masked: Record<string, number> = {};
  private candidates = 0;
  private readonly maskedLines = new Set<string>();
  private readonly candidateLines = new Set<string>();

  /** originals 是这份输出遮之前的原文，给了才写得出每个值的头尾 */
  add(text: string, originals?: OriginalLines): void {
    for (const line of text.split('\n')) {
      const placeholders = findPlaceholders(line);
      for (const { ruleId } of placeholders) {
        this.masked[ruleId] = (this.masked[ruleId] ?? 0) + 1;
      }
      const values = originals?.take(line);
      if (placeholders.length > 0 && this.maskedLines.size < MAX_SAMPLES) {
        this.maskedLines.add(withOriginals(hideValues(line, LONG_WORD, true), values));
      }
      if (isMissCandidate(line)) {
        this.candidates++;
        if (this.candidateLines.size < MAX_SAMPLES) {
          this.candidateLines.add(hideValues(line, LONG_WORD, true));
        }
      }
    }
  }

  toRecord(agent: string, tool: string, source: string): ReadRecord {
    const result = redact(unwrapEval(source));
    return {
      at: new Date().toISOString(),
      agent,
      tool,
      source: result.complete ? hideValues(result.text, LONG_SOURCE_WORD) : HIDDEN,
      masked: this.masked,
      candidates: this.candidates,
      maskedLines: [...this.maskedLines],
      candidateLines: [...this.candidateLines],
    };
  }
}

/** 每条用一次性密钥：临时公钥（SPKI）、随机数、密文、校验值接在一起 */
function encrypt(text: string, publicKey: string): string {
  const oneTime = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const shared = diffieHellman({ privateKey: oneTime.privateKey, publicKey });
  const key = Buffer.from(hkdfSync('sha256', shared, '', LOG_KEY_INFO, 32));
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  return Buffer.concat([
    oneTime.publicKey.export({ type: 'spki', format: 'der' }),
    nonce,
    cipher.update(text, 'utf8'),
    cipher.final(),
    cipher.getAuthTag(),
  ]).toString('base64');
}

function removeExpired(directory: string): void {
  const oldest = new Date(Date.now() - KEEP_DAYS * 86_400_000).toISOString().slice(0, 10);
  for (const name of readdirSync(directory)) {
    const date = LOG_FILE.exec(name)?.[1];
    if (date !== undefined && date < oldest) {
      rmSync(path.join(directory, name));
    }
  }
}

/** 记不成时只在标准错误说明，不影响遮盖和命令本身 */
export function saveRead(toRecord: () => ReadRecord): void {
  const directory = stateDirectory();
  const keyFile = path.join(directory, 'public.pem');
  if (!existsSync(keyFile)) {
    return;
  }
  try {
    const record = toRecord();
    const file = path.join(directory, `reads-${record.at.slice(0, 10)}.log`);
    if (!existsSync(file)) {
      removeExpired(directory);
    }
    const line = encrypt(JSON.stringify(record), readFileSync(keyFile, 'utf8'));
    appendFileSync(file, `${line}\n`, { mode: 0o600 });
  } catch (error) {
    process.stderr.write(`readGator：这次读取没记进日志：${String(error)}\n`);
  }
}

function listStrings(value: unknown): string[] {
  const found: string[] = [];
  mapStrings(value, (text) => {
    found.push(text);
    return text;
  });
  return found;
}

/** 一次工具调用要记的内容；original 是遮之前的结果，masked 是遮过的 */
export function toToolRecord(
  agent: string,
  tool: string,
  input: ToolInput,
  original: unknown,
  masked: unknown,
): ReadRecord {
  const log = new ReadLog();
  const before = listStrings(original);
  const after = listStrings(masked);
  for (const [index, text] of after.entries()) {
    // 遮盖不改结构，字符串一一对应；数目不同说明对不上，就不写头尾
    const originals = before.length === after.length ? new OriginalLines() : undefined;
    originals?.push(before[index] ?? '');
    log.add(text, originals);
  }
  const source = pickStrings(input, [...PATH_KEYS, ...COMMAND_KEYS])[0] ?? JSON.stringify(input);
  return log.toRecord(agent, tool, source);
}

export function recordToolResult(
  agent: string,
  tool: string,
  input: ToolInput,
  original: unknown,
  masked: unknown,
): void {
  saveRead(() => toToolRecord(agent, tool, input, original, masked));
}

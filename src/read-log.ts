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

/** 不写值，只写几位、有哪些字符 */
function describeValue(value: string): string {
  const kinds = [
    [/[a-z]/, '小写'],
    [/[A-Z]/, '大写'],
    [/\d/, '数字'],
    [/[^a-zA-Z\d]/, '符号'],
  ] as const;
  const found = kinds.filter(([pattern]) => pattern.test(value)).map(([, name]) => name);
  return `<${String(value.length)} 位：${found.join('+')}>`;
}

function describeUnmasked(value: string): string {
  return findPlaceholders(value).length > 0 ? value : describeValue(value);
}

/** 后面跟着等号或冒号的是名字；base64 结尾的等号除外 */
const AFTER_NAME = /^["']? {0,3}(?::|=[^\s=])/;

/** 去掉一行里可能是密钥的值 */
function hideValues(line: string, longWord = LONG_WORD): string {
  return line
    .slice(0, MAX_SCANNED)
    .replaceAll(ASSIGNMENT, (whole, name: string, separator: string, value: string) =>
      SECRET_NAME.test(name) ? name + separator + describeUnmasked(value) : whole,
    )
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

  add(text: string): void {
    for (const line of text.split('\n')) {
      const placeholders = findPlaceholders(line);
      for (const { ruleId } of placeholders) {
        this.masked[ruleId] = (this.masked[ruleId] ?? 0) + 1;
      }
      if (placeholders.length > 0 && this.maskedLines.size < MAX_SAMPLES) {
        this.maskedLines.add(hideValues(line));
      }
      if (isMissCandidate(line)) {
        this.candidates++;
        if (this.candidateLines.size < MAX_SAMPLES) {
          this.candidateLines.add(hideValues(line));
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

/** 一次工具调用；result 是遮过的 */
export function recordToolResult(
  agent: string,
  tool: string,
  input: ToolInput,
  result: unknown,
): void {
  saveRead(() => {
    const log = new ReadLog();
    mapStrings(result, (text) => {
      log.add(text);
      return text;
    });
    const source = pickStrings(input, [...PATH_KEYS, ...COMMAND_KEYS])[0] ?? JSON.stringify(input);
    return log.toRecord(agent, tool, source);
  });
}

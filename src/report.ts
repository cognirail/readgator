// 用法：bin/report [抽样条数]。解开读取日志算准确率；不带数字只出计数，带数字时逐条请你判对错。
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';

import { type ReadRecord, stateDirectory } from './read-log.ts';

type Kind = '遮了' | '没遮';
interface Sample {
  readonly id: string;
  readonly kind: Kind;
  readonly line: string;
  readonly from: string;
}

/** 判断结果只有编号和对错，不含内容，所以不加密 */
interface Verdict {
  readonly id: string;
  readonly kind: Kind;
  readonly isRight: boolean;
}

const directory = stateDirectory();
const verdictFile = path.join(directory, 'verdicts.jsonl');

function print(line: string): void {
  process.stdout.write(`${line}\n`);
}

function parseLines<T>(text: string): T[] {
  return text
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as T);
}

function readVerdicts(): Verdict[] {
  return existsSync(verdictFile) ? parseLines<Verdict>(readFileSync(verdictFile, 'utf8')) : [];
}

/** 同样的一行只算一条 */
function toSamples(records: readonly ReadRecord[]): Sample[] {
  const samples = records.flatMap(({ at, agent, tool, source, maskedLines, candidateLines }) => {
    const from = `${at.slice(0, 16)} ${agent} ${tool} ${source}`;
    const toSample = (kind: Kind, line: string): Sample => ({
      id: createHash('sha256').update(`${kind}\n${line}`).digest('hex').slice(0, 16),
      kind,
      line,
      from,
    });
    return [
      ...maskedLines.map((line) => toSample('遮了', line)),
      ...candidateLines.map((line) => toSample('没遮', line)),
    ];
  });
  return new Map(samples.map((sample) => [sample.id, sample])).values().toArray();
}

function sum(values: readonly number[]): number {
  return values.reduce((total, value) => total + value, 0);
}

function printCounts(records: readonly ReadRecord[]): void {
  const byAgent = Map.groupBy(records, ({ agent }) => agent);
  for (const [agent, reads] of byAgent) {
    const masked = sum(reads.flatMap((read) => Object.values(read.masked)));
    const candidates = sum(reads.map((read) => read.candidates));
    print(
      `${agent}：读取 ${String(reads.length)} 次，遮了 ${String(masked)} 处，名字像密钥但没遮 ${String(candidates)} 行`,
    );
  }
  const byRule = new Map<string, number>();
  const counts = records.flatMap((read) => Object.entries(read.masked));
  for (const [rule, count] of counts) {
    byRule.set(rule, (byRule.get(rule) ?? 0) + count);
  }
  const sorted = [...byRule].toSorted((left, right) => right[1] - left[1]);
  for (const [rule, count] of sorted) {
    print(`  ${rule} ${String(count)}`);
  }
}

function printAccuracy(verdicts: readonly Verdict[]): void {
  for (const [kind, mistake] of [
    ['遮了', '误遮'],
    ['没遮', '漏遮'],
  ] as const) {
    const judged = verdicts.filter((verdict) => verdict.kind === kind);
    const wrong = judged.filter(({ isRight }) => !isRight).length;
    const rate =
      judged.length === 0 ? '还没判过' : `${((wrong / judged.length) * 100).toFixed(1)}%`;
    print(`${mistake}：${rate}（判过 ${String(judged.length)} 条，错 ${String(wrong)} 条）`);
  }
  print('漏遮只查得到名字像密钥的行，实际可能更多');
}

async function judge(samples: readonly Sample[]): Promise<void> {
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  for (const [index, { id, kind, line, from }] of samples.entries()) {
    print(`\n[${String(index + 1)}/${String(samples.length)}] ${from}\n  ${line}`);
    const answer = await prompt.question(`这行${kind}，对吗？y 对 / n 错 / 回车跳过：`);
    if (answer === 'y' || answer === 'n') {
      const verdict: Verdict = { id, kind, isRight: answer === 'y' };
      appendFileSync(verdictFile, `${JSON.stringify(verdict)}\n`, { mode: 0o600 });
    }
  }
  prompt.close();
}

const count = Number(process.argv[2] ?? 0);
if (!Number.isInteger(count) || count < 0) {
  throw new Error('用法：bin/report [抽样条数]');
}
if (count > 0 && !(process.stdin.isTTY && process.stdout.isTTY)) {
  throw new Error('抽样会显示日志内容，只能在你自己的终端里跑');
}
const decrypted = execFileSync(
  '/usr/bin/swift',
  [path.join(import.meta.dirname, 'enclave.swift'), 'open', directory],
  { encoding: 'utf8', maxBuffer: 1024 ** 3, stdio: ['ignore', 'pipe', 'inherit'] },
);
const records = parseLines<ReadRecord>(decrypted);
printCounts(records);
if (count > 0) {
  const judged = new Set(readVerdicts().map(({ id }) => id));
  const rest = toSamples(records).filter(({ id }) => !judged.has(id));
  // 两类各抽一半，否则数量多的那类会占满
  const groups = Map.groupBy(rest, ({ kind }) => kind)
    .values()
    .toArray();
  await judge(
    groups
      .flatMap((group) =>
        // 编号是哈希，按它排就是随机顺序
        group
          .toSorted((left, right) => left.id.localeCompare(right.id))
          .slice(0, Math.ceil(count / groups.length)),
      )
      .slice(0, count),
  );
}
printAccuracy(readVerdicts());

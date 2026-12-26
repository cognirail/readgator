import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { OriginalLines } from './original-lines.ts';
import readGator from './pi.ts';
import {
  describeWithEnds,
  isWholeValue,
  ReadLog,
  type ReadRecord,
  toToolRecord,
} from './read-log.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';

const ROOT = path.join(import.meta.dirname, '..');
const ENCLAVE = path.join(import.meta.dirname, 'enclave.swift');

function makeDirectory(): string {
  return mkdtempSync(path.join(tmpdir(), 'readgator-log-'));
}

void test('头尾各最多 4 个、合计不超过四分之一，不到 8 位的不露', () => {
  assert.equal(describeWithEnds('1234567'), '<7 位：数字>');
  assert.equal(describeWithEnds('12345678'), '<8 位：数字，1…8>');
  assert.equal(describeWithEnds('123456789012345'), '<15 位：数字，1…5>');
  assert.equal(describeWithEnds('Abcdefgh12345678'), '<16 位：小写+大写+数字，Ab…78>');
  assert.equal(describeWithEnds('1234567890123456789012345678901'), '<31 位：数字，123…901>');
  assert.equal(describeWithEnds(FAKE_TOKEN), '<40 位：小写+大写+数字+符号，ghp_…3zA5>');
  assert.equal(describeWithEnds('YWJjZGVmZ2hpams='), '<16 位：小写+大写+数字+符号，YW…s=>');
});

void test('不是单独一个值的不露头尾：连名字带值，或中间有空白、分隔符', () => {
  assert.equal(describeWithEnds('MY_VERY_LONG_SETTING_NAME=1234'), '<30 位：大写+数字+符号>');
  assert.equal(describeWithEnds('very_long_account_name,1234'), '<27 位：小写+数字+符号>');
  assert.equal(describeWithEnds('first line of a long value'), '<26 位：小写+符号>');
  assert.equal(describeWithEnds('scheme://user:word@host/path'), '<28 位：小写+符号>');
});

void test('给了原文，遮过的行写上每个值的样子', () => {
  const originals = new OriginalLines();
  originals.push(`GH=${FAKE_TOKEN}\n"db": "${PLAIN_PASSWORD}",\n`);
  originals.push(`PIN=1234567\nOLD=${MASKED_TOKEN}\n.env:5:- LONG_SETTING_NAME=1234\n`);
  const log = new ReadLog();
  log.add(`GH=${MASKED_TOKEN}\n"db": ${MASKED_VALUE}\n`, originals);
  log.add(`PIN=${MASKED_VALUE}\nOLD=${MASKED_TOKEN}\n.env:5:${MASKED_VALUE}\n`, originals);
  assert.deepEqual(log.toRecord('claude', 'Bash', '').maskedLines, [
    `GH=${MASKED_TOKEN}<40 位：小写+大写+数字+符号，ghp_…3zA5>`,
    `"db": ${MASKED_VALUE}<21 位：小写+符号，co…ry>`,
    `PIN=${MASKED_VALUE}<7 位：数字>`,
    `OLD=${MASKED_TOKEN}<原文就是占位符>`,
    `.env:5:${MASKED_VALUE}<24 位：大写+数字+符号>`,
  ]);
});

void test('工具结果：每个字符串对着自己的原文；数目对不上就不写头尾', () => {
  const input = { file_path: '/a/notes.txt' };
  const original = { content: [{ text: `GH=${FAKE_TOKEN}` }, { text: `x: ${FAKE_TOKEN}` }] };
  const masked = { content: [{ text: `GH=${MASKED_TOKEN}` }, { text: `x: ${MASKED_TOKEN}` }] };
  assert.deepEqual(toToolRecord('pi', 'read', input, original, masked).maskedLines, [
    `GH=${MASKED_TOKEN}<40 位：小写+大写+数字+符号，ghp_…3zA5>`,
    `x: ${MASKED_TOKEN}<40 位：小写+大写+数字+符号，ghp_…3zA5>`,
  ]);
  assert.deepEqual(toToolRecord('pi', 'read', input, `GH=${FAKE_TOKEN}`, masked).maskedLines, [
    `GH=${MASKED_TOKEN}`,
    `x: ${MASKED_TOKEN}`,
  ]);
});

void test('记次数和行', () => {
  const log = new ReadLog();
  log.add(`GH=${MASKED_TOKEN}\nDB=${MASKED_VALUE}\n`);
  log.add(`DB_PASSWORD=${PLAIN_PASSWORD}\n"apiKey": "Abcdefgh12345678"\ntoken: string\nport=3000`);
  const { masked, candidates, maskedLines, candidateLines } = log.toRecord('claude', 'Bash', '');
  assert.deepEqual(masked, { 'secret:github': 1, 'secret:value': 1 });
  assert.equal(candidates, 2);
  assert.deepEqual(maskedLines, [`GH=${MASKED_TOKEN}`, `DB=${MASKED_VALUE}`]);
  assert.deepEqual(candidateLines, [
    'DB_PASSWORD=<21 位：小写+符号，co…ry>',
    '"apiKey": "<16 位：小写+大写+数字，Ab…78>"',
  ]);
});

void test('没遮的值认全了没有：没引号的要到行尾，有引号的要紧跟同一种引号', () => {
  // 参数依次是：这一行里值前面的内容、认出的值、值后面的内容
  assert.equal(isWholeValue('=', 'abcdefgh', ''), true);
  assert.equal(isWholeValue(': ', 'abcdefgh', ' \r'), true);
  assert.equal(isWholeValue('="', 'abcdefgh', '"'), true);
  assert.equal(isWholeValue("='", 'abcdefgh', "'  # 备注"), true);
  assert.equal(isWholeValue('": "', 'abcdefgh', '",'), true);
  assert.equal(isWholeValue('":"', 'abcdefgh', '"}'), true);
  assert.equal(isWholeValue('="', 'abcdefgh', '" user=bob'), true);
  // 整个赋值外面还有一层引号
  assert.equal(isWholeValue('echo "name=', 'abcdefgh', '"'), true);

  // 前面没有开着的引号，行尾那个引号是值自己的
  assert.equal(isWholeValue('=', 'abcdefgh', "'"), false);
  assert.equal(isWholeValue('"a": "b", name=', 'abcdefgh', '"'), false);
  // 引号里有空格、有另一种引号，引号后面还连着字
  assert.equal(isWholeValue('="', 'abcdefgh', ' more"'), false);
  assert.equal(isWholeValue('="', 'abcdefgh', `'more"`), false);
  assert.equal(isWholeValue('="', 'abcdefgh', '"more'), false);
  // 引号后面接着拼另一段
  assert.equal(isWholeValue(' = "', 'abcdefgh', '" + "more";'), false);
  assert.equal(isWholeValue(' = "', 'abcdefgh', '" "more"'), false);
  // 引号是转义的，或者一直没合上
  assert.equal(isWholeValue('="', 'abcdefgh\\', '"more"'), false);
  assert.equal(isWholeValue('="', 'abcdefgh', ''), false);
  // 没引号，后面还有内容
  assert.equal(isWholeValue('=', 'abcdefgh', ' more'), false);
  assert.equal(isWholeValue('=', 'abcdefgh', '"more'), false);
  assert.equal(isWholeValue('=', 'abcdefgh', '" more'), false);
  assert.equal(isWholeValue('=', 'abcdefgh', '$more'), false);
  assert.equal(isWholeValue('=', 'abcdefgh', 'more'), false);
});

/** 一行没遮的内容在日志里写成什么样 */
function toCandidateLine(line: string): string | undefined {
  const log = new ReadLog();
  log.add(line);
  return log.toRecord('claude', 'Bash', '').candidateLines[0];
}

void test('没遮的值认全了才写头尾', () => {
  const ends = '<21 位：小写+符号，co…ry>';
  assert.equal(
    toCandidateLine(`export API_TOKEN=${PLAIN_PASSWORD} \r`),
    `export API_TOKEN=${ends}`,
  );
  assert.equal(toCandidateLine(`API_TOKEN='${PLAIN_PASSWORD}'  `), `API_TOKEN='${ends}'`);
  assert.equal(toCandidateLine(`"api_token":"${PLAIN_PASSWORD}"}`), `"api_token":"${ends}"}`);
  assert.equal(toCandidateLine(`echo "api_token=${PLAIN_PASSWORD}"`), `echo "api_token=${ends}"`);
});

void test('没遮的值不写头尾：只认出半截、不是单独一个值、或只看到行的开头一段', () => {
  const plain = '<21 位：小写+符号>';
  assert.equal(toCandidateLine(`API_TOKEN="${PLAIN_PASSWORD} more"`), `API_TOKEN="${plain} more"`);
  assert.equal(
    toCandidateLine(`curl --data api_token=${PLAIN_PASSWORD} -v`),
    `curl --data api_token=${plain} -v`,
  );
  assert.equal(toCandidateLine(`API_TOKEN=${PLAIN_PASSWORD}'`), `API_TOKEN=${plain}'`);
  assert.equal(
    toCandidateLine(`const apiKey = "${PLAIN_PASSWORD}" + "tail";`),
    `const apiKey = "${plain}" + "tail";`,
  );
  assert.equal(
    toCandidateLine(`API_TOKEN=${PLAIN_PASSWORD}:${PLAIN_PASSWORD}`),
    'API_TOKEN=<43 位：小写+符号>',
  );
  // 只扫每行开头 5000 个字符，值正好被截在那里
  assert.equal(
    toCandidateLine(`${' '.repeat(4973)}API_TOKEN=${PLAIN_PASSWORD}${PLAIN_PASSWORD}`),
    'API_TOKEN=<17 位：小写+符号>',
  );
});

void test('命令里的密钥也不留', () => {
  const command = `curl -H 'x: ${FAKE_TOKEN}' --data password=${PLAIN_PASSWORD}`;
  const { source } = new ReadLog().toRecord('claude', 'Bash', command);
  assert.equal(source, `curl -H 'x: ${MASKED_TOKEN}' --data password=<21 位：小写+符号>`);
});

function runShell(command: string, directory: string): string {
  const env: NodeJS.ProcessEnv = { ...process.env, READGATOR_STATE_DIR: directory };
  delete env.CLAUDE_PROJECT_DIR;
  const { stdout } = spawnSync(path.join(ROOT, 'bin/claude-shell'), [command], {
    encoding: 'utf8',
    env,
  });
  return stdout;
}

void test('遮过的行里，没有名字的长串也不留', () => {
  const log = new ReadLog();
  log.add(`GH=${MASKED_TOKEN} ${PLAIN_PASSWORD}`);
  // 同一行里没遮、名字像密钥的值，认全了照样写头尾
  log.add(`GH=${MASKED_TOKEN} api_token=${PLAIN_PASSWORD}`);
  assert.deepEqual(log.toRecord('claude', 'Bash', '').maskedLines, [
    `GH=${MASKED_TOKEN} <21 位：小写+符号>`,
    `GH=${MASKED_TOKEN} api_token=<21 位：小写+符号，co…ry>`,
  ]);
});

void test('没建密钥就不记，也不建目录里的文件', () => {
  const directory = makeDirectory();
  assert.equal(runShell('echo ok', directory), 'ok\n');
  assert.deepEqual(readdirSync(directory), []);
});

void test('日志写不成时命令照常', () => {
  const directory = makeDirectory();
  writeFileSync(path.join(directory, 'public.pem'), 'broken');
  assert.equal(runShell('echo ok', directory), 'ok\n');
});

/** 像 Pi 那样调扩展的 tool_result，日志写到 directory */
function recordWithPi(directory: string, content: string): void {
  const handlers = new Map<string, (event: object) => unknown>();
  readGator({
    on(name: string, handler: (event: never) => unknown): void {
      handlers.set(name, handler as (event: object) => unknown);
    },
  });
  const before = process.env.READGATOR_STATE_DIR;
  process.env.READGATOR_STATE_DIR = directory;
  try {
    handlers.get('tool_result')?.({
      toolName: 'read',
      input: { file_path: '/a/notes.txt' },
      content,
    });
  } finally {
    if (before === undefined) {
      delete process.env.READGATOR_STATE_DIR;
    } else {
      process.env.READGATOR_STATE_DIR = before;
    }
  }
}

const hasEnclave =
  process.platform === 'darwin' && process.arch === 'arm64' && existsSync('/usr/bin/swift');

void test('写进去的是密文，用本机私钥解得开；过期的日志会删', { skip: !hasEnclave }, () => {
  const directory = makeDirectory();
  const created = spawnSync('/usr/bin/swift', [ENCLAVE, 'create', directory, 'no-owner'], {
    encoding: 'utf8',
  });
  assert.equal(created.status, 0, created.stderr);
  writeFileSync(path.join(directory, 'reads-2020-01-01.log'), '');
  // 后台进程还没结束，这次也要已经记下
  runShell(`echo GH=${FAKE_TOKEN}; sleep 20 &`, directory);
  const env = { ...process.env, READGATOR_STATE_DIR: directory };
  const event = {
    tool_name: 'Read',
    tool_input: { file_path: '/a/.env' },
    tool_response: `DB=${PLAIN_PASSWORD}`,
  };
  spawnSync(path.join(ROOT, 'bin/hook'), ['codex', 'after'], { env, input: JSON.stringify(event) });
  recordWithPi(directory, `GH=${FAKE_TOKEN}`);

  const logs = readdirSync(directory).filter((name) => name.startsWith('reads-'));
  assert.equal(logs.length, 1);
  const text = readFileSync(path.join(directory, logs[0] ?? ''), 'utf8');
  assert.match(text, /^(?:[\w+/=]+\n){3}$/);

  const opened = spawnSync('/usr/bin/swift', [ENCLAVE, 'open', directory], { encoding: 'utf8' });
  assert.equal(opened.status, 0, opened.stderr);
  const records = opened.stdout
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line) as ReadRecord);
  assert.deepEqual(
    records.map(({ agent, tool, source, maskedLines }) => ({ agent, tool, source, maskedLines })),
    [
      {
        agent: 'claude',
        tool: 'Bash',
        source: `echo GH=${MASKED_TOKEN}; sleep 20 &`,
        maskedLines: [`GH=${MASKED_TOKEN}<40 位：小写+大写+数字+符号，ghp_…3zA5>`],
      },
      {
        agent: 'codex',
        tool: 'Read',
        source: '/a/.env',
        maskedLines: [`DB=${MASKED_VALUE}<21 位：小写+符号，co…ry>`],
      },
      {
        agent: 'pi',
        tool: 'read',
        source: '/a/notes.txt',
        maskedLines: [`GH=${MASKED_TOKEN}<40 位：小写+大写+数字+符号，ghp_…3zA5>`],
      },
    ],
  );
  const report = spawnSync(path.join(ROOT, 'bin/report'), { encoding: 'utf8', env });
  assert.match(report.stdout, /claude：读取 1 次，遮了 1 处/);
  const sampled = spawnSync(path.join(ROOT, 'bin/report'), ['5'], { encoding: 'utf8', env });
  assert.match(sampled.stderr, /只能在你自己的终端里跑/);
});

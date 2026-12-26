import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { OriginalLines } from './original-lines.ts';
import { describeValue, ReadLog, type ReadRecord } from './read-log.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';

const ROOT = path.join(import.meta.dirname, '..');
const ENCLAVE = path.join(import.meta.dirname, 'enclave.swift');

function makeDirectory(): string {
  return mkdtempSync(path.join(tmpdir(), 'readgator-log-'));
}

void test('值只写几位、有哪些字符、头尾各几个；不到 8 位的不露', () => {
  assert.equal(describeValue('Abcdefgh12345678'), '<16 位：小写+大写+数字，Ab…78>');
  assert.equal(describeValue(FAKE_TOKEN), '<40 位：小写+大写+数字+符号，ghp_…3zA5>');
  assert.equal(describeValue('1234567'), '<7 位：数字>');
});

void test('给了原文，遮过的行写上每个值的样子', () => {
  const originals = new OriginalLines();
  originals.push(`GH=${FAKE_TOKEN}\n"db": "${PLAIN_PASSWORD}",\n`);
  originals.push(`PIN=1234567\nOLD=${MASKED_TOKEN}\n`);
  const log = new ReadLog();
  log.add(`GH=${MASKED_TOKEN}\n"db": ${MASKED_VALUE}\n`, originals);
  log.add(`PIN=${MASKED_VALUE}\nOLD=${MASKED_TOKEN}\n`, originals);
  assert.deepEqual(log.toRecord('claude', 'Bash', '').maskedLines, [
    `GH=${MASKED_TOKEN}<40 位：小写+大写+数字+符号，ghp_…3zA5>`,
    `"db": ${MASKED_VALUE}<21 位：小写+符号，co…ry>`,
    `PIN=${MASKED_VALUE}<7 位：数字>`,
    `OLD=${MASKED_TOKEN}<原文就是占位符>`,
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

void test('命令里的密钥也不留', () => {
  const command = `curl -H 'x: ${FAKE_TOKEN}' --data password=${PLAIN_PASSWORD}`;
  const { source } = new ReadLog().toRecord('claude', 'Bash', command);
  assert.equal(source, `curl -H 'x: ${MASKED_TOKEN}' --data password=<21 位：小写+符号，co…ry>`);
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
  assert.deepEqual(log.toRecord('claude', 'Bash', '').maskedLines, [
    `GH=${MASKED_TOKEN} <21 位：小写+符号，co…ry>`,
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

  const logs = readdirSync(directory).filter((name) => name.startsWith('reads-'));
  assert.equal(logs.length, 1);
  const text = readFileSync(path.join(directory, logs[0] ?? ''), 'utf8');
  assert.match(text, /^(?:[\w+/=]+\n){2}$/);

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
    ],
  );
  const report = spawnSync(path.join(ROOT, 'bin/report'), { encoding: 'utf8', env });
  assert.match(report.stdout, /claude：读取 1 次，遮了 1 处/);
  const sampled = spawnSync(path.join(ROOT, 'bin/report'), ['5'], { encoding: 'utf8', env });
  assert.match(sampled.stderr, /只能在你自己的终端里跑/);
});

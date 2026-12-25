// 从 bin/ 的入口跑真实进程。
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';

import { HIDDEN } from './mask.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';

const BIN = path.join(import.meta.dirname, '../bin');
const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
writeFileSync(path.join(directory, 'token.txt'), `before\nGH=${FAKE_TOKEN}\nafter\n`);
writeFileSync(path.join(directory, '.env'), `PORT=3000\nDB=${PLAIN_PASSWORD}\n`);

/** 一启动就失败的 node */
const brokenPath = mkdtempSync(path.join(tmpdir(), 'readgator-node-'));
writeFileSync(path.join(brokenPath, 'node'), '#!/bin/sh\nexit 1\n');
chmodSync(path.join(brokenPath, 'node'), 0o755);

const baseEnv = { ...process.env };
delete baseEnv.CLAUDE_PROJECT_DIR;
// 测试不写进真实的读取日志
baseEnv.READGATOR_STATE_DIR = directory;

interface ShellResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function runShell(command: string, env: NodeJS.ProcessEnv = {}): ShellResult {
  const { status, stdout, stderr } = spawnSync(path.join(BIN, 'claude-shell'), [command], {
    cwd: directory,
    encoding: 'utf8',
    env: { ...baseEnv, ...env },
  });
  return { status, stdout, stderr };
}

void test('命令输出：标准输出与标准错误都遮住，退出码保留', () => {
  assert.deepEqual(runShell('cat token.txt; cat token.txt >&2; exit 3'), {
    status: 3,
    stdout: `before\nGH=${MASKED_TOKEN}\nafter\n`,
    stderr: `before\nGH=${MASKED_TOKEN}\nafter\n`,
  });
});

void test('命令读 .env：值全部遮住，错误信息照常显示', () => {
  const { stdout, stderr } = runShell('cat .env; cat none');
  assert.match(stdout, new RegExp(`^PORT=${MASKED_VALUE}\nDB=${MASKED_VALUE}\n\\[readGator\\]`));
  assert.match(stderr, /No such file/);
});

void test('加载 .env 的命令，输出照常显示', () => {
  assert.equal(runShell('. ./.env; echo "port $PORT"').stdout, 'port 3000\n');
});

void test('转到标准错误的 .env 内容也遮住', () => {
  const { stderr } = runShell('cat .env >&2');
  assert.ok(stderr.includes(`DB=${MASKED_VALUE}`));
  assert.ok(!stderr.includes(PLAIN_PASSWORD));
});

void test('有后台进程占着输出时，前面攒着的内容照样放出来', () => {
  assert.match(runShell('cat .env; sleep 1 &').stdout, new RegExp(`DB=${MASKED_VALUE}`));
  assert.equal(runShell("printf 'no newline'; sleep 1 &").stdout, 'no newline');
});

void test('命令要把占位符写进文件时不执行', () => {
  const { status, stderr } = runShell(`echo "DB=${MASKED_VALUE}" > .env`);
  assert.equal(status, 1);
  assert.match(stderr, /readGator/);
  assert.ok(readFileSync(path.join(directory, '.env'), 'utf8').includes(PLAIN_PASSWORD));
});

void test('被信号终止时退出码是 128 + 信号编号', () => {
  assert.equal(runShell('kill -9 $$').status, 137);
});

void test('后台进程不让命令卡住，它之后的输出仍然遮住', async () => {
  const file = path.join(directory, 'background.txt');
  const output = openSync(file, 'w');
  const startedAt = Date.now();
  spawnSync(path.join(BIN, 'claude-shell'), ['(sleep 2; cat token.txt) & echo now'], {
    cwd: directory,
    env: baseEnv,
    stdio: ['ignore', output, output],
  });
  assert.ok(Date.now() - startedAt < 1900);
  assert.equal(readFileSync(file, 'utf8'), 'now\n');
  await sleep(3000);
  assert.equal(readFileSync(file, 'utf8'), `now\nbefore\nGH=${MASKED_TOKEN}\nafter\n`);
});

void test('hook 与 MCP 的启动命令原样执行；带 Bash 调用特征的仍然遮', () => {
  const env = { CLAUDE_PROJECT_DIR: directory };
  assert.ok(runShell('cat token.txt', env).stdout.includes(FAKE_TOKEN));
  assert.ok(!runShell('cat token.txt && pwd -P >| /dev/null', env).stdout.includes(FAKE_TOKEN));
});

void test('遮盖程序启动不了：命令不执行', () => {
  const marker = path.join(directory, 'executed');
  const { status, stdout } = runShell(`touch ${marker}; cat token.txt`, {
    PATH: `${brokenPath}:/usr/bin:/bin`,
  });
  assert.deepEqual({ status, stdout }, { status: 1, stdout: '' });
  assert.throws(() => readFileSync(marker));
});

interface HookResult {
  readonly status: number | null;
  readonly output: unknown;
}

function runHook(
  agent: string,
  event: object,
  env: NodeJS.ProcessEnv = {},
  phase = 'after',
): HookResult {
  const { status, stdout } = spawnSync(path.join(BIN, 'hook'), [agent, phase], {
    encoding: 'utf8',
    env: { ...baseEnv, ...env },
    input: JSON.stringify(event),
  });
  return { status, output: stdout === '' ? undefined : JSON.parse(stdout) };
}

const claudeEvent = {
  hook_event_name: 'PostToolUse',
  tool_name: 'mcp__probe__show',
  tool_input: {},
  tool_response: [{ type: 'text', text: FAKE_TOKEN }],
};
const codexEvent = {
  hook_event_name: 'PostToolUse',
  tool_name: 'Bash',
  tool_input: { command: 'cat .env' },
  tool_response: `DB=${PLAIN_PASSWORD}`,
};
const agyEvent = {
  hookEventName: 'PostToolUse',
  toolCall: { name: 'read_file', args: { Path: '/a/.env' } },
  result: `DB=${PLAIN_PASSWORD}`,
};

void test('三家的结果按各自的格式替换', () => {
  assert.deepEqual(runHook('claude', claudeEvent).output, {
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      updatedToolOutput: [{ type: 'text', text: MASKED_TOKEN }],
    },
  });
  assert.deepEqual(runHook('codex', codexEvent).output, {
    decision: 'block',
    reason: `DB=${MASKED_VALUE}`,
  });
  assert.deepEqual(runHook('agy', agyEvent).output, { overwriteResult: `DB=${MASKED_VALUE}` });
});

void test('没有密钥时不改结果', () => {
  assert.deepEqual(runHook('claude', { ...claudeEvent, tool_response: 'ok' }).output, {});
  assert.deepEqual(
    runHook('codex', { ...codexEvent, tool_input: {}, tool_response: 'ok' }).output,
    {},
  );
  assert.deepEqual(
    runHook('agy', { ...agyEvent, toolCall: { args: {} }, result: 'ok' }).output,
    {},
  );
});

void test('把占位符写进文件的调用被拒绝', () => {
  const event = {
    hook_event_name: 'PreToolUse',
    tool_name: 'Write',
    tool_input: { file_path: '/none', content: MASKED_VALUE },
  };
  for (const agent of ['claude', 'codex']) {
    assert.match(JSON.stringify(runHook(agent, event).output), /"permissionDecision":"deny"/);
  }
});

void test('遮盖程序启动不了：给出固定的已隐藏，不出现原文', () => {
  const env = { PATH: `${brokenPath}:/usr/bin:/bin` };
  const read = { ...claudeEvent, tool_name: 'Read' };
  for (const [agent, event] of [
    ['claude', claudeEvent],
    ['claude', read],
    ['codex', codexEvent],
    ['agy', agyEvent],
  ] as const) {
    assert.ok(JSON.stringify(runHook(agent, event, env).output).includes(HIDDEN), agent);
  }
});

void test('遮盖程序启动不了：工具执行前就拒绝，内容里提到别的事件名也一样', () => {
  const env = { PATH: `${brokenPath}:/usr/bin:/bin` };
  const event = { note: '"hook_event_name":"PostToolUse"' };
  for (const agent of ['claude', 'codex', 'agy']) {
    const { status, output } = runHook(agent, event, env, 'before');
    assert.equal(status, 0);
    assert.match(JSON.stringify(output), /"(?:permissionDecision|decision)":"deny"/, agent);
  }
});

// 由 bin/claude-shell 启动：执行 Claude Code 的一条 Bash 命令，遮盖输出，把退出码写到 3 号描述符。
import { spawn } from 'node:child_process';
import { closeSync, fstatSync, writeSync } from 'node:fs';
import { constants } from 'node:os';
import { pipeline } from 'node:stream/promises';

import { SecretStream, SensitiveFileStream } from './mask-stream.ts';
import { doesPrintSensitiveFile } from './sensitive-command.ts';

const EXIT_CODE_FD = 3;
/** 命令结束后，这么久没有新输出还没收完，说明有后台进程占着管道 */
const IDLE_MS = 300;
/** 后台进程一直在输出时，最多等这么久 */
const MAX_WAIT_MS = 5000;

/** 标准输出与标准错误指向同一处时合成一路，两者的先后顺序才不会乱 */
function isSameTarget(): boolean {
  const [out, error] = [fstatSync(1), fstatSync(2)];
  return out.dev === error.dev && out.ino === error.ino;
}

const command = process.argv[2] ?? '';
const isSensitive = doesPrintSensitiveFile(command);
const isMerged = !isSensitive && isSameTarget();
const shell = /\/(?:ba|z)sh$/.test(process.env.SHELL ?? '') ? process.env.SHELL : undefined;

const child = spawn(shell ?? '/bin/bash', ['-c', isMerged ? `exec 2>&1\n${command}` : command], {
  stdio: ['inherit', 'pipe', 'pipe'],
});
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
  process.on(signal, () => child.kill(signal));
}

const state = { lastOutputAt: 0, isReported: false };
for (const output of [child.stdout, child.stderr]) {
  output.on('data', () => {
    state.lastOutputAt = Date.now();
  });
}
const mask = isSensitive ? new SensitiveFileStream() : new SecretStream();
const drained = Promise.all([
  pipeline(child.stdout, mask, process.stdout, { end: false }),
  pipeline(child.stderr, new SecretStream(), process.stderr, { end: false }),
]);

const exitCode = await new Promise<number>((resolve, reject) => {
  child.on('error', reject);
  child.on('exit', (code, signal) => {
    resolve(code ?? 128 + constants.signals[signal ?? 'SIGTERM']);
  });
});

const exitedAt = Date.now();
/** 写出后外层 bin/claude-shell 立刻结束，agent 不用等后台进程；本进程留着继续遮它的输出 */
function reportExit(): void {
  if (!state.isReported) {
    state.isReported = true;
    writeSync(EXIT_CODE_FD, `${String(exitCode)}\n`);
    closeSync(EXIT_CODE_FD);
  }
}
const timer = setInterval(() => {
  const now = Date.now();
  if (now - Math.max(state.lastOutputAt, exitedAt) > IDLE_MS || now - exitedAt > MAX_WAIT_MS) {
    reportExit();
  }
}, 50);
await drained;
clearInterval(timer);
reportExit();

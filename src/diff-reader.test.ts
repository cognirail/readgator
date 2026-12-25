// diff 由真实的 git 生成。
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { text } from 'node:stream/consumers';
import { test } from 'node:test';

import { createFileLookup } from './file-lookup.ts';
import { SecretStream } from './mask-stream.ts';
import { MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';
import { maskToolResult } from './tool-result.ts';

const directory = mkdtempSync(path.join(tmpdir(), 'readgator-diff-'));

function git(...args: readonly string[]): string {
  const identity = ['-c', 'user.name=t', '-c', 'user.email=t@example.com'];
  const { stdout } = spawnSync('/usr/bin/git', [...identity, ...args], {
    cwd: directory,
    encoding: 'utf8',
  });
  return stdout;
}

function write(name: string, lines: readonly string[]): void {
  writeFileSync(path.join(directory, name), `${lines.join('\n')}\n`);
}

function commit(message: string): void {
  git('add', '-A');
  git('commit', '-qm', message);
}

const filler = Array.from({ length: 8 }, (_, index) => `    NAME_${String(index)}=x`);
const yaml = (value: string): string[] => ['stringData:', '  .env: |', ...filler, value];

git('init', '-q', '-b', 'main');
write('app.secret.yaml', yaml(`    DB=old-${PLAIN_PASSWORD}`));
write('.env', [`FIRST=${PLAIN_PASSWORD}`, ...filler, 'LAST=1']);
write('z.ts', ['const a = 1;', 'const b = 2;']);
commit('one');
write('app.secret.yaml', yaml(`    DB=new-${PLAIN_PASSWORD}`));
write('.env', [`FIRST=${PLAIN_PASSWORD}`, ...filler, `LAST=${PLAIN_PASSWORD}`]);
write('z.ts', ['const a = 1;', 'const b: number = 3;']);
commit('two');

const mask = (output: string): string => maskToolResult({}, output) as string;

void test('没点名文件的 git show：敏感文件的行遮住值，别的文件和提交信息不变', () => {
  const masked = mask(git('show'));
  assert.ok(!masked.includes(PLAIN_PASSWORD), masked);
  assert.ok(masked.includes(`-    DB=${MASKED_VALUE}\n+    DB=${MASKED_VALUE}\n`), masked);
  assert.ok(masked.includes(' const a = 1;\n-const b = 2;\n+const b: number = 3;\n'), masked);
  assert.ok(masked.includes('    two\n'), masked);
});

void test('git 接在 @@ 后面的那一行也遮', () => {
  const diff = git('diff', '-U0', 'HEAD~1');
  assert.match(diff, new RegExp(`@@ FIRST=${PLAIN_PASSWORD}`));
  assert.ok(!mask(diff).includes(PLAIN_PASSWORD));
});

void test('各种产出 diff 的写法', () => {
  for (const args of [
    ['log', '-p'],
    ['log', '-p', '--reverse', '--format=%s'],
    ['show', '--color=always'],
    ['diff', '--no-prefix', 'HEAD~1'],
    ['format-patch', '--stdout', '--root', 'HEAD'],
  ]) {
    const output = git(...args);
    assert.ok(output.includes(PLAIN_PASSWORD), args.join(' '));
    assert.ok(!mask(output).includes(PLAIN_PASSWORD), args.join(' '));
  }
});

void test('合并提交的 diff', () => {
  git('checkout', '-qb', 'side', 'HEAD~1');
  write('app.secret.yaml', yaml(`    DB=side-${PLAIN_PASSWORD}`));
  commit('side');
  git('checkout', '-q', 'main');
  git('merge', '-q', 'side');
  write('app.secret.yaml', yaml(`    DB=merged-${PLAIN_PASSWORD}`));
  commit('merge');
  const diff = git('show');
  assert.match(diff, /^@@@ /m);
  assert.ok(diff.includes(PLAIN_PASSWORD));
  assert.ok(!mask(diff).includes(PLAIN_PASSWORD));
});

void test('diff 之后别的命令的输出照常显示', () => {
  const diff = git('diff', 'HEAD~1', '--', 'app.secret.yaml');
  const after = '-rw-r--r--  1 me  staff  12 a.ts\n+ done: ok\n';
  assert.ok(mask(diff + after).endsWith(after));
});

void test('输出分成小块到达时一样遮', async () => {
  const bytes = Buffer.from(git('log', '-p'));
  const pieces = Array.from({ length: Math.ceil(bytes.length / 7) }, (_, index) =>
    bytes.subarray(index * 7, index * 7 + 7),
  );
  const stream = new SecretStream(createFileLookup());
  const output = await text(Readable.from(pieces).pipe(stream));
  assert.ok(output.includes(`DB=${MASKED_VALUE}`));
  assert.ok(!output.includes(PLAIN_PASSWORD));
});

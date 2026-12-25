import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { HIDDEN } from './mask.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';
import { findPlaceholderWrite, maskToolResult } from './tool-result.ts';

function readResult(filePath: string, content: string): object {
  return { type: 'text', file: { filePath, content, numLines: 1, startLine: 1, totalLines: 1 } };
}

void test('普通文件只遮密钥，结构与其他内容不变', () => {
  assert.deepEqual(
    maskToolResult(
      { file_path: '/a/app.ts' },
      readResult('/a/app.ts', `const t = "${FAKE_TOKEN}"; // ok`),
    ),
    readResult('/a/app.ts', `const t = "${MASKED_TOKEN}"; // ok`),
  );
});

void test('.env 遮住全部值，只留名字', () => {
  assert.deepEqual(
    maskToolResult(
      { file_path: '/a/.env' },
      readResult('/a/.env', `PORT=3000\nDB=${PLAIN_PASSWORD}`),
    ),
    readResult('/a/.env', `PORT=${MASKED_VALUE}\nDB=${MASKED_VALUE}`),
  );
});

void test('搜索结果里来自 .env 的行遮住值，其他行不变', () => {
  const content = ['src/a.ts:3:const DB = 1', `app/.env:2:DB=${PLAIN_PASSWORD}`].join('\n');
  assert.deepEqual(maskToolResult({ pattern: 'DB' }, { mode: 'content', content }), {
    mode: 'content',
    content: ['src/a.ts:3:const DB = 1', `app/.env:2:DB=${MASKED_VALUE}`].join('\n'),
  });
});

void test('MCP 结果：文字遮住，图片数据不动', () => {
  const image = { type: 'image', data: 'QUJD'.repeat(100), mimeType: 'image/png' };
  assert.deepEqual(maskToolResult({}, [{ type: 'text', text: FAKE_TOKEN }, image]), [
    { type: 'text', text: MASKED_TOKEN },
    image,
  ]);
});

void test('data 字段里是普通文字时照样遮', () => {
  assert.deepEqual(maskToolResult({}, { data: FAKE_TOKEN }), { data: MASKED_TOKEN });
});

void test('遮盖过程出错时全部隐藏', () => {
  const broken = {
    get file_path(): string {
      throw new Error('broken');
    },
  };
  assert.deepEqual(maskToolResult(broken, readResult('/a', FAKE_TOKEN)), readResult('/a', HIDDEN));
});

void test('写入内容带占位符时拒绝；文件里本来就有时放行', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
  const file = path.join(directory, 'app.env');
  const input = { file_path: file, content: `DB=${MASKED_VALUE}` };
  writeFileSync(file, `DB=${PLAIN_PASSWORD}`);
  assert.match(findPlaceholderWrite(input) ?? '', new RegExp(MASKED_VALUE));
  writeFileSync(file, `说明：${MASKED_VALUE}`);
  assert.equal(findPlaceholderWrite(input), undefined);
});

void test('只有被替换的旧文字带占位符时不拒绝', () => {
  assert.equal(
    findPlaceholderWrite({ file_path: '/none', old_string: MASKED_VALUE, new_string: 'x' }),
    undefined,
  );
});

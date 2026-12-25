import assert from 'node:assert/strict';
import { test } from 'node:test';

import { HIDDEN } from './mask.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';
import { maskToolResult } from './tool-result.ts';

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

void test('搜索结果的各种行首', () => {
  const escape = String.fromCodePoint(27);
  const prefixes = [
    'HEAD:.env:3:',
    'origin/main:app/.env:',
    'credentials:3:',
    '.env-',
    '.env-12-',
    'my app/.env:3:',
    '/srv/a-1-b/.env:3:',
  ];
  for (const prefix of prefixes) {
    assert.equal(
      maskToolResult({}, `${prefix}DB=${PLAIN_PASSWORD}`),
      `${prefix}DB=${MASKED_VALUE}`,
      prefix,
    );
  }
  assert.equal(
    maskToolResult(
      {},
      `${escape}[35m.env${escape}[m:${escape}[32m3${escape}[m:DB=${PLAIN_PASSWORD}`,
    ),
    `.env:3:DB=${MASKED_VALUE}`,
  );
});

void test('没有行号的敏感文件搜索结果也遮住值', () => {
  const lines = [
    `terraform.tfvars-db_password = "${PLAIN_PASSWORD}"`,
    `.aws/credentials-aws_secret_access_key = ${PLAIN_PASSWORD}`,
    `.env-export DB_PASSWORD=${PLAIN_PASSWORD}`,
    `secrets.yaml-  password: ${PLAIN_PASSWORD}`,
    `credentials:aws_secret_access_key = ${PLAIN_PASSWORD}`,
    `my app/.env:DB_PASSWORD=${PLAIN_PASSWORD}`,
    `.env-local:DB_PASSWORD=${PLAIN_PASSWORD}`,
  ];
  const masked = maskToolResult({}, lines.join('\n')) as string;
  assert.equal(
    masked,
    [
      `terraform.tfvars-db_password = ${MASKED_VALUE}`,
      `.aws/credentials-aws_secret_access_key = ${MASKED_VALUE}`,
      `.env-export DB_PASSWORD=${MASKED_VALUE}`,
      `secrets.yaml-  password: ${MASKED_VALUE}`,
      `credentials:aws_secret_access_key = ${MASKED_VALUE}`,
      `my app/.env:DB_PASSWORD=${MASKED_VALUE}`,
      `.env-local:DB_PASSWORD=${MASKED_VALUE}`,
    ].join('\n'),
  );
});

void test('看起来像分隔符、但不是敏感文件搜索结果的行不变', () => {
  const text = [
    "    credentials: 'include',",
    'process.env.HOME',
    'vite.env.d.ts:3:interface X {}',
    'see docs/env.md: hello',
    'http://localhost:3000/a-b',
    'cat: .env: No such file or directory',
    'cat: app/.env: No such file or directory',
    'loaded .env: ok',
    '- .env: 本地配置',
    'credentials: include',
    'src/credentials-provider.ts:  const x = 1',
    'src/credentials-provider.ts:export const x = 1',
    'src/secrets-store.ts-  return a;',
    'k8s/secrets-store.yaml',
    "import x from '@aws-sdk/credential-providers';",
    '"@aws-sdk/credential-providers": "^3.1.0",',
    'node_modules/@aws-sdk/credential-provider-ini/package.json:  "name": "x"',
  ].join('\n');
  assert.equal(maskToolResult({}, text), text);
});

void test('不是搜索结果的行不变', () => {
  const text = [
    '.env.local',
    '-rw-r--r--  1 me  staff  12 .env-local',
    '12:30:45 loaded .env',
    'docs/a.md:3:see .env',
    'const secret = 1;',
  ].join('\n');
  assert.equal(maskToolResult({}, text), text);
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

void test('data 字段是一长串令牌、旁边没写类型时，按普通文字处理', () => {
  const data = `${FAKE_TOKEN}/${'QUJD'.repeat(100)}`;
  assert.notDeepEqual(maskToolResult({}, { data }), { data });
});

void test('遮盖过程出错时全部隐藏', () => {
  const broken = {
    get file_path(): string {
      throw new Error('broken');
    },
  };
  assert.deepEqual(maskToolResult(broken, readResult('/a', FAKE_TOKEN)), readResult('/a', HIDDEN));
});

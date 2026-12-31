import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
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
    `kubeconfig:    token: ${PLAIN_PASSWORD}`,
    `credentials:aws_secret_access_key = ${PLAIN_PASSWORD}`,
    `my app/.env:DB_PASSWORD=${PLAIN_PASSWORD}`,
    `.env-local:DB_PASSWORD=${PLAIN_PASSWORD}`,
    `secrets.yaml-  password: ${PLAIN_PASSWORD}`,
  ];
  const masked = maskToolResult({}, lines.join('\n')) as string;
  assert.equal(
    masked,
    [
      `terraform.tfvars-db_password = ${MASKED_VALUE}`,
      `.aws/credentials-aws_secret_access_key = ${MASKED_VALUE}`,
      `.env-export DB_PASSWORD=${MASKED_VALUE}`,
      `kubeconfig:    token: ${MASKED_VALUE}`,
      `credentials:aws_secret_access_key = ${MASKED_VALUE}`,
      `my app/.env:DB_PASSWORD=${MASKED_VALUE}`,
      `.env-local:DB_PASSWORD=${MASKED_VALUE}`,
      `secrets.yaml-  password: ${MASKED_VALUE}`,
    ].join('\n'),
  );
});

void test('磁盘上有这个敏感文件时，没有行号的行不管写成什么样都遮', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
  mkdirSync(path.join(directory, '.m2'));
  const lines = [
    ['.npmrc', `-//registry.npmjs.org/:_authToken=${PLAIN_PASSWORD}`],
    ['.npmrc', `://registry.npmjs.org/:_authToken=${PLAIN_PASSWORD}`],
    ['secrets.json', `-  "db.password": "${PLAIN_PASSWORD}"`],
    ['secrets.json', `-"password":"${PLAIN_PASSWORD}"`],
    ['secrets.yaml', `-  - password: ${PLAIN_PASSWORD}`],
    ['.env', `-# DB_PASSWORD=${PLAIN_PASSWORD}`],
    ['.netrc', `-machine api.example.com login alice password ${PLAIN_PASSWORD}`],
    ['.pgpass', `-localhost:5432:mydb:myuser:${PLAIN_PASSWORD}`],
    ['.m2/settings.xml', `-      <password>${PLAIN_PASSWORD}</password>`],
    ['kubeconfig', `:    password: ${PLAIN_PASSWORD}`],
    ['secrets', `:  password: ${PLAIN_PASSWORD}`],
    ['.netrc', `: password ${PLAIN_PASSWORD}`],
    ['secrets.json', `: "db.password": "${PLAIN_PASSWORD}"`],
    ['secrets.yaml', `: - password: ${PLAIN_PASSWORD}`],
    ['.env', `: # DB_PASSWORD=${PLAIN_PASSWORD}`],
  ] as const;
  for (const [name, rest] of lines) {
    writeFileSync(path.join(directory, name), '');
    const text = `${name}${rest}`;
    const masked = maskToolResult({ command: `cd "${directory}" && rg -C2 x` }, text) as string;
    assert.ok(!masked.includes(PLAIN_PASSWORD), masked);
    assert.ok(masked.startsWith(name + rest.slice(0, 1)), masked);
  }
  const messages = [
    'secrets.json: Unexpected token } in JSON at position 42',
    '.env: No such file or directory',
    '.env-example has default PORT=3000',
    '.env-check failed: host=localhost',
    '.env-docs/README.md: title: Setup Guide',
  ].join('\n');
  assert.equal(maskToolResult({ command: `cd ${directory}; node a.js` }, messages), messages);
});

void test('切换目录的各种写法都认得', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
  mkdirSync(path.join(directory, 'my app'));
  for (const file of ['.npmrc', 'my app/.npmrc']) {
    writeFileSync(path.join(directory, file), '');
  }
  const line = `.npmrc://registry.npmjs.org/:_authToken=${PLAIN_PASSWORD}`;
  const commands = [
    `cd -P ${directory} && rg x`,
    `cd -- ${directory} && rg x`,
    `pushd ${directory} && rg x`,
    `git -C ${directory} grep x`,
    String.raw`cd ${directory}/my\ app && rg x`,
    `cd "${directory}/my app" && rg x`,
  ];
  for (const command of commands) {
    const masked = maskToolResult({ command }, line) as string;
    assert.ok(!masked.includes(PLAIN_PASSWORD), command);
  }
  const home = process.env.HOME;
  process.env.HOME = directory;
  const masked = maskToolResult({ command: 'cd && rg x' }, line) as string;
  process.env.HOME = home;
  assert.ok(!masked.includes(PLAIN_PASSWORD), 'cd');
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
    '    let p = aws_sdk::credentials::DefaultProvider::new();',
    '    crate::secrets::load()?;',
    '    "url": "https://secretmanager.googleapis.com/v1/projects/p/secrets:list",',
    "fetch('http://secrets:8080/health')",
    '      - ./.env:/app/.env:ro',
    'docker run -v ./local.env:/app/.env:ro node app.js',
    'implementation("com.example:secrets:1.2.3")',
    'Failed to load config/secrets.yaml: missing required field host',
    'Error reading ~/.kube/config: permission denied',
    'docker pull ghcr.io/org/secrets:v1.2.3',
    'secrets.json: Unexpected token } in JSON at position 42',
    'secret-manager: failed to connect to vault',
    'bin/credential-helper: command not found',
    'credentials-provider: Token expired',
    'credentials: error: permission denied',
    'credentials: mode=read-only',
    'secrets: status: ok',
    'kubeconfig: context: dev-cluster',
    '    "scan:secrets:history": "docker run --rm gitleaks git /repo",',
    '23:    "scan:secrets:history": "docker run --rm gitleaks git /repo",',
    "  'scan:secrets:history': 'gitleaks git',",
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

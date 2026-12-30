import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { maskNamedSecrets } from './named-secret.ts';
import { findPlaceholderWrite } from './placeholder-write.ts';
import { FAKE_RANDOM, MASKED_VALUE } from './testing/fake-secret.ts';
import { maskToolResult } from './tool-result.ts';

function toSecretDiff(value: string): string {
  return [
    `-            "secretAccessKey": "${value}"`,
    `+            "secretAccessKey": "${value}"`,
    `+  DB_PASSWORD: ${value}`,
    `+  pineconeApiKey: '${value}',`,
  ].join('\n');
}

void test('文件名被 grep 滤掉的 Secret diff，不管哪家的值都遮住', () => {
  assert.equal(
    maskToolResult({ command: 'git diff -U0 | grep "^[+-] "' }, toSecretDiff(FAKE_RANDOM)),
    toSecretDiff(MASKED_VALUE),
  );
});

void test('各种写法都遮，名字和后面的内容不变', () => {
  const templates = [
    'export CLIENT_SECRET=<>',
    'token = "<>" # 备注',
    "{ 'x-api-key': '<>', a: 1 }",
    String.raw`{\"private_key\":\"<>\",\"a\":1}`,
    'https://a.com/cb?access_token=<>&page=2',
    '12:  password => `<>`;',
    'secretKey := "<>"',
    'api_key          =          "<>"',
    "const apiKey: string = '<>';",
    'API_KEY: str = "<>"',
    'const apiKey string = "<>"',
    'curl --password <> --user a',
    "tool --api-key '<>'",
    'tokenUrl: https://a.com/p?access_token=<>',
    'api.key=<>',
    'private key: <>',
    '"Secret Access Key": "<>"',
    'Secret Key = <>',
    'apiKeys: ["<>"]',
    "API_KEYS = [ '<>', 'short', '<>' ]",
    'apiKeys: [["<>", "<>"]]',
    'tokens: [{"value":"<>"}, short]',
    'apiKeys: ["<>", createAccessTokenForUser2()]',
    String.raw`{\"tokens\":[\"<>\",\"<>\"]}`,
    "const apiKey = process.env.API_KEY || '<>';",
    'const token = options.token ?? "<>";',
    'token: "Bearer <>"',
    'curl -H "Authorization: Bearer <>" https://a.com',
    'authorization: Basic <>',
  ];
  for (const template of templates) {
    assert.equal(
      maskNamedSecrets(template.split('<>').join(FAKE_RANDOM)),
      template.split('<>').join(MASKED_VALUE),
    );
  }
});

function paint(text: string): string {
  return `\u{1B}[01;31m${text}\u{1B}[0m`;
}

void test('名字或值带颜色码也遮；没有要遮的行，颜色码留着', () => {
  for (const [line, masked] of [
    [`${paint('API_KEY')}=${FAKE_RANDOM}`, `API_KEY=${MASKED_VALUE}`],
    [`API_KEY=${paint(FAKE_RANDOM)}`, `API_KEY=${MASKED_VALUE}`],
    [`DB_${paint('PASSWORD')}: ${FAKE_RANDOM}`, `DB_PASSWORD: ${MASKED_VALUE}`],
  ]) {
    assert.equal(maskToolResult({}, line), masked);
  }
  const plain = `${paint('PORT')}=3000`;
  assert.equal(maskToolResult({}, plain), plain);
});

void test('随机串里有斜杠、加号、转义的斜杠，照样整个遮住', () => {
  for (const separator of ['/', '+', '//', String.raw`\/`]) {
    const value = [FAKE_RANDOM.slice(0, 9), FAKE_RANDOM.slice(9, 20), FAKE_RANDOM.slice(20)];
    assert.equal(
      maskNamedSecrets(`"secret": "${value.join(separator)}"`),
      `"secret": "${MASKED_VALUE}"`,
    );
  }
});

void test('带符号的密码也遮住', () => {
  for (const value of ['aB3$xK9#mP2!vL8@', '$aB3xK9,mP2;vL8qR5', 'q7^T(z4)R%w9*Lk2&']) {
    assert.equal(maskNamedSecrets(`password: "${value}"`), `password: "${MASKED_VALUE}"`);
  }
});

function toEnvironment(value: string, other: string): string {
  return [
    '+        - name: PINECONE_API_KEY',
    `+          value: "${value}"`,
    '+        - name: BUILD_ID',
    `+          value: "${other}"`,
  ].join('\n');
}

void test('环境变量的名字在上一行，值也遮住', () => {
  assert.equal(
    maskToolResult({}, toEnvironment(FAKE_RANDOM, FAKE_RANDOM)),
    toEnvironment(MASKED_VALUE, FAKE_RANDOM),
  );
});

void test('长字符串换到了下一行，值也遮住', () => {
  for (const template of [
    "  token:\n    '<>',",
    'const apiKey =\n  "<>";',
    '+const apiKey: string =\n+  "<>";',
    "7-  token:\n8-    '<>',",
  ]) {
    assert.equal(
      maskToolResult(
        {},
        template.replace('<>', () => FAKE_RANDOM),
      ),
      template.replace('<>', () => MASKED_VALUE),
    );
  }
  const other = `token:\n  id: "${FAKE_RANDOM}"\n  '${FAKE_RANDOM}'`;
  assert.equal(maskToolResult({}, other), other);
});

void test('名字像密钥、值不是密钥的不动', () => {
  const lines = [
    'const token = await createAccessTokenForUser2(userId);',
    'accessToken: process.env.ACCESS_TOKEN_V2_PRODUCTION,',
    'password: ${DB_PASSWORD_PRODUCTION_V2_2026}',
    'API_KEY="$PINECONE_API_KEY_V2_2026_PROD"',
    'secretName: billing-web-server-v2-1-3',
    'tokenizer: claude-sonnet-5-6-20261022',
    'tokenUrl: https://a1b2c3d4e5.example.com/oauth2/v2/token',
    'secret: src/modules/auth2/guards/jwt.ts',
    'max_tokens: 1234567890123456',
    "passwordTip: '密码长度为8到16位，至少包含1个字母a和1个数字'",
    'password: aaaaaaaaaaaaaaaa1111',
    `commit: ${FAKE_RANDOM}`,
    'const token = cachedToken || createAccessTokenForUser2Production1;',
    "tokens: ['access-token-v2', 'refresh-token-v2-production']",
    'Basic authentication is required for internal-admin-panel-v2',
  ];
  for (const line of lines) {
    assert.equal(maskNamedSecrets(line), line);
  }
});

void test('几 MB 长的一行也很快', () => {
  for (const line of [
    `${'token'.repeat(200_000)}${'secret="a1'.repeat(200_000)}`,
    'secret=['.repeat(300_000),
    'token || '.repeat(300_000),
    `tokens: [${'"a1'.repeat(700_000)}`,
    `tokens: [${'"abc", '.repeat(1_000_000)}]`,
    'secret=['.repeat(400_000) + 'token || '.repeat(306_000),
  ]) {
    const from = performance.now();
    maskNamedSecrets(line);
    assert.ok(performance.now() - from < 2000);
  }
});

void test('读出来会被遮的普通文件，命令不能把占位符写回去', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'readgator-named-'));
  const file = path.join(directory, 'deployment.yaml');
  const commands = [
    `echo 'apiKey: "${MASKED_VALUE}"' > ${file}`,
    `echo '${MASKED_VALUE}' | tee ${file}`,
    `sed -i '' 's/a/${MASKED_VALUE}/' ${file}`,
  ];
  for (const command of commands) {
    writeFileSync(file, 'apiKey: "short"');
    assert.equal(findPlaceholderWrite('Bash', { command }), undefined);
    for (const text of [
      `apiKey: "${FAKE_RANDOM}"`,
      toEnvironment(FAKE_RANDOM, 'a'),
      `token:\n  '${FAKE_RANDOM}'`,
    ]) {
      writeFileSync(file, text);
      assert.match(findPlaceholderWrite('Bash', { command }) ?? '', /占位符/);
    }
  }
});

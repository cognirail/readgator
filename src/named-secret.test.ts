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
  ];
  for (const template of templates) {
    assert.equal(
      maskNamedSecrets(template.split('<>').join(FAKE_RANDOM)),
      template.split('<>').join(MASKED_VALUE),
    );
  }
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
  ];
  for (const line of lines) {
    assert.equal(maskNamedSecrets(line), line);
  }
});

void test('几 MB 长的一行也很快', () => {
  const line = `${'token'.repeat(200_000)}${'secret="a1'.repeat(200_000)}`;
  const from = performance.now();
  maskNamedSecrets(line);
  assert.ok(performance.now() - from < 2000);
});

void test('普通文件里有这类值时，命令不能把占位符写回去', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'readgator-named-'));
  const file = path.join(directory, 'config.ts');
  const command = `echo 'apiKey: "${MASKED_VALUE}"' > ${file}`;
  writeFileSync(file, 'apiKey: "short"');
  assert.equal(findPlaceholderWrite('Bash', { command }), undefined);
  writeFileSync(file, `apiKey: "${FAKE_RANDOM}"`);
  assert.match(findPlaceholderWrite('Bash', { command }) ?? '', /占位符/);
});

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { HIDDEN } from './mask.ts';
import { OriginalLines } from './original-lines.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';

function linesOf(text: string): OriginalLines {
  const lines = new OriginalLines();
  lines.push(text);
  return lines;
}

void test('有名字的行：拿到占位符原来的值，没遮的行没有值', () => {
  const lines = linesOf(`PORT=3000\nDB=${PLAIN_PASSWORD}\n`);
  assert.deepEqual(lines.take('PORT=3000'), []);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('一行里遮了几处，按先后各拿到一个', () => {
  const lines = linesOf(`curl -H 'x: ${FAKE_TOKEN}' --data p=${PLAIN_PASSWORD} -v\n`);
  assert.deepEqual(lines.take(`curl -H 'x: ${MASKED_TOKEN}' --data p=${MASKED_VALUE} -v`), [
    FAKE_TOKEN,
    PLAIN_PASSWORD,
  ]);
});

void test('整行遮掉的，值就是那一行', () => {
  const lines = linesOf('PORT=3000\n# 这里是一行注释\n');
  lines.take('PORT=3000');
  assert.deepEqual(lines.take(MASKED_VALUE), ['# 这里是一行注释']);
});

void test('前面有同名但没遮的行，不会被当成后面那一行的值', () => {
  const lines = linesOf(`DB=short\nDB=${PLAIN_PASSWORD}\n`);
  assert.deepEqual(lines.take('DB=short'), []);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('跨行的值遮完少了几行，后面的行照样对得上', () => {
  const lines = linesOf(`CERT="first line\nsecond line"\nDB=${PLAIN_PASSWORD}\n`);
  assert.deepEqual(lines.take(`CERT=${MASKED_VALUE}`), ['"first line']);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('遮盖加的提示行、空行、整段隐藏，都不占原文', () => {
  const lines = linesOf(`\nDB=${PLAIN_PASSWORD}\n`);
  assert.equal(lines.take('[readGator] 命令读了 .env 这类文件，输出里的值都已遮住'), undefined);
  assert.equal(lines.take(''), undefined);
  assert.equal(lines.take(HIDDEN), undefined);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('原文带颜色码、遮过的行去掉了，也对得上', () => {
  const lines = linesOf(`\u{1B}[35m.env\u{1B}[m:DB=${PLAIN_PASSWORD}\n`);
  assert.deepEqual(lines.take(`.env:DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('原文分几次到，最后一行没有换行', () => {
  const lines = new OriginalLines();
  lines.push('PORT=3000\nDB=correct-');
  lines.push('horse-battery');
  assert.deepEqual(lines.take('PORT=3000'), []);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('对不上的行不给值：名字不同，或者值是空的', () => {
  assert.equal(linesOf('OTHER=12345678\n').take(`DB=${MASKED_VALUE}`), undefined);
  assert.equal(linesOf('DB=\n').take(`DB=${MASKED_VALUE}`), undefined);
});

void test('原文排了太多还没对上，后面不再对', () => {
  const lines = new OriginalLines();
  lines.push(`${'x'.repeat(17 * 1024 * 1024)}\n`);
  lines.push(`DB=${PLAIN_PASSWORD}\n`);
  assert.equal(lines.take(`DB=${MASKED_VALUE}`), undefined);
});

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

void test('一行遮了两处、第一个值里也有中间那段文字：分不清从哪里切，不给值', () => {
  const lines = linesOf(`A=first B=half B=${PLAIN_PASSWORD}\nA=first B=${PLAIN_PASSWORD}\n`);
  assert.equal(lines.take(`A=${MASKED_VALUE} B=${MASKED_VALUE}`), undefined);
  assert.deepEqual(lines.take(`A=${MASKED_VALUE} B=${MASKED_VALUE}`), ['first', PLAIN_PASSWORD]);
});

void test('整行只剩占位符的不给值：那一行连名字带值，认不出哪段是值', () => {
  const lines = linesOf(`- LONG_SETTING_NAME=1234\n# 注释\nDB=${PLAIN_PASSWORD}\n`);
  assert.equal(lines.take(MASKED_VALUE), undefined);
  assert.equal(lines.take(`  ${MASKED_VALUE}`), undefined);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('连着很多行整行遮掉，后面的行照样对得上', () => {
  const lines = linesOf(`${'chunk-of-a-long-value\n'.repeat(300)}DB=${PLAIN_PASSWORD}\n`);
  for (let count = 0; count < 300; count++) {
    lines.take(MASKED_VALUE);
  }
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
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

void test('遮盖加的提示行和空行不占原文', () => {
  const lines = linesOf(`\nDB=${PLAIN_PASSWORD}\n`);
  assert.equal(lines.take('[readGator] 命令读了 .env 这类文件，输出里的值都已遮住'), undefined);
  assert.equal(lines.take(''), undefined);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('整段隐藏之后不再对', () => {
  const lines = linesOf(`DB=${PLAIN_PASSWORD}\nDB=${PLAIN_PASSWORD}\n`);
  assert.equal(lines.take(HIDDEN), undefined);
  assert.equal(lines.take(`DB=${MASKED_VALUE}`), undefined);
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

void test('对上一大半之后再来新的原文，前后都对得上', () => {
  const lines = linesOf('A=1\nB=2\nC=3\n');
  assert.deepEqual(lines.take('A=1'), []);
  assert.deepEqual(lines.take('B=2'), []);
  lines.push(`DB=${PLAIN_PASSWORD}\n`);
  assert.deepEqual(lines.take('C=3'), []);
  assert.deepEqual(lines.take(`DB=${MASKED_VALUE}`), [PLAIN_PASSWORD]);
});

void test('对不上的行不给值：名字不同，或者值是空的', () => {
  assert.equal(linesOf('OTHER=12345678\n').take(`DB=${MASKED_VALUE}`), undefined);
  assert.equal(linesOf('DB=\n').take(`DB=${MASKED_VALUE}`), undefined);
});

void test('原文排了太多还没对上，后面不再对：一行很长，或很多很短的行', () => {
  const long = new OriginalLines();
  long.push(`${'x'.repeat(17 * 1024 * 1024)}\n`);
  long.push(`DB=${PLAIN_PASSWORD}\n`);
  assert.equal(long.take(`DB=${MASKED_VALUE}`), undefined);

  const short = new OriginalLines();
  short.push('ab\n'.repeat(300_000));
  short.push(`DB=${PLAIN_PASSWORD}\n`);
  assert.equal(short.take(`DB=${MASKED_VALUE}`), undefined);
});

void test('排着很多行时，一块一块地到也不慢', () => {
  const lines = new OriginalLines();
  const startedAt = performance.now();
  // 20 万行还没对上，再来 2000 块：每块都整个搬一遍的话要搬 4 亿次
  lines.push('some ordinary line\n'.repeat(190_000));
  for (let count = 0; count < 2000; count++) {
    lines.push('next\n');
  }
  assert.ok(performance.now() - startedAt < 2000);
});

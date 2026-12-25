// src/gator-rules/ 是 gator-rules 仓的副本：要改就去那个仓改，再用它的 scripts/copy-to.sh 复制过来。
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const COPY = new URL('gator-rules/', import.meta.url);

void test('检测模块的副本与来源逐字节一致', () => {
  const source = JSON.parse(readFileSync(new URL('SOURCE.json', COPY), 'utf8')) as {
    files: Record<string, string>;
  };
  const actual = readdirSync(COPY)
    .filter((name) => name !== 'SOURCE.json')
    .map((name) => [
      name,
      createHash('sha256')
        .update(readFileSync(new URL(name, COPY)))
        .digest('hex'),
    ]);
  assert.deepEqual(Object.fromEntries(actual), source.files);
});

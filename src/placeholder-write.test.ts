import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { findPlaceholderWrite } from './placeholder-write.ts';
import { MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';
import type { ToolInput } from './tool-result.ts';

const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
const secretFile = path.join(directory, 'app.env');
writeFileSync(secretFile, `DB=${PLAIN_PASSWORD}`);
/** 本来就有占位符的文件，例如介绍本工具的文档 */
const document = path.join(directory, 'README.md');
writeFileSync(document, `说明：${MASKED_VALUE}`);

const LINE = `DB=${MASKED_VALUE}`;
function toPatch(file: string, line: string): ToolInput {
  return { command: `*** Begin Patch\n*** Update File: ${file}\n@@\n${line}\n*** End Patch` };
}

const REFUSED: readonly (readonly [toolName: string, input: ToolInput])[] = [
  ['Write', { file_path: secretFile, content: LINE }],
  ['Edit', { file_path: secretFile, old_string: 'A', new_string: LINE }],
  ['edit', { path: secretFile, edits: [{ oldText: 'A', newText: LINE }] }],
  ['edit_file', { Path: secretFile, Target: 'A', Replacement: LINE }],
  ['write_file', { Path: secretFile, Content: LINE }],
  ['mcp__fs__write_file', { path: secretFile, content: LINE }],
  ['apply_patch', toPatch(secretFile, `+${LINE}`)],
  ['Bash', { command: `cat <<'EOF' > .env\n${LINE}\nEOF` }],
  ['Bash', { command: `eval 'echo "${LINE}" >> .env' < /dev/null && pwd -P >| /tmp/x` }],
  ['bash', { command: `sed -i '' 's|DB=.*|${LINE}|' .env` }],
  ['run_command', { CommandLine: `echo ${LINE} | tee -a .env` }],
];

const ALLOWED: readonly (readonly [toolName: string, input: ToolInput])[] = [
  ['Write', { file_path: document, content: LINE }],
  ['Edit', { file_path: secretFile, old_string: LINE, new_string: 'x' }],
  ['MultiEdit', { file_path: secretFile, edits: [{ old_string: LINE, new_string: 'x' }] }],
  ['edit', { path: secretFile, edits: [{ oldText: LINE, newText: 'x' }] }],
  ['edit_file', { Path: secretFile, Target: LINE, Replacement: 'x' }],
  ['apply_patch', toPatch(secretFile, `-${LINE}\n+DB=x`)],
  ['apply_patch', toPatch(document, `+${LINE}`)],
  ['grep', { pattern: MASKED_VALUE, path: 'src' }],
  ['send_message', { text: LINE }],
  ['Bash', { command: `grep -rn ${MASKED_VALUE} src 2>&1` }],
  ['Bash', { command: `eval 'grep ${MASKED_VALUE} src' < /dev/null && pwd -P >| /tmp/x` }],
  ['Bash', { command: `echo "a -> ${MASKED_VALUE}" > /dev/null` }],
  ['Bash', { command: 'echo A=1 >> .env' }],
];

void test('把占位符写进文件的调用被拒绝', () => {
  for (const [toolName, input] of REFUSED) {
    assert.match(
      findPlaceholderWrite(toolName, input) ?? '',
      new RegExp(MASKED_VALUE),
      JSON.stringify([toolName, input]),
    );
  }
});

void test('旧文字、搜索词、本来就有占位符的文件，都不拒绝', () => {
  for (const [toolName, input] of ALLOWED) {
    assert.equal(
      findPlaceholderWrite(toolName, input),
      undefined,
      JSON.stringify([toolName, input]),
    );
  }
});

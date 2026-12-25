import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { findPlaceholderWrite } from './placeholder-write.ts';
import { FAKE_TOKEN, MASKED_TOKEN, MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';
import type { ToolInput } from './tool-result.ts';

const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
const secretFile = path.join(directory, 'app.env');
writeFileSync(secretFile, `DB=${PLAIN_PASSWORD}`);
const tokenFile = path.join(directory, 'notes.txt');
writeFileSync(tokenFile, `GH=${FAKE_TOKEN}`);
const largeLog = path.join(directory, 'server.log');
writeFileSync(largeLog, `GH=${FAKE_TOKEN}\n`.padEnd(1024 * 1024 + 1, 'x\n'));
/** 本来就有占位符的文件，例如介绍本工具的文档 */
const document = path.join(directory, 'README.md');
writeFileSync(document, `说明：${MASKED_VALUE}`);

const LINE = `DB=${MASKED_VALUE}`;
function toPatch(file: string, line: string): ToolInput {
  return { command: `*** Begin Patch\n*** Update File: ${file}\n@@\n${line}\n*** End Patch` };
}

function toMultiPatch(files: readonly (readonly [file: string, line: string])[]): ToolInput {
  return {
    command: `*** Begin Patch\n${files
      .map(([file, line]) => `*** Update File: ${file}\n@@\n${line}`)
      .join('\n')}\n*** End Patch`,
  };
}

/** Claude Code 实际执行的写法 */
function wrap(command: string): ToolInput {
  const quoted = command.replaceAll("'", `'"'"'`);
  return { command: `eval '${quoted}' < /dev/null && pwd -P >| /tmp/claude-x-cwd` };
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
  ['bash', { command: `sed --in-place 's|DB=.*|${LINE}|' .env` }],
  ['run_command', { CommandLine: `echo ${LINE} | tee -a .env` }],
  ['Bash', { command: `echo 'GH=${MASKED_TOKEN}' > ${tokenFile}` }],
  ['Bash', { command: `echo 'GH=${MASKED_TOKEN}' | tee /dev/stderr .env` }],
  ['Bash', { command: `cd ${directory} && echo 'GH=${MASKED_TOKEN}' > notes.txt` }],
  ['Bash', wrap(`cd ${directory} && echo '${MASKED_TOKEN}' > notes.txt`)],
  ['Bash', { command: `sed -i '' 's|A=.*|A=https://x.dev?a=1&key=${MASKED_VALUE}|' .env` }],
  ['Bash', wrap(`sed -i '/^A=/d; $a ${LINE}' .env`)],
  ['Bash', { command: `gsed -i 's/DB=.*/${LINE}/' .env` }],
  ['Bash', { command: `sed 's/DB=.*/${LINE}/' .env > /tmp/x && mv /tmp/x .env` }],
  ['Bash', { command: `jq '.a = "${MASKED_VALUE}"' auth.json > t.tmp && mv t.tmp auth.json` }],
  ['Bash', { command: String.raw`sed -i "s|DB=\".*|DB=\"${MASKED_VALUE}\"|" .env` }],
  ['Bash', { command: String.raw`sed -i "s/a/\\" .env; echo ${LINE}` }],
  ['Bash', { command: `sed -i '' \\\n  's/DB=.*/${LINE}/' \\\n  .env` }],
  ['bash', { command: `eval 'export A=1' && echo "${LINE}" > .env` }],
  ['bash', { command: `sed -i "s/eval 'old'/${LINE}/" .env` }],
  ['bash', { command: `cd ${directory} && eval 'true' && echo ${MASKED_TOKEN} > notes.txt` }],
  ['bash', { command: `pushd ${directory}; echo ${MASKED_TOKEN} > notes.txt` }],
];

const ALLOWED: readonly (readonly [toolName: string, input: ToolInput])[] = [
  ['Write', { file_path: document, content: LINE }],
  ['Edit', { file_path: secretFile, old_string: LINE, new_string: 'x' }],
  ['MultiEdit', { file_path: secretFile, edits: [{ old_string: LINE, new_string: 'x' }] }],
  ['edit', { path: secretFile, edits: [{ oldText: LINE, newText: 'x' }] }],
  ['edit_file', { Path: secretFile, Target: LINE, Replacement: 'x' }],
  ['apply_patch', toPatch(secretFile, `-${LINE}\n+DB=x`)],
  ['apply_patch', toPatch(document, `+${LINE}`)],
  [
    'apply_patch',
    toMultiPatch([
      [document, `+${LINE}`],
      [path.join(directory, 'src/foo.ts'), '+const value = 1;'],
    ]),
  ],
  ['grep', { pattern: MASKED_VALUE, path: 'src' }],
  ['send_message', { text: LINE }],
  ['Bash', { command: `grep -rn ${MASKED_VALUE} src 2>&1` }],
  ['Bash', { command: `eval 'grep ${MASKED_VALUE} src' < /dev/null && pwd -P >| /tmp/x` }],
  ['Bash', { command: `echo "a -> ${MASKED_VALUE}" > /dev/null` }],
  ['Bash', { command: `node -e 'if (x > 0) console.log("${MASKED_VALUE}")'` }],
  ['Bash', { command: `git commit -m "docs: ${MASKED_VALUE} (> 8MB)"` }],
  ['Bash', { command: `grep -v ${MASKED_VALUE} README.md > clean.md` }],
  ['Bash', { command: `echo ok > status.txt && rg ${MASKED_VALUE} src/` }],
  ['Bash', { command: 'echo A=1 >> .env' }],
  ['Bash', { command: `echo "debug: ${MASKED_TOKEN}" >> ${largeLog}` }],
  ['Bash', { command: `rg ${MASKED_VALUE} src; cp a.txt b.txt` }],
  ['Bash', { command: `cp .env.example .env && rg ${MASKED_VALUE} src/` }],
  ['Bash', { command: `git commit -m "${MASKED_VALUE}: explain cp .env.example .env"` }],
];

void test('把占位符写进文件的调用被拒绝', () => {
  for (const [toolName, input] of REFUSED) {
    assert.match(
      findPlaceholderWrite(toolName, input) ?? '',
      /mock_[a-z0-9_]+_masked/,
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

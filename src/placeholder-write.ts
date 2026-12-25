// 拦下把占位符写进文件的调用：写进去会盖掉真正的值。
import { readFileSync } from 'node:fs';

import { findPlaceholders } from './gator-rules/index.ts';
import { COMMAND_KEYS, PATH_KEYS, pickStrings, type ToolInput } from './tool-result.ts';

const WRITE_TOOLS =
  /^(?:write|edit|multiedit|notebookedit|apply_patch|(?:create|edit|replace|multi_replace|write|write_to)_file\w*)$/i;

/** 各家编辑工具里放旧文字的参数：只用来定位，不会写进文件 */
const OLD_TEXT_KEYS = new Set(['old_string', 'oldText', 'Target', 'TargetContent']);

const PATCH_START = '*** Begin Patch';
const PATCH_FILE = /^\*\*\* (?:Add|Update) File: (.+)$/gm;
const PATCH_NEW_LINE = /^\+.*$/gm;

/** 命令里写文件的写法，取出目标：重定向与 tee。sed -i 另由 findSedTargets 找 */
const WRITE_TARGETS = [
  /(?<![-=<>])>{1,2}\|?\s*([^\s&|;()<>]+)/g,
  /\btee\s+(?:-a\s+)?([^\s&|;()<>]+)/g,
];
/** 写到这些地方不会盖掉用户的文件 */
const SCRATCH = /^(?:\/dev\/|\/tmp\/|\/private\/tmp\/|\/var\/folders\/|\$TMPDIR\b)/;

/** sed -i 改的是最后一个参数 */
function findSedTargets(command: string): string[] {
  return (command.match(/\bsed\s[^;&\n]*/g) ?? [])
    .filter((sed) => /\s-\w*i/.test(sed))
    .map((sed) => sed.trim().split(/\s+/).at(-1) ?? '');
}

interface Write {
  /** 将要写进文件的文字 */
  readonly text: string;
  readonly paths: readonly string[];
}

function toPatchWrite(patch: string): Write {
  return {
    text: (patch.match(PATCH_NEW_LINE) ?? []).join('\n'),
    paths: patch
      .matchAll(PATCH_FILE)
      .map((match) => match[1] ?? '')
      .toArray(),
  };
}

/** Claude Code 会在每条命令后面接一段 pwd，把当前目录写进它自己的临时文件，不算 */
function toCommandWrite(command: string): Write | undefined {
  const text = command.replace(/pwd -P >\|.*$/s, '');
  const targets = WRITE_TARGETS.flatMap((pattern) =>
    text
      .matchAll(pattern)
      .map((match) => match[1] ?? '')
      .toArray(),
  );
  const paths = [...targets, ...findSedTargets(text)]
    .map((path) => path.replaceAll(/["']/g, ''))
    .filter((path) => !SCRATCH.test(path));
  return paths.length === 0 ? undefined : { text, paths };
}

function toWrite(toolName: string, input: ToolInput): Write | undefined {
  const command = pickStrings(input, COMMAND_KEYS)[0];
  if (command !== undefined) {
    return command.includes(PATCH_START) ? toPatchWrite(command) : toCommandWrite(command);
  }
  return WRITE_TOOLS.test(toolName.replace(/^mcp__.*__/, ''))
    ? {
        text: JSON.stringify(input, (key, value: unknown) =>
          OLD_TEXT_KEYS.has(key) ? undefined : value,
        ),
        paths: pickStrings(input, PATH_KEYS),
      }
    : undefined;
}

function doesFileHave(path: string, placeholder: string): boolean {
  try {
    return readFileSync(path, 'utf8').includes(placeholder);
  } catch {
    return false;
  }
}

/** 返回给 agent 看的拒绝理由，没有问题返回 undefined。目标文件里本来就有这个占位符（例如介绍本工具的文档）的不拦 */
export function findPlaceholderWrite(toolName: string, input: ToolInput): string | undefined {
  const write = toWrite(toolName, input);
  if (write === undefined) {
    return undefined;
  }
  const { text, paths } = write;
  const found = findPlaceholders(text)
    .map(({ start, end }) => text.slice(start, end))
    .find(
      (placeholder) => paths.length === 0 || paths.some((path) => !doesFileHave(path, placeholder)),
    );
  return found === undefined
    ? undefined
    : `readGator：要写入的内容里有占位符 ${found}。它代替的是你看不到的真实值，写进文件会把真实值盖掉。只改其他行；这一行需要改时请用户自己改。`;
}

// 拦下把占位符写进文件的调用：写进去会盖掉真正的值。
import { readFileSync, statSync } from 'node:fs';

import { findPlaceholders, findSecrets, isSensitivePath } from './gator-rules/index.ts';
import { COMMAND_KEYS, PATH_KEYS, pickStrings, type ToolInput } from './tool-result.ts';

const WRITE_TOOLS =
  /^(?:write|edit|multiedit|notebookedit|apply_patch|(?:create|edit|replace|multi_replace|write|write_to)_file\w*)$/i;

/** 各家编辑工具里放旧文字的参数：只用来定位，不会写进文件 */
const OLD_TEXT_KEYS = new Set(['old_string', 'oldText', 'Target', 'TargetContent']);

const PATCH_START = '*** Begin Patch';
const PATCH_FILE = /^\*\*\* (?:Add|Update) File: (.+)$/gm;
const PATCH_NEW_LINE = /^\+.*$/gm;

/** 命令里的重定向目标；tee 与 sed 的参数分别由专用函数收集 */
const REDIRECTION = /(?<![-=<>])>{1,2}\|?\s*("[^"]*"|'[^']*'|[^\s&|;()<>]+)/g;

function shellWords(text: string): string[] {
  return text.match(/"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|[^\s&|;()<>]+/g) ?? [];
}

function unquote(value: string): string {
  return value.replaceAll(/["']/g, '');
}

function findTeeTargets(command: string): string[] {
  return (command.match(/\btee\b[^;&\n]*/g) ?? []).flatMap((tee) =>
    shellWords(tee.replace(/^.*?\btee\b\s*/, '')).filter((path) => !path.startsWith('-')),
  );
}

/** sed 的 -i / --in-place 后，所有非选项参数都作为可能的目标 */
function findSedTargets(command: string): string[] {
  return (command.match(/\bsed\s[^;&\n]*/g) ?? [])
    .filter((sed) => /\s(?:-[^\s]*i|--in-place(?:=|\s|$))/.test(sed))
    .flatMap((sed) =>
      shellWords(sed.replace(/^.*?\bsed\b\s*/, '')).filter((path) => !path.startsWith('-')),
    );
}

interface Write {
  /** 将要写进文件的文字 */
  readonly text: string;
  readonly paths: readonly string[];
  readonly kind: 'command' | 'edit';
}

function toPatchWrites(patch: string): Write[] {
  const files = patch.matchAll(PATCH_FILE).toArray();
  return files.map((file, index) => {
    const from = file.index + file[0].length;
    const nextFile = files[index + 1]?.index;
    const endPatch = patch.indexOf('*** End Patch', from);
    const to = nextFile ?? (endPatch === -1 ? patch.length : endPatch);
    return {
      text: (patch.slice(from, to).match(PATCH_NEW_LINE) ?? []).join('\n'),
      paths: [file[1] ?? ''],
      kind: 'edit',
    };
  });
}

/** Claude Code 会在每条命令后面接一段 pwd，把当前目录写进它自己的临时文件，不算 */
function toCommandWrite(command: string): Write | undefined {
  const text = command.replace(/pwd -P >\|.*$/s, '');
  const targets = text
    .matchAll(REDIRECTION)
    .map((match) => match[1] ?? '')
    .toArray();
  const paths = [...targets, ...findTeeTargets(text), ...findSedTargets(text)].map((path) =>
    unquote(path),
  );
  return paths.length === 0 ? undefined : { text, paths, kind: 'command' };
}

function toWrite(toolName: string, input: ToolInput): readonly Write[] | undefined {
  const command = pickStrings(input, COMMAND_KEYS)[0];
  if (command !== undefined) {
    if (command.includes(PATCH_START)) {
      return toPatchWrites(command);
    }
    const write = toCommandWrite(command);
    return write === undefined ? undefined : [write];
  }
  return WRITE_TOOLS.test(toolName.replace(/^mcp__.*__/, ''))
    ? [
        {
          text: JSON.stringify(input, (key, value: unknown) =>
            OLD_TEXT_KEYS.has(key) ? undefined : value,
          ),
          paths: pickStrings(input, PATH_KEYS),
          kind: 'edit',
        },
      ]
    : undefined;
}

function doesFileHave(path: string, placeholder: string): boolean {
  try {
    return readFileSync(path, 'utf8').includes(placeholder);
  } catch {
    return false;
  }
}

/** 只读普通文件：命令的目标可能是 /dev/tty，读它会一直等 */
function doesFileHaveSecret(path: string): boolean {
  try {
    return statSync(path).isFile() && findSecrets(readFileSync(path, 'utf8')).findings.length > 0;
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
  for (const { text, paths, kind } of write) {
    const found = findPlaceholders(text)
      .map(({ start, end }) => text.slice(start, end))
      .find((placeholder) =>
        kind === 'command'
          ? paths.some((path) => isSensitivePath(path) || doesFileHaveSecret(path))
          : paths.length === 0 || paths.some((path) => !doesFileHave(path, placeholder)),
      );
    if (found !== undefined) {
      return `readGator：要写入的内容里有占位符 ${found}。它代替的是你看不到的真实值，写进文件会把真实值盖掉。只改其他行；这一行需要改时请用户自己改。`;
    }
  }
  return undefined;
}

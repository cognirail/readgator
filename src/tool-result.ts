// 各家 agent 共用：遮盖一次工具调用的结果；拦下把占位符写进文件的调用。
import { readFileSync } from 'node:fs';

import { findPlaceholders, isSensitivePath } from './gator-rules/index.ts';
import { HIDDEN, mapStrings, maskText } from './mask.ts';
import { doesPrintSensitiveFile } from './sensitive-command.ts';

type ToolInput = Readonly<Record<string, unknown>>;

/** 各家放文件路径、命令的参数名 */
const PATH_KEYS = ['file_path', 'path', 'Path', 'AbsolutePath', 'notebook_path', 'TargetFile'];
const COMMAND_KEYS = ['command', 'CommandLine', 'cmd'];

function pickStrings(input: ToolInput, keys: readonly string[]): string[] {
  return keys.map((key) => input[key]).filter((value) => typeof value === 'string');
}

function doesReadSensitiveFile(input: ToolInput): boolean {
  return (
    pickStrings(input, PATH_KEYS).some((path) => isSensitivePath(path)) ||
    pickStrings(input, COMMAND_KEYS).some((command) => doesPrintSensitiveFile(command))
  );
}

/** 出错时把内容全部换成占位符，不放出原文 */
export function maskToolResult(input: ToolInput, result: unknown): unknown {
  try {
    const isSensitiveSource = doesReadSensitiveFile(input);
    return mapStrings(result, (text) => maskText(text, isSensitiveSource));
  } catch {
    return mapStrings(result, () => HIDDEN);
  }
}

/** 文件里本来就有这个占位符（例如介绍本工具的文档），不拦 */
function isAlreadyInFile(input: ToolInput, placeholder: string): boolean {
  return pickStrings(input, PATH_KEYS).some((path) => {
    try {
      return readFileSync(path, 'utf8').includes(placeholder);
    } catch {
      return false;
    }
  });
}

/** 写文件的内容里有占位符：写进去会盖掉真正的值。返回给 agent 看的拒绝理由，没有问题返回 undefined */
export function findPlaceholderWrite(input: ToolInput): string | undefined {
  const text = JSON.stringify({ ...input, old_string: '' });
  const found = findPlaceholders(text)
    .map(({ start, end }) => text.slice(start, end))
    .find((placeholder) => !isAlreadyInFile(input, placeholder));
  return found === undefined
    ? undefined
    : `readGator：要写入的内容里有占位符 ${found}。它代替的是你看不到的真实值，写进文件会把真实值盖掉。只改其他行；这一行需要改时请用户自己改。`;
}

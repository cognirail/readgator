// 各家 agent 共用：遮盖一次工具调用的结果。
import { createFileLookup } from './file-lookup.ts';
import { isSensitivePath } from './gator-rules/index.ts';
import { HIDDEN, mapStrings, maskText } from './mask.ts';
import { doesPrintSensitiveFile } from './sensitive-command.ts';

export type ToolInput = Readonly<Record<string, unknown>>;

/** 各家放文件路径、命令的参数名 */
export const PATH_KEYS = [
  'file_path',
  'path',
  'Path',
  'AbsolutePath',
  'notebook_path',
  'TargetFile',
];
export const COMMAND_KEYS = ['command', 'CommandLine', 'cmd'];

export function pickStrings(input: ToolInput, keys: readonly string[]): string[] {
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
    const toFile = createFileLookup(pickStrings(input, COMMAND_KEYS)[0]);
    return mapStrings(result, (text) => maskText(text, isSensitiveSource, toFile));
  } catch {
    return mapStrings(result, () => HIDDEN);
  }
}

// 命令与搜索结果里的路径，对应磁盘上的哪个文件。
import { globSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

/** 找到就返回绝对路径。只认普通文件：读 /dev/tty 会一直等 */
export type FileLookup = (name: string) => string | undefined;

/** cd、pushd 后面的参数，或 git、make、pnpm 的 -C 后面的参数 */
const DIRECTORY = /(?<![^\s;&|(])(cd|pushd|-C)(?![\w-])([^\n;&|()]*)/g;

export function unquote(value: string): string {
  return value.replaceAll(/["'\\]/g, '');
}

/** 命令的参数，引号已去掉 */
export function splitWords(text: string): string[] {
  return (text.match(/"[^"]*"|'[^']*'|(?:\\.|[^\s()<>\\])+/g) ?? []).map((word) => unquote(word));
}

/** Claude Code 把每条命令写成 eval '…' && pwd -P >| 临时文件，里面的单引号写成 '"'"'；还原成原来的命令 */
export function unwrapEval(command: string): string {
  const quoted = /\beval '((?:[^']|'"'"')*)'(?: < \/dev\/null)? && pwd -P >\|/.exec(command)?.[1];
  return quoted === undefined ? command : quoted.replaceAll(`'"'"'`, "'");
}

function expandHome(name: string): string {
  return name.replace(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/, () => homedir());
}

function resolveFrom(directory: string, name: string): string {
  return path.resolve(directory, expandHome(name));
}

/** 只看前面这么多个目录：很长的脚本里 cd 太多时，逐个去查会让命令变慢 */
const MAX_DIRECTORIES = 20;

/** 命令执行时可能所在的目录 */
function findDirectories(command: string): string[] {
  const directories = [process.cwd()];
  let current = process.cwd();
  const matches = unwrapEval(command).matchAll(DIRECTORY).take(MAX_DIRECTORIES);
  for (const [, option, rest = ''] of matches) {
    // 只写 cd 是回到主目录
    const name = splitWords(rest).find((word) => !word.startsWith('-')) ?? '~';
    const directory = resolveFrom(current, name);
    directories.push(directory);
    current = option === '-C' ? current : directory;
  }
  return directories;
}

function isFile(file: string): boolean {
  try {
    return statSync(file).isFile();
  } catch {
    // 不存在、没权限、名字太长，都按不是文件算
    return false;
  }
}

export function createFileLookup(command = ''): FileLookup {
  const directories = findDirectories(command);
  return (name) =>
    directories.map((directory) => resolveFrom(directory, name)).find((file) => isFile(file));
}

/** 通配符在命令执行时可能展开成哪些文件。和 shell 一样，* 不含点开头的文件 */
export function expandWildcard(command: string, pattern: string): string[] {
  return findDirectories(command).flatMap((cwd) =>
    globSync(expandHome(pattern), {
      cwd,
      exclude: (name) => /(?:^|\/)(?:\.git|node_modules)$/.test(name),
    }),
  );
}

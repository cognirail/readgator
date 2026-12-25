// 逐行读 diff，认出哪些行来自 .env 这类文件：git show、git diff、git log -p 不点名文件时，只有输出里才有文件名。
import { unquote } from './file-lookup.ts';
import { isSensitivePath } from './gator-rules/index.ts';

/** 文件名后面可能有制表符和时间 */
const FILE = /^(---|\+\+\+) ([^\t\r]+)/;
/** 合并提交的 diff 有多个父版本：@@@ -1,2 -1,2 +1,3 @@@ */
const HUNK = /^@@+((?: [-+]\d+(?:,\d+)?)+) @@+ ?/;
/** 还没数完就换了文件或提交：私钥已先被换成一行占位符，行数会对不上 */
const NEXT_FILE = /^(?:diff |commit [\da-f]|@@)/;

export class DiffReader {
  private isSensitive = false;
  /** 这一段里各个父版本与新版本还剩几行，新版本在最后 */
  private remaining: number[] = [];

  private count(marks: string): void {
    const isRemoved = marks.includes('-');
    this.remaining = this.remaining.map((left, index) => {
      if (index === marks.length) {
        return isRemoved ? left : left - 1;
      }
      const isInParent = isRemoved ? marks[index] === '-' : marks[index] !== '+';
      return isInParent ? left - 1 : left;
    });
  }

  /** 这一行来自 .env 这类文件时，返回文件内容从哪里开始 */
  next(line: string): number | undefined {
    if (line === '' || line.startsWith(String.raw`\ `)) {
      return undefined;
    }
    if (this.remaining.some((left) => left > 0) && !NEXT_FILE.test(line)) {
      const marks = line.slice(0, this.remaining.length - 1);
      this.count(marks);
      return this.isSensitive ? marks.length : undefined;
    }
    this.remaining = [];
    const [, side, file = ''] = FILE.exec(line) ?? [];
    if (side !== undefined) {
      this.isSensitive = (side === '+++' && this.isSensitive) || isSensitivePath(unquote(file));
      return undefined;
    }
    const hunk = HUNK.exec(line);
    if (hunk === null) {
      return undefined;
    }
    this.remaining = (hunk[1] ?? '')
      .trim()
      .split(' ')
      .map((range) => Number(range.split(',', 2)[1] ?? 1));
    // git 会把前面的某一行接在 @@ 后面，对 .env 来说那可能就是 名字=值
    return this.isSensitive ? hunk[0].length : undefined;
  }
}

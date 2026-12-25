// 把密钥的值换成占位符，名字留着。
import { type Finding, findSecrets, normalize, TIME_LIMIT_MS } from './find-secrets.ts';
import { findKeyBlocks } from './key-block.ts';
import { placeholderFor } from './placeholder.ts';

/** 没扫完时不给 text：调用方拿不到半遮盖的原文，只能自己决定拒绝还是隐藏 */
export type RedactResult =
  | { readonly complete: true; readonly text: string; readonly findings: readonly Finding[] }
  | { readonly complete: false };

export function redact(text: string, timeLimitMs: number = TIME_LIMIT_MS): RedactResult {
  const { complete, findings } = findSecrets(text, timeLimitMs);
  if (!complete) {
    return { complete };
  }
  let output = '';
  let from = 0;
  for (const { ruleId, start, end } of findings) {
    output += text.slice(from, start) + placeholderFor(ruleId);
    from = end;
  }
  return { complete, text: output + text.slice(from), findings };
}

/** 没有换行的一行，或没见到结尾标记的私钥块，最多攒这么多字符 */
const MAX_PENDING = 8 * 1024 * 1024;

/** 可以放心处理到哪里：最后一个换行之后；若有私钥块到那里还没结束，退到它那一行的开头。判断用的文本和 findSecrets 一致 */
function findSafeEnd(text: string): number {
  const lines = normalize(text.slice(0, text.lastIndexOf('\n') + 1));
  const open = findKeyBlocks(lines).find((block) => block.isOpen);
  return open === undefined ? lines.length : lines.lastIndexOf('\n', open.start) + 1;
}

/**
 * 流式遮盖：只吐出完整的行，未闭合的私钥块留到闭合。返回过 complete: false 之后不再吐出内容。
 * 时间上限按每次 push 算，不累计：命令可以跑几个小时。
 */
export class Redactor {
  private pending = '';
  private hasFailed = false;

  private flush(end: number): RedactResult {
    const result: RedactResult = this.hasFailed
      ? { complete: false }
      : redact(this.pending.slice(0, end));
    this.hasFailed = !result.complete;
    this.pending = result.complete ? this.pending.slice(end) : '';
    return result;
  }

  push(chunk: string): RedactResult {
    this.pending += chunk;
    const safeEnd = chunk.includes('\n') ? findSafeEnd(this.pending) : 0;
    this.hasFailed ||= this.pending.length - safeEnd > MAX_PENDING;
    return this.flush(safeEnd);
  }

  end(): RedactResult {
    return this.flush(this.pending.length);
  }
}

// 边读边遮命令输出。
import { Transform, type TransformCallback } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';

import type { FileLookup } from './file-lookup.ts';
import { redactAssignments, Redactor, type RedactResult } from './gator-rules/index.ts';
import { HIDDEN, LinesMask } from './mask.ts';

export abstract class MaskStream extends Transform {
  /** 取走攒着还没放出的内容（已遮盖） */
  abstract takePending(): string;

  override _flush(done: TransformCallback): void {
    done(null, this.takePending());
  }
}

/** 逐行放出；没查完就停止放出，后面的都丢掉 */
export class SecretStream extends MaskStream {
  private readonly decoder = new StringDecoder('utf8');
  private readonly redactor = new Redactor();
  private isHidden = false;
  private readonly lines: LinesMask;

  constructor(toFile: FileLookup) {
    super();
    this.lines = new LinesMask(toFile);
  }

  private toOutput(result: RedactResult): string {
    if (result.complete) {
      return this.lines.push(result.text);
    }
    const isFirst = !this.isHidden;
    this.isHidden = true;
    return isFirst
      ? `${this.lines.flush()}${HIDDEN}\n[readGator] 从这里起的输出没有查完，已隐藏\n`
      : '';
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, done: TransformCallback): void {
    const result = this.redactor.push(this.decoder.write(chunk));
    done(null, this.toOutput(result));
  }

  override takePending(): string {
    const last = this.redactor.push(this.decoder.end());
    return this.toOutput(last) + this.toOutput(this.redactor.end()) + this.lines.flush();
  }
}

const MAX_BYTES = 8 * 1024 * 1024;

/** 命令读了 .env 这类文件：值可能跨行，攒到结束再一次遮完 */
export class SensitiveFileStream extends MaskStream {
  private chunks: Buffer[] = [];
  private size = 0;

  override _transform(chunk: Buffer, _encoding: BufferEncoding, done: TransformCallback): void {
    this.size += chunk.length;
    this.chunks = this.size > MAX_BYTES ? [] : [...this.chunks, chunk];
    done();
  }

  override takePending(): string {
    if (this.size === 0) {
      return '';
    }
    const text =
      this.size > MAX_BYTES
        ? HIDDEN
        : redactAssignments(Buffer.concat(this.chunks).toString('utf8'));
    this.chunks = [];
    this.size = 0;
    return `${text.trimEnd()}\n[readGator] 命令读了 .env 这类文件，输出里的值都已遮住\n`;
  }
}

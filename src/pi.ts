// Pi 扩展：遮盖工具结果，拦下把占位符写进文件的调用。
import { findPlaceholderWrite } from './placeholder-write.ts';
import { recordToolResult } from './read-log.ts';
import { maskToolResult } from './tool-result.ts';

interface ToolCall {
  readonly toolName: string;
  readonly input: Readonly<Record<string, unknown>>;
}

interface ToolResult extends ToolCall {
  readonly content: unknown;
  readonly structuredContent?: unknown;
}

interface Pi {
  on(event: 'tool_call', handler: (event: ToolCall) => object | undefined): void;
  on(event: 'tool_result', handler: (event: ToolResult) => object): void;
}

export default function readGator(pi: Pi): void {
  pi.on('tool_call', ({ toolName, input }) => {
    const reason = findPlaceholderWrite(toolName, input);
    return reason === undefined ? undefined : { block: true, reason };
  });
  pi.on('tool_result', ({ toolName, input, content, structuredContent }) => {
    const masked = {
      content: maskToolResult(input, content),
      ...(structuredContent === undefined
        ? {}
        : { structuredContent: maskToolResult(input, structuredContent) }),
    };
    recordToolResult('pi', toolName, input, masked.content);
    return masked;
  });
}

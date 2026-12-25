// 用法：hook.ts <claude|codex|agy>，从标准输入读 hook 事件，向标准输出写决定。
// 出错时不在这里兜底：退出码非 0，由外层 bin/hook 拒绝这次调用，或输出「已隐藏」。
import { existsSync, readFileSync } from 'node:fs';

import { findPlaceholderWrite } from './placeholder-write.ts';
import { recordToolResult } from './read-log.ts';
import { maskToolResult, type ToolInput } from './tool-result.ts';

const agent = process.argv[2] ?? '';

type Json = Readonly<Record<string, unknown>>;

function toObject(value: unknown): Json {
  return typeof value === 'object' && value !== null ? { ...value } : {};
}

function toText(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value);
}

function isSame(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function denyWrite(event: Json): Json {
  const reason = findPlaceholderWrite(String(event.tool_name), toObject(event.tool_input));
  return reason === undefined
    ? {}
    : {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason,
        },
      };
}

/** 遮盖并记进日志 */
function mask(tool: unknown, input: ToolInput, result: unknown): unknown {
  const masked = maskToolResult(input, result);
  recordToolResult(agent, String(tool), input, masked);
  return masked;
}

function decideClaude(event: Json): Json {
  if (event.hook_event_name === 'PreToolUse') {
    return denyWrite(event);
  }
  const masked = mask(event.tool_name, toObject(event.tool_input), event.tool_response);
  return isSame(masked, event.tool_response)
    ? {}
    : { hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: masked } };
}

function decideCodex(event: Json): Json {
  if (event.hook_event_name === 'PreToolUse') {
    return denyWrite(event);
  }
  const masked = mask(event.tool_name, toObject(event.tool_input), event.tool_response);
  return isSame(masked, event.tool_response) ? {} : { decision: 'block', reason: toText(masked) };
}

function decideAgy(event: Json): Json {
  const { name, args } = toObject(event.toolCall);
  const input = toObject(args);
  if (event.hookEventName === 'PreToolUse') {
    const reason = findPlaceholderWrite(String(name), input);
    return reason === undefined ? {} : { decision: 'deny', reason };
  }
  const masked = mask(name, input, event.result);
  return isSame(masked, event.result) ? {} : { overwriteResult: toText(masked) };
}

const DECIDERS: Readonly<Record<string, (event: Json) => Json>> = {
  claude: decideClaude,
  codex: decideCodex,
  agy: decideAgy,
};

const decide = DECIDERS[agent];
if (decide === undefined) {
  throw new Error(
    `readGator：不认识的 agent「${agent}」，可用：${Object.keys(DECIDERS).join('、')}`,
  );
}
const event = toObject(JSON.parse(readFileSync(0, 'utf8')));
// 结果里的相对路径从工具的工作目录算起
if (typeof event.cwd === 'string' && existsSync(event.cwd)) {
  process.chdir(event.cwd);
}
process.stdout.write(JSON.stringify(decide(event)));

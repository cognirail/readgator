// 用法：hook.ts <claude|codex|agy>，从标准输入读 hook 事件，向标准输出写决定。
// 出错时不在这里兜底：退出码非 0，由外层 bin/hook 输出「已隐藏」。
import { readFileSync } from 'node:fs';

import { findPlaceholderWrite, maskToolResult } from './tool-result.ts';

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

const WRITE_TOOLS = /^(?:Write|Edit|MultiEdit|NotebookEdit|apply_patch)$/;

function denyWrite(event: Json): Json {
  const reason = WRITE_TOOLS.test(toText(event.tool_name))
    ? findPlaceholderWrite(toObject(event.tool_input))
    : undefined;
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

function decideClaude(event: Json): Json {
  if (event.hook_event_name === 'PreToolUse') {
    return denyWrite(event);
  }
  const masked = maskToolResult(toObject(event.tool_input), event.tool_response);
  return isSame(masked, event.tool_response)
    ? {}
    : { hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: masked } };
}

function decideCodex(event: Json): Json {
  if (event.hook_event_name === 'PreToolUse') {
    return denyWrite(event);
  }
  const masked = maskToolResult(toObject(event.tool_input), event.tool_response);
  return isSame(masked, event.tool_response) ? {} : { decision: 'block', reason: toText(masked) };
}

function decideAgy(event: Json): Json {
  const input = toObject(toObject(event.toolCall).args);
  if (event.hookEventName === 'PreToolUse') {
    const reason = 'CommandLine' in input ? undefined : findPlaceholderWrite(input);
    return reason === undefined ? {} : { decision: 'deny', reason };
  }
  const masked = maskToolResult(input, event.result);
  return isSame(masked, event.result) ? {} : { overwriteResult: toText(masked) };
}

const DECIDERS: Readonly<Record<string, (event: Json) => Json>> = {
  claude: decideClaude,
  codex: decideCodex,
  agy: decideAgy,
};

const agent = process.argv[2] ?? '';
const decide = DECIDERS[agent];
if (decide === undefined) {
  throw new Error(
    `readGator：不认识的 agent「${agent}」，可用：${Object.keys(DECIDERS).join('、')}`,
  );
}
const event = toObject(JSON.parse(readFileSync(0, 'utf8')));
process.stdout.write(JSON.stringify(decide(event)));

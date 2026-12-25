import assert from 'node:assert/strict';
import { test } from 'node:test';

import { doesPrintSensitiveFile } from './sensitive-command.ts';

const PRINTING = [
  'cat .env',
  'cat ./app/.env.local',
  'cat .env*',
  'cat<.env',
  "eval 'cat .env' < /dev/null && pwd -P >| /tmp/x",
  'cd ~/.aws && head -5 credentials',
  'grep KEY .env',
  'grep -n "KEY" config/.env | cut -d= -f2',
  'sudo cat ~/.netrc',
  'X=$(cat .env); echo "$X"',
  'ls -la && cat .env',
  'if true; then cat .env; fi',
  'python3 -c "print(open(\'.env\').read())"',
  'git show HEAD:.env',
  'git -C repo diff .env',
  'git log -p .env',
  'git -C repo log -p -1 .env',
  'grep -eDB .env',
  'grep -f pat.txt .env',
  "rg -g '.env' DB",
  'find . -name .env -exec cat {} +',
  'kubectl get -f secrets.yaml -o yaml',
];

const NOT_PRINTING = [
  'ls -la .env',
  'cp .env.example .env',
  'cat .env.example',
  'source .env && pnpm dev',
  'node --env-file=.env app.js',
  'docker compose --env-file .env up -d',
  'cat > .env <<EOF',
  'echo A=1 >> .env',
  'git add .env',
  'git log --oneline .env',
  'git commit -m "ignore .env"',
  'git -C repo status .env',
  'grep -rn "process.env" src',
  String.raw`rg '\.env' src`,
  'node -e "console.log(process.env.HOME)"',
  'find . -name .env',
  'gh secret list',
  'pnpm test',
];

void test('会打印 .env 这类文件内容的命令', () => {
  assert.deepEqual(
    PRINTING.filter((command) => !doesPrintSensitiveFile(command)),
    [],
  );
});

void test('提到了文件名、但不打印内容的命令', () => {
  assert.deepEqual(
    NOT_PRINTING.filter((command) => doesPrintSensitiveFile(command)),
    [],
  );
});

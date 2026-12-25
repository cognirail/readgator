import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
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

void test('通配符按实际文件判断', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'readgator-'));
  for (const name of ['k8s', 'src', 'dotfile']) {
    mkdirSync(path.join(directory, name));
  }
  for (const file of ['k8s/app.secret.yaml', 'k8s/service.yaml', 'src/a.ts', 'dotfile/.env']) {
    writeFileSync(path.join(directory, file), '');
  }
  for (const command of [
    `cd ${directory}/k8s && cat *`,
    `cat ${directory}/k8s/*`,
    `cat ${directory}/*/*`,
    `cd ${directory} && head -5 k8s/*.yaml`,
    `cat ${directory}/k8s/app.s?cret.yaml`,
    `cat ${directory}/dotfile/.*`,
  ]) {
    assert.ok(doesPrintSensitiveFile(command), command);
  }
  for (const command of [
    `cd ${directory}/src && cat *`,
    `cat ${directory}/k8s/service*`,
    `cat ${directory}/dotfile/*`,
    `cd ${directory}/k8s && ls *`,
    `cd ${directory}/k8s && grep -n name *`,
    `cd ${directory}/k8s && awk '$1 == "*"' service.yaml`,
    `cd ${directory}/k8s && sed 's|/*|/|g' service.yaml`,
    `cd ${directory}/k8s && jq 'select(.a == "*")' a.json`,
  ]) {
    assert.ok(!doesPrintSensitiveFile(command), command);
  }
});

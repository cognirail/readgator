import assert from 'node:assert/strict';
import { test } from 'node:test';

import { findSecretRead } from './secret-read.ts';

const REFUSED = [
  'cat dev/a/a.secret.yaml',
  'cat < a.secret.yaml',
  'cat dev/*/*.secret.yaml',
  'cd repo && head -20 a.secret.yaml',
  'git show origin/main:dev/a/a.secret.yaml',
  'git -C repo show "HEAD:dev/a/a.secret.yaml" | sed -n 1,20p',
  'git diff HEAD~1 -- a.secret.yaml',
  'git log -p -1 -- a.secret.yaml',
  'grep -n DB_PWD a.secret.yaml',
  String.raw`grep -nE "^ +\w+:" a.secret.yaml | cut -d: -f1`,
  "sed -E 's/: .*/: x/' a.secret.yaml",
  "yq '.stringData | keys' secrets.yaml",
  'echo "$(cat a.secret.yaml)"',
  'if true; then cat a.secret.yaml 2>/dev/null; fi',
  'cat a.secret.yaml_bak',
  'git log --stat -p -- a.secret.yaml',
  "awk 'NR>1' a.secret.yaml",
  "sed 's/^/>/' a.secret.yaml",
  'grep -eDB_PWD a.secret.yaml',
  'rg --regexp=DB_PWD a.secret.yaml',
  'git grep DB_PWD -- a.secret.yaml',
  'cat "my dir/a.secret.yaml"',
  'echo k=$(cat a.secret.yaml)',
  'echo "DB=$(kubectl get secret demo -o yaml)"',
  'echo `cat a.secret.yaml`',
  'envsubst < a.secret.yaml',
  'kubectl get secret demo -o yaml',
  'kubectl get Secret demo -o yaml',
  'kubectl get secret.v1 demo -o yaml',
  "kubectl get secret demo -o 'go-template={{range $k, $v := .data}}{{$v}}{{end}}'",
  'kubectl get secret demo -o "jsonpath={.data.a} {.data.b}"',
  'kubectl -n prod get secrets -ojson',
  'kubectl get secret/demo --output=yaml',
  'kubectl get configmap,secret -o yaml',
  "kubectl get secret demo -o jsonpath='{.data.a}' | base64 -d",
  'kubectl diff -f a.secret.yaml',
  'kubectl get -f a.secret.yaml -o yaml',
  'kubectl apply --dry-run=client --filename=a.secret.yaml -o yaml',
  'kubectl get secret demo -o yaml | kubectl apply --dry-run=client -o yaml -f -',
  'git log -U3 -- a.secret.yaml',
  'git log -L 1,10:a.secret.yaml',
  'git log --patch-with-stat -- a.secret.yaml',
  'timeout 10 kubectl get secret demo -o yaml',
  'env KUBECONFIG=/tmp/k kubectl get secret demo -o yaml',
  "rg DB_PWD -g '*.secret.yaml'",
  "grep -rn DB_PWD --include='*.secret.yaml' .",
  'grep -rne DB_PWD a.secret.yaml',
  "kubectl patch secret demo -p '{}' -o yaml",
  'kubectl label secret demo a=b -o yaml',
  'grep -esecret a.secret.yaml',
  'rg -tyaml password a.secret.yaml',
  'rg -L password a.secret.yaml',
  'kubectl get secret demo -o yaml | grep -esecret',
  'git blame -s a.secret.yaml',
  'echo "Bearer $(cat a.secret.yaml)"',
  'echo "$(echo $(cat a.secret.yaml))"',
  `echo "$(cat a.secret.yaml | sed 's/(a)/b/')"`,
];

const ALLOWED = [
  'ls dev/a/a.secret.yaml',
  'git log --oneline -- a.secret.yaml',
  'git diff --stat -- a.secret.yaml',
  'git show --name-only HEAD -- a.secret.yaml',
  'git add a.secret.yaml',
  'git commit -m "改 a.secret.yaml：cat a.secret.yaml 不再打印"',
  'git ls-tree -r --name-only HEAD | grep secret.yaml',
  "find . -name '*.secret.yaml' | head",
  'grep -c DB_PWD a.secret.yaml',
  'grep -rl DB_PWD dev/a.secret.yaml',
  'cat a.secret.yaml | wc -l',
  'git show HEAD:a.secret.yaml | shasum',
  'git show HEAD:a.secret.yaml > /tmp/a.yaml',
  "sed -i '' 's/a/b/' a.secret.yaml",
  'KEY=$(yq .stringData.KEY a.secret.yaml) node call.mjs',
  'node bump.mjs a.secret.yaml',
  'kubectl apply -f a.secret.yaml',
  'git show --stat HEAD -- a.secret.yaml',
  'git show -s HEAD -- a.secret.yaml',
  'git cat-file -e HEAD:a.secret.yaml',
  'git grep a.secret.yaml',
  'grep -C 3 a.secret.yaml docs/deploy.md',
  'grep -rn "cat a.secret.yaml" docs',
  'rg --count-matches DB_PWD a.secret.yaml',
  'diff -q a.secret.yaml b.secret.yaml',
  'sort -o a.secret.yaml a.secret.yaml',
  '(cat a.secret.yaml) > /tmp/a.yaml',
  '{ cat a.secret.yaml; } > /tmp/a.yaml',
  'V="$(cat a.secret.yaml)"; echo ok',
  'V+=$(cat a.secret.yaml)',
  'V=($(cat a.secret.yaml))',
  'V=`cat a.secret.yaml`',
  'kubectl get secret demo -o yaml &> /tmp/a.yaml',
  'kubectl get secret',
  'kubectl get secret demo -o name',
  'kubectl get pods -o yaml',
  'kubectl describe secret demo',
  'cat > note.md <<EOF\ncat a.secret.yaml\nEOF',
  'cat .env',
  'cat a.secret.yaml.example',
  'grep -rn -e a.secret.yaml deploy/',
  'rg -t yaml a.secret.yaml deploy/',
  "rg DB_PWD -g '!*.secret.yaml'",
  "sed -Ei '' 's/a/b/' a.secret.yaml",
  'cat a.secret.yaml | kubectl apply -f -',
  'kubectl get secret demo -o yaml | kubectl create -n b -f -',
  'timeout 10 git add a.secret.yaml',
  `AUTH="Bearer $(kubectl get secret demo -o jsonpath='{.data.a}' | base64 -d)"`,
  `URL="postgres://u:$(kubectl get secret demo -o jsonpath='{.data.a}' | base64 -d)@h/db"`,
  'URL="u:$(cat a.secret.yaml)@$(cat b.secret.yaml)/db"',
  "grep -rn password --exclude '*.secret.yaml' .",
  'grep -L password a.secret.yaml',
  'kubectl create secret generic demo --from-file=a.txt --dry-run=client -o yaml | kubeseal',
  'cat src/secret-read.ts',
];

void test('写明了要打印 Secret 的命令，执行前拒绝', () => {
  assert.deepEqual(
    REFUSED.filter((command) => findSecretRead('Bash', { command }) === undefined),
    [],
  );
});

void test('不打印内容的命令、别的文件，照常执行', () => {
  assert.deepEqual(
    ALLOWED.filter((command) => findSecretRead('Bash', { command }) !== undefined),
    [],
  );
});

void test('各家的读文件工具', () => {
  assert.match(findSecretRead('Read', { file_path: '/a/a.secret.yaml' }) ?? '', /已拒绝/);
  assert.match(findSecretRead('view_file', { AbsolutePath: '/a/a.secret.yaml' }) ?? '', /已拒绝/);
  assert.match(findSecretRead('read', { path: 'a.secret.yaml' }) ?? '', /已拒绝/);
  assert.match(findSecretRead('run_command', { CommandLine: 'cat a.secret.yaml' }) ?? '', /已拒绝/);
  assert.equal(findSecretRead('Read', { file_path: '/a/.env' }), undefined);
  assert.equal(findSecretRead('Write', { file_path: '/a/a.secret.yaml' }), undefined);
});

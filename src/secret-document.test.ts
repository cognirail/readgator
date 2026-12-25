import assert from 'node:assert/strict';
import { test } from 'node:test';

import { maskText } from './mask.ts';
import { SecretDocumentMask } from './secret-document.ts';
import { MASKED_VALUE, PLAIN_PASSWORD } from './testing/fake-secret.ts';

const toNothing = (): undefined => undefined;
const mask = (text: string): string => maskText(text, false, toNothing);

/** 部署仓里的写法：YAML 键值、JS、.env 三种格式混在一个文件里 */
const SOURCE = `apiVersion: v1
kind: Secret
metadata:
  name: demo
stringData:
  DB_PWD: ${PLAIN_PASSWORD}
  env.js: |
    module.exports = {
      mysql: { user: 'demo', password: '${PLAIN_PASSWORD}' },
    };
    connect('${PLAIN_PASSWORD}');
  .env: |
    API_TOKEN=${PLAIN_PASSWORD}
`;
/** kubectl get -o yaml：按字母序，data 在 kind 前面 */
const KUBECTL = `apiVersion: v1
data:
  DB_PWD: ${PLAIN_PASSWORD}
kind: Secret
metadata:
  name: demo
`;
const CONFIG_MAP = `apiVersion: v1
data:
  LOG_LEVEL: debug
kind: ConfigMap
metadata:
  name: demo
`;
const LIST = `apiVersion: v1
items:
${[KUBECTL, CONFIG_MAP]
  .map((text) => `- ${text.trimEnd().replaceAll('\n', '\n  ')}\n`)
  .join('')}kind: List
`;
const PRETTY_JSON = JSON.stringify(
  { apiVersion: 'v1', data: { DB_PWD: PLAIN_PASSWORD }, kind: 'Secret', metadata: {} },
  null,
  4,
);

const numbered = (text: string, separator: string): string =>
  text
    .split('\n')
    .map((line, index) => `${String(index + 1).padStart(6)}${separator}${line}`)
    .join('\n');

void test('命令里看不出读了什么时，Secret 的值也全部遮住', () => {
  const cases: Readonly<Record<string, string>> = {
    SOURCE,
    KUBECTL,
    LIST,
    PRETTY_JSON,
    'JSON 写成一行': JSON.stringify(JSON.parse(PRETTY_JSON)),
    '一行 JSON 又被转义过': JSON.stringify(JSON.stringify(JSON.parse(PRETTY_JSON))),
    'cat -n': numbered(SOURCE, '\t'),
    行号后面是冒号: numbered(KUBECTL, ':'),
    '没有文件名的 diff': SOURCE.replaceAll(/^(?=.)/gm, '+'),
    'diff 里只加了一行': SOURCE.replaceAll(/^(?=.)/gm, ' ').replace('   DB_PWD', '+  DB_PWD'),
    开头被截掉: SOURCE.slice(SOURCE.indexOf('stringData')),
    '还没到 kind 就被截断': KUBECTL.slice(0, KUBECTL.indexOf('kind')),
    '开头被截掉，从 data 开始': KUBECTL.slice(KUBECTL.indexOf('data')),
    'grep -n 的上下文行': SOURCE.split('\n')
      .map((line, index) => `${String(index + 1)}${index === 0 ? ':' : '-'}${line}`)
      .join('\n'),
    'grep -rn，前面有文件名': SOURCE.replaceAll(/^(?=.)/gm, 'k8s/deploy.yaml:3:'),
    'grep -r，没有行号': SOURCE.replaceAll(/^(?=.)/gm, 'k8s/deploy.yaml-'),
    'diff 里删了注释和空行': SOURCE.replaceAll(/^(?=.)/gm, ' ').replace(
      ' stringData:\n',
      ' stringData:\n-# old\n-\n',
    ),
    'diff 里删了列表的一项': LIST.replaceAll(/^(?=.)/gm, '-'),
    'diff 的第二段': `${SOURCE.replaceAll(/^(?=.)/gm, ' ')}@@ -50,2 +50,2 @@\n+  B: ${PLAIN_PASSWORD}\n`,
    'diff 两段都在 data 里，看不到 kind': `@@ -1,3 +1,3 @@\n apiVersion: v1\n data:\n+  A: b\n@@ -20,2 +20,2 @@ data:\n+  B: ${PLAIN_PASSWORD}\n`,
    'diff 只有 stringData 里的一段': `@@ -5,2 +5,2 @@ stringData:\n   A: b\n+  B: ${PLAIN_PASSWORD}\n`,
    '值里有 ---': SOURCE.replace('stringData:\n', 'stringData:\n  a.yaml: |\n    ---\n    b: c\n'),
    行号后面是空行: `1\tapiVersion: v1\n2\tkind: Secret\n3\t\n4\tdata:\n5\t  A: ${PLAIN_PASSWORD}\n`,
    几份连着: `${CONFIG_MAP}${SOURCE}---\n${KUBECTL}${SOURCE}`,
    带注释: SOURCE.replace('kind: Secret', 'kind: Secret # demo'),
    'diff 的段头后面有值': `@@ -5,2 +5,2 @@ stringData:\n+  A: b\n@@ -9,2 +9,2 @@ DB: ${PLAIN_PASSWORD}\n+  C: d\n`,
    换行是CRLF: SOURCE.replaceAll('\n', '\r\n'),
    前面有别的输出: `=== demo ===\n${SOURCE}`,
    像行号的键: SOURCE.replace(
      'stringData:\n',
      () => `stringData:\n  8080: a\n  9090:${PLAIN_PASSWORD}\n`,
    ),
  };
  for (const [name, text] of Object.entries(cases)) {
    const masked = mask(text);
    assert.ok(text.includes(PLAIN_PASSWORD), name);
    assert.ok(!masked.includes(PLAIN_PASSWORD), `${name}\n${masked}`);
  }
});

void test('Secret 只留名字，结束后的输出不变', () => {
  assert.equal(
    mask(`before\n${KUBECTL}---\n${CONFIG_MAP}after: 1\ndone\n`),
    `before
apiVersion: ${MASKED_VALUE}
data:
  DB_PWD: ${MASKED_VALUE}
kind: ${MASKED_VALUE}
metadata:
  name: ${MASKED_VALUE}
---
${CONFIG_MAP}after: 1
done
`,
  );
  assert.ok(
    mask(`\`\`\`yaml\n${SOURCE}\`\`\`\n\n正文照常显示\n`).endsWith('```\n\n正文照常显示\n'),
  );
});

void test('不是 Secret 的内容一个字都不变', () => {
  const texts = [
    CONFIG_MAP,
    'apiVersion: v1\nkind: Service\nspec:\n  ports: [80]\n',
    'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\n',
    'apiVersion: external-secrets.io/v1\nkind: ExternalSecret\nspec:\n  a: b\n',
    'apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nspec:\n  a: b\n',
    '文中提到 kind: Secret 和 stringData: 的一句话\n下一行\n',
    "const a = { kind: 'Secret', name: 'x' };\nconst b = 1;\n",
    'apiVersion: v1\n',
    CONFIG_MAP.slice(CONFIG_MAP.indexOf('data')),
    CONFIG_MAP.replace('LOG_LEVEL: debug', 'a.yaml: |\n    ---\n    b: c'),
    CONFIG_MAP.replace('debug', () => 'x'.repeat(1_200_000)),
    'data:\n  a: b\nother: c\n',
    'data: {"a":1}\n\ndata: {"a":2}\n\n',
    // 只引用 Secret 的名字
    'apiVersion: v1\ninvolvedObject:\n  apiVersion: v1\n  kind: Secret\n  name: a\nkind: Event\n',
    'patches:\n  - target:\n      kind: Secret\n      name: a\n    patch: b\n',
    '{"apiVersion":"v1","kind":"Secret","name":"demo"}\n',
    "const ref = {\n  apiVersion: 'v1',\n  kind: 'Secret',\n  name: 'demo',\n};\n",
    // 没有 kind 的接口响应
    '{\n  "apiVersion": "v1",\n  "data": {\n    "status": "ok"\n  }\n}\n',
    'no newline',
    '',
    '\n\n',
  ];
  assert.deepEqual(
    texts.map((text) => mask(text)),
    texts,
  );
});

void test('分几次到，结果和一次到相同', () => {
  const text = `before\n${LIST}---\n${SOURCE}after\n`;
  const whole = new SecretDocumentMask();
  const lines = new SecretDocumentMask();
  const pieces = text.split(/(?<=\n)/).map((line) => lines.push(line));
  assert.equal(pieces.join('') + lines.flush(), whole.push(text) + whole.flush());
});

void test('中途取走攒着的，后面的行接着遮', () => {
  const documents = new SecretDocumentMask();
  const lines = SOURCE.split(/(?<=\n)/).map((line) => documents.push(line) + documents.flush());
  assert.ok(!lines.join('').includes(PLAIN_PASSWORD));
});

void test('很大的 Secret 分段放出，也不漏', () => {
  const rows = Array.from(
    { length: 60_000 },
    (_, index) => `    row ${String(index)} ${PLAIN_PASSWORD}`,
  );
  const masked = mask(`${SOURCE}  big: |\n${rows.join('\n')}\n`);
  assert.ok(!masked.includes(PLAIN_PASSWORD));
});

void test('diff 里的 Secret：段头、增减号和名字留着', () => {
  const diff = `@@ -5,2 +5,2 @@ stringData:\n     A: b\n-    DB=old\n+    DB=${PLAIN_PASSWORD}\n`;
  const names = ['     A: ', '-    DB=', '+    DB='].map((name) => `${name}${MASKED_VALUE}\n`);
  assert.equal(mask(diff), `@@ -5,2 +5,2 @@ stringData:\n${names.join('')}`);
});

const NAME = 'metadata:\n  name: a\n';
const P = PLAIN_PASSWORD;
const JSON_SECRET = { apiVersion: 'v1', data: { A: P, B: P }, kind: 'Secret' };
const JSON_MAP = { apiVersion: 'v1', data: { host: 'plain' }, kind: 'ConfigMap' };
const toJson = (value: unknown): string => `${JSON.stringify(value, undefined, 4)}\n`;
/** 各种写法；列表里夹一个不该遮的 ConfigMap */
const WRITINGS: Readonly<Record<string, string>> = {
  手写: `apiVersion: v1\nkind: Secret\n${NAME}data:\n  A: ${P}\n  B: |\n    x: ${P}\n    ${P}\n`,
  'kind 在前': `kind: Secret\napiVersion: v1\n${NAME}stringData: # n\n  A: ${P}\n  "b.c": "${P}"\n`,
  字母序: `apiVersion: v1\ndata:\n  A: ${P}\nstringData:\n  B: ${P}\nkind: Secret\n${NAME}`,
  列表: `apiVersion: v1\nitems:\n- apiVersion: v1\n  data:\n    A: ${P}\n  kind: Secret\n- apiVersion: v1\n  data:\n    host: plain\n  kind: ConfigMap\n- apiVersion: v1\n  data:\n    B: ${P}\n  kind: Secret\nkind: List\n`,
  '列表，kind 在前': `kind: List\napiVersion: v1\nitems:\n  - kind: ConfigMap\n    apiVersion: v1\n    data:\n      host: plain\n  - kind: Secret\n    apiVersion: v1\n    data:\n      A: ${P}\n`,
  JSON: toJson(JSON_SECRET),
  'JSON，kind 在前': toJson({ kind: 'Secret', apiVersion: 'v1', stringData: { A: P } }),
  'JSON 列表': toJson({
    apiVersion: 'v1',
    items: [JSON_SECRET, JSON_MAP, JSON_SECRET],
    kind: 'List',
  }),
};
const eachLine = (text: string, change: (line: string, index: number) => string): string =>
  text
    .split(/(?<=\n)/)
    .map((line, index) => change(line, index))
    .join('');
const WAYS: Readonly<Record<string, (text: string) => string>> = {
  原样: (text) => text,
  缩进: (text) => eachLine(text, (line) => `    ${line}`),
  'cat -n': (text) => eachLine(text, (line, index) => `${String(index + 1).padStart(6)}\t${line}`),
  'grep -rn -A': (text) =>
    eachLine(text, (line, index) => `k8s/a.yaml-${String(index + 1)}-${line}`),
  新增: (text) => '@@ -0,0 +1,9 @@\n' + eachLine(text, (line) => `+${line}`),
  删除: (text) => '@@ -1,9 +0,0 @@\n' + eachLine(text, (line) => `-${line}`),
  '删除，没有段头': (text) => eachLine(text, (line) => `-${line}`),
  改值: (text) =>
    '@@ -1,9 +1,9 @@\n' +
    eachLine(text, (line) => (line.includes(P) ? `-${line}+${line}` : ` ${line}`)),
};

void test('每种写法、每种读法、从任何一行断开再到，值都不漏；夹在中间的 ConfigMap 不动', () => {
  for (const [writing, source] of Object.entries(WRITINGS)) {
    for (const [way, change] of Object.entries(WAYS)) {
      const text = change(source);
      const lines = text.split(/(?<=\n)/);
      for (const cut of lines.keys()) {
        const stream = new SecretDocumentMask();
        const before = stream.push(lines.slice(0, cut).join('')) + stream.flush();
        const masked = before + stream.push(lines.slice(cut).join('')) + stream.flush();
        assert.ok(!masked.includes(P), `${writing} / ${way} / 第 ${String(cut)} 行\n${masked}`);
      }
      assert.equal(mask(text).includes('plain'), source.includes('plain'), `${writing} / ${way}`);
    }
  }
});

void test('diff 分成几段：后面几段里还是这份 Secret', () => {
  const first = `@@ -1,5 +1,5 @@\n apiVersion: v1\n items:\n - apiVersion: v1\n   kind: Secret\n   metadata:\n+    name: b\n`;
  const masked = mask(`${first}@@ -18,2 +18,2 @@ items:\n     k: ${P}\n+    p: ${P}\n`);
  assert.ok(!masked.includes(P), masked);
});

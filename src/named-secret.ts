// 名字像密钥、值又像随机串的，遮住值。不看是哪家的密钥，也不用知道来自哪个文件：
// 文件名常被 grep、tail 滤掉。只在这里用，不进 gator-rules：gitGator 误拦一处就推不了代码。
import { placeholderFor } from './gator-rules/index.ts';

export const SECRET_NAME = /passw(?:or)?d|secret|token|credential|(?:api|access|private)[_.-]?key/i;

const PLACEHOLDER = placeholderFor('secret:value');

/** 配置里常用空格对齐，所以等号两边多留一些 */
const EQUALS = String.raw`\s{0,40}(?:=>|:=|[:=])\s{0,40}`;
/** apiKey: string = '…'、Go 的 apiKey string = "…" */
const TYPED = String.raw`(?:\s{0,3}:\s{0,3}|\s{1,3})[A-Za-z&][\w.<>?|]{0,30}\s{0,3}=\s{0,40}`;
/** 命令行的 --password 值 */
const FLAG = String.raw`(?<=--[\w-]{1,100})\s{1,3}`;
/** 从名字里的关键词开始匹配，不从名字开头：几 MB 长的一行也是线性的 */
const NAME = String.raw`(?:${SECRET_NAME.source})[\w.-]{0,60}(?:(?:\\*["'\x60])?(?:${TYPED}|${EQUALS})|${FLAG})`;
/** JSON 里转义的斜杠与 \u0026 是值的一部分；反斜杠加引号是值的结尾 */
const ESCAPE = String.raw`\\(?=[/u])`;
/** 变量和网址不是密钥本身；不匹配它们，网址里的 ?token=… 才接着查得到 */
const NOT_REFERENCE = String.raw`(?!\$(?:[{(]|\w+(?:[\s"'\x60]|$))|\w{1,20}:\/\/)`;
const QUOTED = String.raw`\\*["'\x60]${NOT_REFERENCE}(?:[^\s"'\x60\\]|${ESCAPE}){16,}`;
/** & 后面是网址里的下一个参数 */
const BARE = String.raw`${NOT_REFERENCE}(?:[^\s"'\x60\\,;(){}<>&|]|${ESCAPE}){16,}`;
const NAMED_VALUE = new RegExp(`(${NAME})(${QUOTED}|${BARE})`, 'gi');
const OPENING_QUOTE = /^\\*["'`]/;

const MIN_KINDS = 8;
const MIN_MIXED = 12;

/** 单词、路径、版本号里，字母和数字很少混在同一段；随机串几乎每段都混着。中文说明、模板不算 */
function isRandom(value: string): boolean {
  const mixed = value
    .split(/[-_./:]+/)
    .filter((part) => /[A-Za-z]/.test(part) && /\d/.test(part))
    .join('');
  return (
    mixed.length >= MIN_MIXED &&
    new Set(value).size >= MIN_KINDS &&
    /^[!-~]+$/.test(value) &&
    !value.includes('${')
  );
}

export function maskNamedSecrets(line: string): string {
  return line.replaceAll(NAMED_VALUE, (whole, name: string, quoted: string, at: number) => {
    const quote = OPENING_QUOTE.exec(quoted)?.[0] ?? '';
    // 后面跟着左括号的是函数名
    const isCall = quote === '' && line[at + whole.length] === '(';
    return isCall || !isRandom(quoted.slice(quote.length)) ? whole : name + quote + PLACEHOLDER;
  });
}

export function hasNamedSecret(text: string): boolean {
  return maskNamedSecrets(text) !== text;
}

/** Kubernetes 的环境变量：- name: API_KEY，值在下一行的 value: 里 */
const NAME_LINE = /\bname["']?\s{0,3}:\s{0,3}["']?([\w.-]{1,100})["']?\s{0,3},?\s*$/;
const VALUE_LINE = /^(.{0,200}?\bvalue["']?\s{0,3}:\s{0,3})(.*)$/s;
const ANY_NAME = 'token:';

/** 逐行遮，记得上一行的名字。一份输出用同一个 */
export class NamedSecretMask {
  private isAfterName = false;

  next(line: string): string {
    const [, head, value = ''] = (this.isAfterName ? VALUE_LINE.exec(line) : null) ?? [];
    this.isAfterName = SECRET_NAME.test(NAME_LINE.exec(line.slice(0, 300))?.[1] ?? '');
    return head === undefined
      ? maskNamedSecrets(line)
      : head + maskNamedSecrets(ANY_NAME + value).slice(ANY_NAME.length);
  }
}

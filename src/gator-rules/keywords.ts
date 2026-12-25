// 私有词规则：词表由使用方给，这里只负责解析和匹配。输入可以是 latin1 字节串，所以只折叠 ASCII。

export interface KeywordRule {
  /** kw:<小写词>；含词本身，不能直接打印 */
  readonly id: string;
  /** 命中返回命中的原文，否则 undefined */
  findMatch(line: string): string | undefined;
}

export type KeywordParseResult =
  | { readonly ok: true; readonly rules: readonly KeywordRule[] }
  | { readonly ok: false; readonly emptyWordLine: number };

const ASCII_SPACES = new Set(['\t', '\n', '\v', '\f', '\r', ' ']);

/** 只去 ASCII 空白：String#trim 会去掉 0xA0，而它可能是中文 UTF-8 编码的末字节 */
export function asciiTrim(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && ASCII_SPACES.has(text.charAt(start))) {
    start++;
  }
  while (end > start && ASCII_SPACES.has(text.charAt(end - 1))) {
    end--;
  }
  return text.slice(start, end);
}

/** 只折叠 ASCII 字母，字节 0x80 以上原样保留：多字节字符的某个字节不会被当成拉丁字母折叠 */
export function asciiLower(text: string): string {
  return text.replaceAll(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function isWordCharacter(character: string | undefined): boolean {
  return character !== undefined && /[A-Za-z0-9]/.test(character);
}

/** 大小写不敏感；isWholeWord 时前后不能紧挨 ASCII 字母数字 */
class Keyword implements KeywordRule {
  private readonly needle: string;
  private readonly isWholeWord: boolean;
  readonly id: string;

  constructor(keyword: string, isWholeWord: boolean) {
    this.needle = asciiLower(keyword);
    this.id = `kw:${this.needle}`;
    this.isWholeWord = isWholeWord;
  }

  findMatch(line: string): string | undefined {
    const haystack = asciiLower(line);
    for (
      let from = haystack.indexOf(this.needle);
      from !== -1;
      from = haystack.indexOf(this.needle, from + 1)
    ) {
      const end = from + this.needle.length;
      if (!this.isWholeWord || (!isWordCharacter(line[from - 1]) && !isWordCharacter(line[end]))) {
        return line.slice(from, end);
      }
    }
    return undefined;
  }
}

const WHOLE_WORD_PREFIX = 'word:';

/** 词表：一行一个，# 开头为注释；word:<词> 只按整词命中，word: 后为空算格式错误 */
export function parseKeywords(text: string): KeywordParseResult {
  const rules: KeywordRule[] = [];
  for (const [index, rawLine] of text.split('\n').entries()) {
    const line = asciiTrim(rawLine);
    if (line === '' || line.startsWith('#')) {
      continue;
    }
    if (!line.startsWith(WHOLE_WORD_PREFIX)) {
      rules.push(new Keyword(line, false));
      continue;
    }
    const word = line.slice(WHOLE_WORD_PREFIX.length);
    if (word === '') {
      return { ok: false, emptyWordLine: index + 1 };
    }
    rules.push(new Keyword(word, true));
  }
  return { ok: true, rules };
}

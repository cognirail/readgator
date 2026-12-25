// 由 scripts/convert-betterleaks.py 生成，不手改。
// 来源：https://github.com/betterleaks/betterleaks 的 config/betterleaks.toml
// 版本 main@2026-12-24，提交 02855b784a231ac65d38d77b030f994013b2693f，MIT 许可，原文见同目录 LICENSE-betterleaks。
// 只取高置信度规则的 id、keywords、regex、valueGroup；去掉了联网校验（validate、analyze、revoke）、
// 熵与文本过滤（filter、prefilter）、组合条件（components）等字段。

export interface ImportedRule {
  readonly id: string;
  /** 小写；所在行出现其中任意一个才跑正则 */
  readonly keywords: readonly string[];
  readonly source: string;
  /** 要遮的捕获组，0 为整个命中；不写则取参与匹配的各组的并集，没有捕获组时取整个命中 */
  readonly valueGroup?: number;
}

export const BETTERLEAKS_RULES: readonly ImportedRule[] = [
  {
    id: 'secret:1password-secret-key',
    keywords: ['a3-'],
    source: String.raw`\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b`,
  },
  {
    id: 'secret:1password-service-account-token',
    keywords: ['ops_eyj'],
    source: 'ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}',
  },
  {
    id: 'secret:abuseipdb-api-key.1',
    keywords: ['abuseipdb'],
    source: String.raw`(?i:(?:(?i:(?:abuseipdb)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:abuseipdb)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:abuseipdb)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:abuseipdb)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:abuseipdb)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:adafruit-api-key',
    keywords: ['adafruit'],
    source: String.raw`(?i:(?:(?i:(?:adafruit)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:adafruit)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:adafruit)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:adafruit)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:adafruit)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9_-]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:adobe-client-secret',
    keywords: ['p8e-'],
    source: String.raw`\b(p8e-[a-zA-Z0-9-_]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:age-secret-key',
    keywords: ['age-secret-key-1'],
    source: 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}',
  },
  {
    id: 'secret:aikido-ci-token',
    keywords: ['aik_ci_'],
    source: String.raw`\b(AIK_CI_[A-Za-z0-9]{20,44})\b`,
  },
  {
    id: 'secret:aikido-client-secret',
    keywords: ['aik_secret_'],
    source: String.raw`\b(AIK_SECRET_[A-Za-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:airtable-api-key',
    keywords: ['airtable'],
    source: String.raw`(?i:(?:(?i:(?:airtable)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:airtable)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:airtable)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:airtable)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:airtable)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{17})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:airtable-oauth-token',
    keywords: ['airtable'],
    source: String.raw`(?i:(?:(?i:(?:airtable)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:airtable)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:airtable)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:airtable)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:airtable)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([A-Z0-9]+\.v1\.[A-Z0-9_-]+\.[a-f0-9]+)(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:airtable-personnal-access-token',
    keywords: ['pat'],
    source: String.raw`\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b`,
  },
  {
    id: 'secret:aiven-auth-token',
    keywords: ['aiven'],
    source: String.raw`(?i:aiven)[\s\S]{0,32}?\b([A-Za-z0-9/+=]{372})(?:[^A-Za-z0-9/+=]|$)`,
  },
  {
    id: 'secret:algolia-api-key',
    keywords: ['algolia'],
    source: String.raw`(?i:(?:algolia)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:alibaba-secret-key',
    keywords: ['alibaba', 'aliyun'],
    source: String.raw`(?i:(?:alibaba|aliyun|secret|key)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9]{30})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:alibaba-sts-access-key-secret',
    keywords: ['alibaba', 'aliyun'],
    source: String.raw`(?i:(?:alibaba|aliyun|secret|key)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9]{30,64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:anthropic-admin-api-key',
    keywords: ['sk-ant-admin01'],
    source: String.raw`\b(sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:anthropic-api-key',
    keywords: ['sk-ant-api03'],
    source: String.raw`\b(sk-ant-api03-[a-zA-Z0-9_\-]{93}AA)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:anthropic-oauth-access-token',
    keywords: ['sk-ant-oat01'],
    source: String.raw`\b(sk-ant-oat01-[a-zA-Z0-9_\-]{80,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:anthropic-oauth-refresh-token',
    keywords: ['sk-ant-ort01'],
    source: String.raw`\b(sk-ant-ort01-[a-zA-Z0-9_\-]{80,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:apify-api-token',
    keywords: ['apify_api_'],
    source: String.raw`\b(apify_api_[A-Za-z0-9]{34,38})\b`,
  },
  {
    id: 'secret:artifactory-api-key',
    keywords: ['akcp'],
    source: String.raw`\bAKCp[A-Za-z0-9]{68,70}\b`,
  },
  {
    id: 'secret:artifactory-reference-token',
    keywords: ['cmvmd'],
    source: String.raw`\bcmVmd[A-Za-z0-9]{59}\b`,
  },
  {
    id: 'secret:asaas-api-token',
    keywords: ['$aact_'],
    source: String.raw`(?:^|[^A-Za-z0-9_-])(\$aact_(?:prod|hmlg)_[A-Za-z0-9_-]{20,100})(?:[^A-Za-z0-9_-]|$)`,
  },
  {
    id: 'secret:atlassian-api-token',
    keywords: ['atat'],
    source: String.raw`\b(ATAT[A-Za-z0-9_\-=]{100,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:authress-service-client-access-key',
    keywords: ['.acc-', '.acc_'],
    source: String.raw`(?i:\b((?:sc|ext|scauth|authress)_[a-z0-9]{5,30}\.[a-z0-9]{4,6}\.acc[_-][a-z0-9-]{10,32}\.[a-z0-9+/_=-]{30,120})\b)`,
  },
  {
    id: 'secret:aws-access-token',
    keywords: ['a3t', 'abia', 'acca', 'akia', 'asia'],
    source: String.raw`\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`,
  },
  {
    id: 'secret:aws-amazon-bedrock-api-key-long-lived',
    keywords: ['absk'],
    source: String.raw`\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:aws-amazon-bedrock-api-key-short-lived',
    keywords: ['bedrock-api-key-'],
    source: 'bedrock-api-key[-]YmVkcm9jay5hbWF6b25hd3MuY29t',
  },
  {
    id: 'secret:azure-ad-client-secret',
    keywords: ['0q~', '1q~', '2q~', '3q~', '4q~', '5q~', '6q~', '7q~', '8q~', '9q~'],
    source: String.raw`(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),])`,
  },
  {
    id: 'secret:azure-app-configuration-connection-string',
    keywords: ['azconfig.io', 'endpoint=', 'secret='],
    source: String.raw`(?i:Endpoint=(?<azure_appconfig_endpoint>https://[a-z0-9-]+\.azconfig\.io);Id=(?<azure_appconfig_id>[^;\s'"]{4,80});Secret=([A-Za-z0-9+/]{36,100}={0,2}))`,
    valueGroup: 3,
  },
  {
    id: 'secret:azure-servicebus-connection-string',
    keywords: ['endpoint=sb://', 'sharedaccesskey'],
    source: String.raw`(?i:(Endpoint=sb://[a-z0-9-]+\.servicebus\.windows\.net/;SharedAccessKeyName=[^;=\s'"]{1,128};SharedAccessKey=[A-Za-z0-9+/]{32,100}={0,2}(?:;EntityPath=[^;\s'"]{1,128})?))`,
  },
  {
    id: 'secret:azure-storage-account-key',
    keywords: ['access-key', 'access_key', 'accesskey', 'accountkey', 'storage'],
    source: String.raw`(?i:\b(?:AccountKey|(?:azure[_\s.-]*)?(?:storage[_\s.-]*)?(?:account[_\s.-]*)?(?:access[_\s.-]*)?key)\b(?s:.{0,24}?)([A-Za-z0-9+/]{86}==))`,
  },
  {
    id: 'secret:bitbucket-data-center-token',
    keywords: ['bbdc'],
    source: String.raw`\b(BBDC-[A-Za-z0-9+/=]{32,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:bitly-access-token',
    keywords: ['bitly'],
    source: String.raw`(?i:\bbitly(?:.|[\n\r]){0,32}?(?:SECRET|PRIVATE|ACCESS|KEY|TOKEN)(?:.|[\n\r]){0,32}?([a-f0-9]{40})\b)`,
  },
  {
    id: 'secret:bitrise-access-token',
    keywords: ['bitrise'],
    source: String.raw`(?i:(?:bitrise(?:[ _-]*(?:personal|workspace))?(?:[ _-]*(?:access|api))?[ _-]*token)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9_-]{60,120})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:bittrex-access-key',
    keywords: ['bittrex'],
    source: String.raw`(?i:(?:(?i:(?:bittrex)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:bittrex)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:bittrex)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:bittrex)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:bittrex)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:brave-search-api-key',
    keywords: ['bsa'],
    source: String.raw`\b(BSA[A-Za-z0-9_-]{24,40})\b`,
  },
  {
    id: 'secret:browserstack-access-key.1',
    keywords: ['browserstack'],
    source: String.raw`(?i:(?:browserstack[_.-]?(?:access[_.-]?)?(?:key|secret|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:buildkite-service-token',
    keywords: ['bkaa_', 'bkaj_', 'bkar_', 'bkct_', 'bkpat_', 'bkps_', 'bkpt_'],
    source: String.raw`\b(bkaa_[A-Za-z0-9_-]{75}|bkaj_[A-Za-z0-9_-]{333}|bkar_[A-Za-z0-9_-]{73}|bkct_[A-Za-z0-9_-]{73}|bkpt_[A-Za-z0-9_-]{199}|bkpat_[A-Za-z0-9_-]{54}|bkps_[A-Za-z0-9_-]{64})(?:$|[^A-Za-z0-9_-])`,
  },
  {
    id: 'secret:buildkite-user-access-token',
    keywords: ['bkua_'],
    source: String.raw`\b(bkua_(?:[a-z0-9]{40}|[a-z0-9]{53}))\b`,
  },
  {
    id: 'secret:cal-api-key',
    keywords: ['cal_live_'],
    source: String.raw`\b(cal_live_[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:canadian-digital-service-notify-api-key',
    keywords: ['gcntfy-'],
    source: String.raw`(?i:\b(ApiKey-v1\s+gcntfy-[a-z0-9_]+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b)`,
  },
  {
    id: 'secret:canva-client-secret',
    keywords: ['cnvca'],
    source: String.raw`\b(cnvca[a-zA-Z0-9_-]{51})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:cartesia-api-key.1',
    keywords: ['sk_car_'],
    source: String.raw`\b(sk_car_[A-Za-z0-9_]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:cerebras-api-key',
    keywords: ['csk-'],
    source: String.raw`(?i:\b(csk-[a-z0-9]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:circleci-personal-token',
    keywords: ['ccipat_'],
    source: String.raw`\b(CCIPAT_[a-zA-Z0-9]{22}_[a-z0-9]{40})`,
  },
  {
    id: 'secret:circleci-project-token',
    keywords: ['circleci'],
    source: String.raw`(?i:(?:(?i:(?:circleci)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:circleci)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:circleci)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:circleci)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:circleci)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:cisco-meraki-api-key',
    keywords: ['meraki'],
    source: String.raw`(?i:(?:(?-i:[Mm]eraki|MERAKI))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:civo-api-key',
    keywords: ['civo'],
    source: String.raw`(?i:(?:(?i:(?:civo)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:civo)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:civo)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:civo)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:civo)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{50})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:clickhouse-cloud-api-secret-key',
    keywords: ['4b1d'],
    source: String.raw`\b(4b1d[A-Za-z0-9]{38})\b`,
  },
  {
    id: 'secret:clickup-personal-api-token',
    keywords: ['clickup'],
    source: String.raw`(?i:(?:(?i:(?:clickup)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:clickup)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:clickup)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:clickup)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:clickup)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(pk_[0-9]{8,9}_[a-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:clojars-api-token',
    keywords: ['clojars_'],
    source: '(?i:CLOJARS_[a-z0-9]{60})',
  },
  {
    id: 'secret:cloudflare-api-key.1',
    keywords: ['cloudflare'],
    source: String.raw`(?i:(?:(?i:(?:cloudflare)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:cloudflare)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:cloudflare)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:cloudflare)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:cloudflare)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9_-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:cloudflare-api-key.2',
    keywords: ['cfat_', 'cfut_'],
    source: String.raw`\b(cf[ua]t_[A-Za-z0-9]{40}[a-f0-9]{8})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:cloudflare-global-api-key',
    keywords: ['cloudflare'],
    source: String.raw`(?i:(?:cloudflare)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{37})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:cloudflare-origin-ca-key',
    keywords: ['cloudflare', 'v1.0-'],
    source: String.raw`\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:cloudinary-api-secret',
    keywords: ['cloudinary'],
    source: String.raw`(?i:\bcloudinary(?:.|[\n\r]){0,32}?(?:SECRET|PRIVATE|API[_\s]?SECRET)(?:.|[\n\r]){0,32}?\b([A-Za-z0-9]{32})\b)`,
  },
  {
    id: 'secret:cloudsmith-api-key',
    keywords: ['csa_'],
    source: String.raw`\b(csa_[a-f0-9]{30}[A-Za-z0-9]{6})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:cockroachlabs-cloud-api-key',
    keywords: ['ccdb1_'],
    source: String.raw`\b(CCDB1_[A-Za-z0-9]{22}_[A-Za-z0-9]{40})\b`,
  },
  {
    id: 'secret:codecov-access-token',
    keywords: ['codecov'],
    source: String.raw`(?i:(?:(?i:(?:codecov)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:codecov)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:codecov)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:codecov)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:codecov)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([A-Z0-9-]{36})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:composio-api-key',
    keywords: ['composio'],
    source: String.raw`(?:(?i:(?:composio)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:composio)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:composio)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:composio)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:composio)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(ak_[A-Za-z0-9]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:configcat-sdk-key',
    keywords: ['configcat'],
    source: String.raw`(?i:(?:(?i:(?:configcat)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:configcat)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:configcat)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:configcat)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:configcat)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([A-Za-z0-9_-]{22}/[A-Za-z0-9_-]{22})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:configcat-sdk-key-extended',
    keywords: ['configcat-sdk-1'],
    source: String.raw`\b(configcat-sdk-1/[A-Za-z0-9_-]{22}/[A-Za-z0-9_-]{22})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:confluent-access-token',
    keywords: ['confluent'],
    source: String.raw`(?i:(?:(?i:(?:confluent)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:confluent)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:confluent)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:confluent)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:confluent)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{16})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:confluent-secret-key',
    keywords: ['confluent'],
    source: String.raw`(?i:(?:(?i:(?:confluent)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:confluent)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:confluent)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:confluent)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:confluent)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:couchbase-capella-api-key',
    keywords: ['capella', 'couchbase'],
    source: String.raw`(?i:\b(?:couchbase|capella)(?:.|[\n\r]){0,32}?(?:api(?:.|[\n\r]){0,12}?(?:key|secret)|key(?:.|[\n\r]){0,12}?secret)(?:.|[\n\r]){0,32}?\b([A-Za-z0-9+/]{60,120}={0,2})\b)`,
  },
  {
    id: 'secret:crates-io-api-key',
    keywords: ['crates'],
    source: String.raw`(?i:(?:(?i:(?:crates(?:[_.-]?io)?)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:crates(?:[_.-]?io)?)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:crates(?:[_.-]?io)?)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:crates(?:[_.-]?io)?)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:crates(?:[_.-]?io)?)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(cio[A-Za-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:curl-auth-header',
    keywords: ['curl'],
    source: String.raw`\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})[ \t\n\r](?:-H|--header)(?:=|[ \t]{0,5})(?:"(?i:(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))"(?:\B|\s|$)|'(?i:(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))'(?:\B|\s|$)|(?i:(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]((?:-[\w=~@.+/][\w=~@.+/-]{6,}|[\w=~@.+/][\w=~@.+/-]{7,}))|((?:[0-9=~@.+/_][\w=~@.+/-]{7,}|[a-z](?:[0-9=~@.+/_][\w=~@.+/-]{6,}|[a-z-](?:[0-9=~@.+/_][\w=~@.+/-]{5,}|[a-z-](?:[0-9=~@.+/_][\w=~@.+/-]{4,}|[a-z-](?:[0-9=~@.+/_][\w=~@.+/-]{3,}|[a-z-](?:[0-9=~@.+/_][\w=~@.+/-]{2,}|[a-z-](?:[0-9=~@.+/_][\w=~@.+/-]+|[a-z-]+[0-9=~@.+/_][\w=~@.+/-]*)))))))))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}((?:-[\w=~@.+/][\w=~@.+/-]{6,}|[\w=~@.+/][\w=~@.+/-]{7,})))(?:\s|[;&|)'"]|$)))))`,
  },
  {
    id: 'secret:curl-auth-user',
    keywords: ['curl'],
    source: String.raw`\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})[ \t\n\r](?:-u|--user)(?:=|[ \t]{0,5})("(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|((?:"[^"]{3,}"|'[^']{3,}'|[\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[^\s"'|&;<>()]+)))(?:\s|$)`,
  },
  {
    id: 'secret:databento-api-key',
    keywords: ['databento'],
    source: String.raw`(?i:(?:(?i:(?:databento)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:databento)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:databento)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:databento)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:databento)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(db-[A-Za-z0-9]{29})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:databricks-api-token',
    keywords: ['dapi'],
    source: String.raw`\b(dapi[a-f0-9]{32}(?:-\d)?)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:datadog-api-key',
    keywords: ['datadog'],
    source: String.raw`(?i:(?:(?i:(?:datadog)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:datadog)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:datadog)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:datadog)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:datadog)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:datadog-application-key',
    keywords: ['datadog'],
    source: String.raw`(?i:(?:(?i:(?:datadog)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:datadog)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:datadog)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:datadog)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:datadog)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([A-Za-z0-9-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:datagov-api-key',
    keywords: ['data.gov'],
    source: String.raw`(?i:(?:data\.gov)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:datastax-astra-application-token',
    keywords: ['astracs:'],
    source: String.raw`\b(AstraCS:[A-Za-z0-9]{20,})`,
  },
  {
    id: 'secret:daytona-api-key',
    keywords: ['dtn_'],
    source: String.raw`\b(dtn_[a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:deepgram-api-key',
    keywords: ['deepgram'],
    source: String.raw`(?i:(?:(?i:(?:deepgram)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:deepgram)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:deepgram)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:deepgram)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:deepgram)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:deepseek-api-key',
    keywords: ['deepseek'],
    source: String.raw`(?i:(?:(?i:(?:deepseek)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:deepseek)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:deepseek)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:deepseek)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:deepseek)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(sk-[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:defined-networking-api-token',
    keywords: ['dnkey'],
    source: String.raw`(?i:(?:dnkey)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(dnkey-[a-z0-9=_\-]{26}-[a-z0-9=_\-]{52})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:deno-account-token',
    keywords: ['ddp_'],
    source: String.raw`\b(ddp_[A-Za-z0-9]{36})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:devcycle-server-sdk-key',
    keywords: ['dvc_server_'],
    source: String.raw`\b(dvc_server_[A-Za-z0-9]{8,32})`,
  },
  {
    id: 'secret:devin-personal-api-key',
    keywords: ['apk_user_'],
    source: String.raw`\b(apk_user_[A-Za-z0-9+/]{120,180}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:devin-service-api-key',
    keywords: ['apk_'],
    source: String.raw`\b(apk_[A-Za-z0-9+/]{80,100}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:devin-service-user-token',
    keywords: ['cog_'],
    source: String.raw`\b(cog_[a-z2-7]{52})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:digitalocean-access-token',
    keywords: ['doo_v1_'],
    source: String.raw`\b(doo_v1_[a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:digitalocean-pat',
    keywords: ['dop_v1_'],
    source: String.raw`\b(dop_v1_[a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:digitalocean-refresh-token',
    keywords: ['dor_v1_'],
    source: String.raw`(?i:\b(dor_v1_[a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:discord-webhook-url',
    keywords: ['discord.com', 'discordapp.com'],
    source: String.raw`(?i:https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/(?<discord_webhook_id>[0-9]{17,19})/([a-z0-9_\-]{68})(?:[^a-z0-9_\-]|$))`,
    valueGroup: 2,
  },
  {
    id: 'secret:disqus-api-key',
    keywords: ['disqus'],
    source: String.raw`(?i:(?:(?i:(?:disqus)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:disqus)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:disqus)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:disqus)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:disqus)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:docker-swarm-join-token',
    keywords: ['swmtkn-1-'],
    source: String.raw`\b(SWMTKN-1-[a-z0-9]{50,60}-[a-z0-9]{24,30})`,
  },
  {
    id: 'secret:docker-swarm-unlock-key',
    keywords: ['swmkey-1-'],
    source: String.raw`\b(SWMKEY-1-[A-Za-z0-9+/]{40,50})`,
  },
  {
    id: 'secret:dockerhub-organization-access-token',
    keywords: ['dckr_oat_'],
    source: String.raw`\b(dckr_oat_[A-Za-z0-9_-]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:dockerhub-personal-access-token',
    keywords: ['dckr_pat_'],
    source: String.raw`\b(dckr_pat_[A-Za-z0-9_-]{27})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:doppler-api-token',
    keywords: ['dp.pt.'],
    source: String.raw`dp\.pt\.(?i:[a-z0-9]{43})`,
  },
  {
    id: 'secret:droneci-access-token',
    keywords: ['droneci'],
    source: String.raw`(?i:(?:(?i:(?:droneci)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:droneci)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:droneci)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:droneci)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:droneci)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:dropbox-long-lived-api-token',
    keywords: ['dropbox'],
    source: String.raw`(?i:(?:(?i:(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:dropbox)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:dropbox)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:dropbox)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:dropbox)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\-_=]{43})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:dropbox-short-lived-api-token',
    keywords: ['dropbox'],
    source: String.raw`(?i:(?:(?i:(?:dropbox)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:dropbox)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:dropbox)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:dropbox)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:dropbox)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(sl\.[a-z0-9\-=_]{130,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:dropbox-short-lived-api-token.2',
    keywords: ['sl.u.a'],
    source: String.raw`\b(sl\.u\.A[A-Za-z0-9_-]{999}[A-Za-z0-9_-]{0,1000})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:duffel-api-token',
    keywords: ['duffel_'],
    source: String.raw`duffel_(?:test|live)_(?i:[a-z0-9_\-=]{43})`,
  },
  {
    id: 'secret:dynatrace-api-token',
    keywords: ['dt0c01.'],
    source: String.raw`dt0c01\.(?i:[a-z0-9]{24}\.[a-z0-9]{64})`,
  },
  {
    id: 'secret:e2b-api-key',
    keywords: ['e2b_'],
    source: String.raw`\b(e2b_[a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:easypost-api-token',
    keywords: ['ezak'],
    source: String.raw`\bEZAK(?i:[a-z0-9]{54}\b)`,
  },
  {
    id: 'secret:easypost-test-api-token',
    keywords: ['eztk'],
    source: String.raw`\bEZTK(?i:[a-z0-9]{54}\b)`,
  },
  {
    id: 'secret:ebay-client-secret',
    keywords: ['ebay'],
    source: String.raw`(?:(?i:(?:\b|_|(?:^|[\s"'\x60(])(?-i:-D))(?:ebay|api[ _.-]?ebay[ _.-]?com)(?:__|[ :_.-])?(?:(?:(?:oauth|oauth2|app|api|sdk|s2s|connect|sso|oidc|login|auth|web|sandbox|live|prod|production|dev|development|staging|stage|test)(?:__|[ :_.-])?){0,2}(?:client[ _.-]?secret|app[ _.-]?secret|application[ _.-]?secret|consumer[ _.-]?secret|api[ _.-]?secret|api[ _.-]?key[ _.-]?secret|secret[ _.-]?key|client[ _.-]?credential|cert[ _.-]?id)|(?:(?:sandbox|live|prod|production|dev|development|staging|stage|test)(?:__|[ :_.-])?)?(?:secret))(?:(?:__|[:_.-])(?:sandbox|live|prod|production|dev|development|staging|stage|test))?[ \t]{0,20}[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async|add|use)?_?(?:ebay|api[ _.-]?ebay[ _.-]?com)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:ebay|api[ _.-]?ebay[ _.-]?com)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts|o|opt|cfg)\.)?|(?m:^)[ \t]*["']?(?:ebay|api[ _.-]?ebay[ _.-]?com)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:(?:(?:oauth|oauth2|app|api|sdk|s2s|connect|sso|oidc|login|auth|web|sandbox|live|prod|production|dev|development|staging|stage|test)(?:__|[ :_.-])?){0,2}(?:client[ _.-]?secret|app[ _.-]?secret|application[ _.-]?secret|consumer[ _.-]?secret|api[ _.-]?secret|api[ _.-]?key[ _.-]?secret|secret[ _.-]?key|client[ _.-]?credential|cert[ _.-]?id))(?:(?:__|[:_.-])(?:sandbox|live|prod|production|dev|development|staging|stage|test))?)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:ebay|api[ _.-]?ebay[ _.-]?com)(?:__|[ :_.-])?(?:(?:(?:oauth|oauth2|app|api|sdk|s2s|connect|sso|oidc|login|auth|web|sandbox|live|prod|production|dev|development|staging|stage|test)(?:__|[ :_.-])?){0,2}(?:client[ _.-]?secret|app[ _.-]?secret|application[ _.-]?secret|consumer[ _.-]?secret|api[ _.-]?secret|api[ _.-]?key[ _.-]?secret|secret[ _.-]?key|client[ _.-]?credential|cert[ _.-]?id)|(?:(?:sandbox|live|prod|production|dev|development|staging|stage|test)(?:__|[ :_.-])?)?(?:secret))(?:(?:__|[:_.-])(?:sandbox|live|prod|production|dev|development|staging|stage|test))?["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(PRD-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4,12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:elastic-cloud-api-key',
    keywords: ['essu_'],
    source: String.raw`\b(essu_[A-Za-z0-9_\-]{60,200}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:elevenlabs-api-key',
    keywords: ['elevenlabs'],
    source: String.raw`(?i:(?:(?i:(?:elevenlabs)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:elevenlabs)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:elevenlabs)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:elevenlabs)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:elevenlabs)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(sk_[0-9a-f]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:endorlabs-api-key',
    keywords: ['endr+'],
    source: String.raw`(?i:(?:endor(?:labs)?[\w.-]{0,20}?key|key)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(endr\+[A-Za-z0-9-]{16})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:endorlabs-api-secret',
    keywords: ['endr+'],
    source: String.raw`(?i:(?:endor(?:labs)?[\w.-]{0,20}?secret|secret)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(endr\+[A-Za-z0-9-]{16})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:etsy-open-api-key',
    keywords: ['etsy', 'x-api-key'],
    source: String.raw`(?i:(?:etsy|x-api-key)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{24}:[a-z0-9]{10,64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:exoscale-api-key',
    keywords: ['exo'],
    source: String.raw`\b(EXO[a-zA-Z0-9]{24,30})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:facebook-access-token',
    keywords: ['facebook'],
    source: String.raw`(?i:\b(\d{15,16}(\||%)[0-9a-z\-_]{27,40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:facebook-page-access-token',
    keywords: ['eaac', 'eaam'],
    source: String.raw`\b(EAA[MC](?i:[a-z0-9]{100,}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:fal-api-key.1',
    keywords: ['fal-ai', 'fal-api', 'fal-key', 'fal.ai', 'fal_ai', 'fal_api', 'fal_key', 'falai'],
    source: String.raw`(?i:(?:falai|fal_ai|fal-ai|fal.ai|fal-api|fal_api|fal_key|fal-key)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}:[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:fastly-api-token',
    keywords: ['fastly'],
    source: String.raw`(?i:(?:(?i:(?:fastly)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:fastly)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:fastly)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:fastly)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:fastly)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9_-]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:figma-personal-access-header-token',
    keywords: ['x-figma-token', 'x_figma_token', 'xfigmatoken'],
    source: String.raw`(?i:(?:x-figma-token|xfigmatoken|x_figma_token)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9A-F]{4}-[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:figma-personal-access-token',
    keywords: ['figd_'],
    source: String.raw`(?i:\b(figd_[A-Z0-9_-]{38,42})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:finnhub-access-token',
    keywords: ['finnhub'],
    source: String.raw`(?i:(?:(?i:(?:finnhub)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:finnhub)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:finnhub)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:finnhub)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:finnhub)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:firecrawl-api-key',
    keywords: ['fc-'],
    source: String.raw`\b(fc-[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:flickr-access-token',
    keywords: ['flickr'],
    source: String.raw`(?i:(?:(?i:(?:flickr)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:flickr)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:flickr)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:flickr)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:flickr)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:flutterwave-encryption-key',
    keywords: ['flwseck_test'],
    source: 'FLWSECK_TEST-(?i:[a-h0-9]{12})',
  },
  {
    id: 'secret:flutterwave-secret-key',
    keywords: ['flwseck_test'],
    source: 'FLWSECK_TEST-(?i:[a-h0-9]{32}-X)',
  },
  {
    id: 'secret:flyio-access-token',
    keywords: ['flyv1'],
    source: String.raw`\b(FlyV1\s[A-Za-z0-9=_\-,/+]{100,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:frameio-api-token',
    keywords: ['fio-u-'],
    source: String.raw`fio-u-(?i:[a-z0-9\-_=]{64})`,
  },
  {
    id: 'secret:freshbooks-access-token',
    keywords: ['freshbooks'],
    source: String.raw`(?i:(?:(?i:(?:freshbooks)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:freshbooks)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:freshbooks)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:freshbooks)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:freshbooks)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:gcp-api-key',
    keywords: ['aiza'],
    source: String.raw`\b(AIza[\w-]{35})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:gcp-application-default-credentials',
    keywords: ['.apps.googleusercontent.com'],
    source: String.raw`\{[^{]+(?:(?:"client_secret"\s*:\s*"[^"]+"[^}]+"refresh_token"\s*:\s*"[^"]+")|(?:"refresh_token"\s*:\s*"[^"]+"[^}]+"client_secret"\s*:\s*"[^"]+"))[^}]+\}`,
  },
  {
    id: 'secret:gcp-gemini-api',
    keywords: ['aq.ab8rn6'],
    source: String.raw`\b(AQ\.Ab8RN6[A-Za-z0-9_-]{44})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:gcp-service-account',
    keywords: ['provider_x509'],
    source: String.raw`\{[^{]+(?:(?:"private_key"\s*:\s*"-----BEGIN (?:RSA )?PRIVATE KEY-----[^}]+auth_provider_x509_cert_url)|(?:auth_provider_x509_cert_url[^}]+"private_key"\s*:\s*"-----BEGIN (?:RSA )?PRIVATE KEY-----))[^}]+\}`,
  },
  {
    id: 'secret:gitea-access-token',
    keywords: ['gitea'],
    source: String.raw`(?i:(?:gitea[_.-]?(?:token|key|secret|access))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:github-app-token',
    keywords: ['ghs_', 'ghu_'],
    source: '(?:ghu|ghs)_[0-9a-zA-Z]{36}',
  },
  {
    id: 'secret:github-fine-grained-pat',
    keywords: ['github_pat_'],
    source: String.raw`github_pat_\w{82}`,
  },
  {
    id: 'secret:github-oauth',
    keywords: ['gho_'],
    source: 'gho_[0-9a-zA-Z]{36}',
  },
  {
    id: 'secret:github-pat',
    keywords: ['ghp_'],
    source: 'ghp_[0-9a-zA-Z]{36}',
  },
  {
    id: 'secret:github-refresh-token',
    keywords: ['ghr_'],
    source: 'ghr_[0-9a-zA-Z]{36}',
  },
  {
    id: 'secret:gitlab-cicd-job-token',
    keywords: ['glcbt-'],
    source: 'glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}',
  },
  {
    id: 'secret:gitlab-deploy-token',
    keywords: ['gldt-'],
    source: String.raw`gldt-[0-9a-zA-Z_\-]{20}`,
  },
  {
    id: 'secret:gitlab-feature-flag-client-token',
    keywords: ['glffct-'],
    source: String.raw`glffct-[0-9a-zA-Z_\-]{20}`,
  },
  {
    id: 'secret:gitlab-feed-token',
    keywords: ['glft-'],
    source: String.raw`glft-[0-9a-zA-Z_\-]{20}`,
  },
  {
    id: 'secret:gitlab-incoming-mail-address-token',
    keywords: ['incoming+'],
    source: String.raw`incoming\+(?:[A-Za-z0-9._-]+-)?\d+-([A-Za-z0-9_-]+)-(?:issue(?:-\d+)?|merge-request)@`,
  },
  {
    id: 'secret:gitlab-incoming-mail-token',
    keywords: ['glimt-'],
    source: String.raw`glimt-[0-9a-zA-Z_\-]{25}`,
  },
  {
    id: 'secret:gitlab-kubernetes-agent-token',
    keywords: ['glagent-'],
    source: String.raw`glagent-[0-9a-zA-Z_\-]{50}`,
  },
  {
    id: 'secret:gitlab-oauth-app-secret',
    keywords: ['gloas-'],
    source: String.raw`\b(gloas-[0-9a-zA-Z_\-]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:gitlab-pat',
    keywords: ['glpat-'],
    source: String.raw`glpat-[\w-]{20}`,
  },
  {
    id: 'secret:gitlab-pat-routable',
    keywords: ['glpat-'],
    source: String.raw`\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b`,
  },
  {
    id: 'secret:gitlab-pat-routable-versioned',
    keywords: ['glpat-'],
    source: String.raw`\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}\b`,
  },
  {
    id: 'secret:gitlab-ptt',
    keywords: ['glptt-'],
    source: 'glptt-[0-9a-f]{40}',
  },
  {
    id: 'secret:gitlab-rrt',
    keywords: ['gr1348941'],
    source: String.raw`GR1348941[\w-]{20}`,
  },
  {
    id: 'secret:gitlab-runner-authentication-token',
    keywords: ['glrt-'],
    source: String.raw`glrt-[0-9a-zA-Z_\-]{20}`,
  },
  {
    id: 'secret:gitlab-runner-authentication-token-routable',
    keywords: ['glrt-'],
    source: String.raw`\bglrt-t\d_[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b`,
  },
  {
    id: 'secret:gitlab-scim-token',
    keywords: ['glsoat-'],
    source: String.raw`glsoat-[0-9a-zA-Z_\-]{20}`,
  },
  {
    id: 'secret:gitlab-session-cookie',
    keywords: ['_gitlab_session='],
    source: '_gitlab_session=[0-9a-z]{32}',
  },
  {
    id: 'secret:gitter-access-token',
    keywords: ['gitter'],
    source: String.raw`(?i:(?:(?i:(?:gitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:gitter)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:gitter)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:gitter)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:gitter)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9_-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:gocardless-api-token',
    keywords: ['gocardless', 'live_'],
    source: String.raw`(?i:(?:(?i:(?:gocardless)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:gocardless)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:gocardless)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:gocardless)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:gocardless)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(live_(?i:[a-z0-9\-_=]{40}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:grafana-api-key',
    keywords: ['eyjrijoi'],
    source: String.raw`\b(eyJrIjoi[A-Za-z0-9+/]{40,380}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:grafana-cloud-api-token',
    keywords: ['glc_'],
    source: String.raw`\b(glc_[A-Za-z0-9+/]{40,150}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:grafana-service-account-token',
    keywords: ['glsa_'],
    source: String.raw`\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:greptile-api-key',
    keywords: ['greptile'],
    source: String.raw`(?i:(?:(?i:(?:greptile)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:greptile)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:greptile)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:greptile)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:greptile)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-zA-Z0-9+/]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:groq-api-key',
    keywords: ['gsk_'],
    source: String.raw`(?i:\b(gsk_[A-Z0-9]{52})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:gumroad-access-token',
    keywords: ['gumroad'],
    source: String.raw`(?i:(?:(?i:(?:gumroad)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:gumroad)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:gumroad)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:gumroad)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:gumroad)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))((?:[a-f0-9]{64}|[A-Za-z0-9-]{43}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:harness-api-key',
    keywords: ['pat.', 'sat.'],
    source: String.raw`(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[0-9a-f]{24}\.[a-zA-Z0-9]{20}`,
  },
  {
    id: 'secret:hashicorp-tf-api-token',
    keywords: ['atlasv1'],
    source: String.raw`(?i:[a-z0-9]{14}\.(?-i:atlasv1)\.[a-z0-9\-_=]{60,70})`,
  },
  {
    id: 'secret:heroku-api-key',
    keywords: ['heroku'],
    source: String.raw`(?i:(?:(?i:(?:heroku)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:heroku)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:heroku)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:heroku)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:heroku)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:heroku-api-key-v2',
    keywords: ['hrku-aa'],
    source: String.raw`\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:highnote-secret-live-key',
    keywords: ['highnote'],
    source: String.raw`(?i:(?:highnote(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token|sk[_. -]*live))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(sk_live_a2V5Xz[A-Za-z0-9+/]{69}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:hubspot-api-key',
    keywords: ['hubspot'],
    source: String.raw`(?i:(?:(?i:(?:hubspot)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:hubspot)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:hubspot)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:hubspot)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:hubspot)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:huggingface-access-token',
    keywords: ['hf_'],
    source: String.raw`\b(hf_(?i:[a-z]{34}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:huggingface-organization-api-token',
    keywords: ['api_org_'],
    source: String.raw`\b(api_org_(?i:[a-z]{34}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:ibm-cloud-user-api-key',
    keywords: ['ibm'],
    source: String.raw`(?i:(?:ibm(?:cloud)?|bx)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{42,44})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:influxdb-api-token',
    keywords: ['influx'],
    source: String.raw`(?i:(?:\binflux(?:db)?(?:.|[\n\r]){0,64}?(?:\b|_)(?:token|api[_-]?key)\b(?:.|[\n\r]){0,32}?)[=:"'\s]{1,8}([A-Za-z0-9+/=_-]{88,})(?:\\?['"\x60]|[\s;]|\\[nr]|$))`,
  },
  {
    id: 'secret:infomaniak-api-token',
    keywords: ['infomaniak'],
    source: String.raw`(?i:(?:(?i:(?:infomaniak)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:infomaniak)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:infomaniak)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:infomaniak)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:infomaniak)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([A-Za-z0-9_\-]{60,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:infracost-api-token',
    keywords: ['ico-'],
    source: String.raw`\b(ico-[a-zA-Z0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:intra42-client-secret',
    keywords: ['s-s4t2af-', 's-s4t2ud-'],
    source: String.raw`\b(s-s4t2(?:ud|af)-(?i:[a-f0-9]{64}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:ionic-personal-access-token',
    keywords: ['ion_'],
    source: String.raw`\b(ion_[A-Za-z0-9]{42})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:jina-ai-api-key',
    keywords: ['jina_'],
    source: String.raw`\b(jina_[A-Za-z0-9_\-]{60})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:jumpcloud-api-key',
    keywords: ['jumpcloud'],
    source: String.raw`(?i:(?:(?i:(?:jumpcloud)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:jumpcloud)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:jumpcloud)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:jumpcloud)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:jumpcloud)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:jwt',
    keywords: ['eyj'],
    source: String.raw`\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.(?:[a-zA-Z0-9\/\\_-]{10,}={0,2})?)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:jwt-base64',
    keywords: ['zxlk'],
    source: String.raw`\bZXlK(?:(?<alg>aGJHY2lPaU)|(?<apu>aGNIVWlPaU)|(?<apv>aGNIWWlPaU)|(?<aud>aGRXUWlPaU)|(?<b64>aU5qUWlP)|(?<crit>amNtbDBJanBi)|(?<cty>amRIa2lPaU)|(?<epk>bGNHc2lPbn)|(?<enc>bGJtTWlPaU)|(?<jku>cWEzVWlPaU)|(?<jwk>cWQyc2lPb)|(?<iss>cGMzTWlPaU)|(?<iv>cGRpSTZJ)|(?<kid>cmFXUWlP)|(?<key_ops>clpYbGZiM0J6SWpwY)|(?<kty>cmRIa2lPaUp)|(?<nonce>dWIyNWpaU0k2)|(?<p2c>d01tTWlP)|(?<p2s>d01uTWlPaU)|(?<ppt>d2NIUWlPaU)|(?<sub>emRXSWlPaU)|(?<svt>emRuUWlP)|(?<tag>MFlXY2lPaU)|(?<typ>MGVYQWlPaUp)|(?<url>MWNtd2l)|(?<use>MWMyVWlPaUp)|(?<ver>MlpYSWlPaU)|(?<version>MlpYSnphVzl1SWpv)|(?<x>NElqb2)|(?<x5c>NE5XTWlP)|(?<x5t>NE5YUWlPaU)|(?<x5ts256>NE5YUWpVekkxTmlJNkl)|(?<x5u>NE5YVWlPaU)|(?<zip>NmFYQWlPaU))[a-zA-Z0-9\/\\_+\-\r\n]{40,}={0,2}`,
    valueGroup: 0,
  },
  {
    id: 'secret:kagi-api-key',
    keywords: ['kagi'],
    source: String.raw`(?i:(?:(?i:(?:kagi)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:kagi)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:kagi)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:kagi)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:kagi)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9_-]{11}\.[a-z0-9_-]{43})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:kimi-api-key',
    keywords: ['kimi', 'moonshot'],
    source: String.raw`(?i:(?:(?i:(?:kimi|moonshot)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:kimi|moonshot)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:kimi|moonshot)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:kimi|moonshot)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:kimi|moonshot)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(sk-[A-Za-z0-9_-]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:klaviyo-api-key',
    keywords: ['klaviyo'],
    source: String.raw`(?i:(?:(?i:(?:klaviyo)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:klaviyo)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:klaviyo)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:klaviyo)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:klaviyo)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(pk_[a-z0-9]{34})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:kucoin-access-token',
    keywords: ['kucoin'],
    source: String.raw`(?i:(?:(?i:(?:kucoin)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:kucoin)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:kucoin)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:kucoin)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:kucoin)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{24})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:kucoin-secret-key',
    keywords: ['kucoin'],
    source: String.raw`(?i:(?:(?i:(?:kucoin)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:kucoin)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:kucoin)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:kucoin)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:kucoin)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:labelbox-api-key',
    keywords: ['lbx_'],
    source: String.raw`\b(lbx_[\w-]{42}[AEIMQUYcgkosw048])(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:labelbox-recursion-api-key',
    keywords: ['rma_'],
    source: String.raw`\b(rma_[\w-]{42}[AEIMQUYcgkosw048])(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:langchain-langsmith-personal-access-token',
    keywords: ['lsv2_pt_'],
    source: String.raw`\b(lsv2_pt_[0-9a-fA-F]{32}_[0-9a-fA-F]{10})`,
  },
  {
    id: 'secret:langchain-langsmith-service-key',
    keywords: ['lsv2_sk_'],
    source: String.raw`\b(lsv2_sk_[0-9a-fA-F]{32}_[0-9a-fA-F]{10})`,
  },
  {
    id: 'secret:langfuse-secret-key.1',
    keywords: ['sk-lf-'],
    source: String.raw`\b(sk-lf-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:launchdarkly-access-token',
    keywords: ['launchdarkly'],
    source: String.raw`(?i:(?:(?i:(?:launchdarkly)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:launchdarkly)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:launchdarkly)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:launchdarkly)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:launchdarkly)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9=_\-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:lichess-personal-access-token',
    keywords: ['lip_'],
    source: String.raw`\b(lip_[A-Za-z0-9_]{16,60})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:linear-api-key',
    keywords: ['lin_api_'],
    source: 'lin_api_(?i:[a-z0-9]{40})',
  },
  {
    id: 'secret:linkedin-client-secret.2',
    keywords: ['wpl_ap'],
    source: String.raw`\b(WPL_AP[0-9]\.[A-Za-z0-9]{16}\.[A-Za-z0-9+/]{6}==)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:llama-cloud-api-key.1',
    keywords: ['llx-'],
    source: String.raw`\b(llx-[A-Za-z0-9]{44,52})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:mailchimp-api-key',
    keywords: ['mailchimp'],
    source: String.raw`(?i:(?:(?i:(?:mailchimp)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:mailchimp)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:mailchimp)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:mailchimp)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:mailchimp)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{32}-us\d\d)(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:mailersend-api-token',
    keywords: ['mlsn.'],
    source: String.raw`\b(mlsn\.[A-Za-z0-9]{30,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:mailgun-private-api-token',
    keywords: ['mailgun'],
    source: String.raw`(?i:(?:(?i:(?:mailgun)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:mailgun)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:mailgun)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:mailgun)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:mailgun)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(key-[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:mailgun-pub-key',
    keywords: ['mailgun'],
    source: String.raw`(?i:(?:(?i:(?:mailgun)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:mailgun)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:mailgun)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:mailgun)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:mailgun)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(pubkey-[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:mailgun-signing-key',
    keywords: ['mailgun'],
    source: String.raw`(?i:(?:(?i:(?:mailgun)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:mailgun)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:mailgun)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:mailgun)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:mailgun)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:mapbox-api-token',
    keywords: ['pk.eyj1ijoi'],
    source: String.raw`\b(pk\.eyJ1Ijoi[A-Za-z0-9_-]{15,300}\.[A-Za-z0-9_-]{21}[AQgw])(?:$|[^A-Za-z0-9_-])`,
  },
  {
    id: 'secret:mapbox-secret-token',
    keywords: ['sk.eyj1ijoi'],
    source: String.raw`\b(sk\.eyJ1Ijoi[A-Za-z0-9_-]{15,300}\.[A-Za-z0-9_-]{21}[AQgw])(?:$|[^A-Za-z0-9_-])`,
  },
  {
    id: 'secret:maxmind-license-key',
    keywords: ['_mmk'],
    source: String.raw`\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:mem0-api-key.1',
    keywords: ['mem0'],
    source: String.raw`(?:(?i:(?:mem0)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:mem0)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:mem0)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:mem0)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:mem0)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(m0-[A-Za-z0-9]{24,44})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:mercury-production-api-token',
    keywords: ['mercury_production_'],
    source: String.raw`\b(mercury_production_[a-z]{3,6}_[A-Za-z0-9]{40,50}_yrucrem)(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:mergify-application-key',
    keywords: ['mergify_application_key_'],
    source: String.raw`\b(mergify_application_key_[A-Za-z0-9_-]{40,200})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:messagebird-api-token',
    keywords: ['message-bird', 'message_bird', 'messagebird'],
    source: String.raw`(?i:(?:(?i:(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:message[_-]?bird)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:message[_-]?bird)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:message[_-]?bird)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:message[_-]?bird)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{25})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:messagebird-client-id',
    keywords: ['message-bird', 'message_bird', 'messagebird'],
    source: String.raw`(?i:(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:microsoft-teams-webhook',
    keywords: ['incomingwebhook', 'webhook.office.com', 'webhookb2'],
    source: String.raw`https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}`,
    valueGroup: 0,
  },
  {
    id: 'secret:midtrans-production-server-client-key',
    keywords: ['mid-client-', 'mid-server-'],
    source: String.raw`(?i:(?:midtrans|mid[_-]?)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(Mid-(?:server|client)-[A-Za-z0-9_]{10,20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:minimax-api-key',
    keywords: ['minimax', 'sk-api-'],
    source: String.raw`(?i:\b(sk-api-[A-Za-z0-9_-]{119})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:miro-access-token',
    keywords: ['eyjtaxjv'],
    source: String.raw`\b(eyJtaXJv[A-Za-z0-9-]{10,64}_[A-Za-z0-9_-]{20,64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:monday-api-token.1',
    keywords: ['monday'],
    source: String.raw`(?:(?i:(?:monday)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:monday)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:monday)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:monday)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:monday)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(eyJ[A-Za-z0-9_-]{10,200}\.eyJ[A-Za-z0-9_-]{50,1000}\.[A-Za-z0-9_-]{20,500})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:mongodb-atlas-service-account-secret',
    keywords: ['mdb_sa_sk_'],
    source: String.raw`\b(mdb_sa_sk_[A-Za-z0-9_-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:mongodb-connection-string',
    keywords: ['mongodb+srv://', 'mongodb://'],
    source: String.raw`\b(mongodb(?:\+srv)?://(?<username>[!-9;-~]{3,50}):(?<password>[!-?A-~]{3,88})@(?<host>(?:[a-zA-Z0-9][\w.-]+|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:,(?:[a-zA-Z0-9][\w.-]+|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)*)/?(?:(?<authdb>[\w-]+)?(?<options>\?\w+=[\w@/.$-]+(?:&(?:amp;)?\w+=[\w@/.$-]+)*)?)?)(?:['"\s;\x60]|\\[nr]|\b|$)`,
  },
  {
    id: 'secret:mux-access-token-secret.1',
    keywords: ['mux'],
    source: String.raw`(?i:(?:mux[_.-]?(?:access[_.-]?)?token[_.-]?(?:secret|private|key))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9+/]{75})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:neon-api-key',
    keywords: ['napi_'],
    source: String.raw`\b(napi_[A-Za-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:netlify-access-token',
    keywords: ['netlify'],
    source: String.raw`(?i:(?:(?i:(?:netlify)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:netlify)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:netlify)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:netlify)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:netlify)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9=_\-]{40,46})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:new-relic-browser-api-token',
    keywords: ['nrjs-'],
    source: String.raw`(?i:(?:(?i:(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:new-relic|newrelic|new_relic)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:new-relic|newrelic|new_relic)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:new-relic|newrelic|new_relic)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:new-relic|newrelic|new_relic)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(NRJS-[a-f0-9]{19})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:new-relic-insert-key',
    keywords: ['nrii-'],
    source: String.raw`(?i:(?:(?i:(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:new-relic|newrelic|new_relic)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:new-relic|newrelic|new_relic)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:new-relic|newrelic|new_relic)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:new-relic|newrelic|new_relic)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(NRII-[a-z0-9-]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:new-relic-user-api-id',
    keywords: ['new-relic', 'new_relic', 'newrelic'],
    source: String.raw`(?i:(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:new-relic-user-api-key',
    keywords: ['nrak'],
    source: String.raw`(?i:(?:(?i:(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:new-relic|newrelic|new_relic)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:new-relic|newrelic|new_relic)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:new-relic|newrelic|new_relic)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:new-relic|newrelic|new_relic)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(NRAK-[a-z0-9]{27})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:ngrok-api-key.1',
    keywords: ['ngrok'],
    source: String.raw`(?i:(?:ngrok[_. -]*(?:(?:api|agent)[_. -]*)?(?:secret|key|token|authtoken))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(2[A-Za-z0-9]{26}_[0-9][A-Za-z0-9]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:notion-api-token',
    keywords: ['ntn_'],
    source: String.raw`\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:npm-access-token',
    keywords: ['npm_'],
    source: String.raw`(?i:\b(npm_[a-z0-9]{36})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:nuget-api-key',
    keywords: ['oy2'],
    source: String.raw`(?i:\b(oy2[a-p][a-z2-7]{15}[aq][a-z2-7]{25}[aeimquy4])(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:nvidia-api-key',
    keywords: ['nvapi-'],
    source: String.raw`(?i:\b(nvapi-[A-Z0-9_-]{60,70})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:nx-cloud-access-token',
    keywords: ['nx-cloud', 'nx_cloud', 'nxcloud'],
    source: String.raw`(?i:(?:nxcloud|nx_cloud|nx\-cloud)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:[A-Za-z0-9+/=]{64}|[A-Za-z0-9+/=]{56}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:nylas-api-key.1',
    keywords: ['nyk_'],
    source: String.raw`\b(nyk_[A-Za-z0-9]{67})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:nytimes-access-token',
    keywords: ['new-york-times', 'newyorktimes', 'nytimes'],
    source: String.raw`(?i:(?:nytimes|new-york-times|newyorktimes)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9=_\-]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:okta-access-token',
    keywords: ['okta'],
    source: String.raw`(?i:(?:(?-i:[Oo]kta|OKTA))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(00[\w=\-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:ollama-api-key',
    keywords: ['ollama'],
    source: String.raw`(?i:(?:(?i:(?:ollama)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:ollama)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:ollama)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:ollama)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:ollama)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{32}\.[a-zA-Z0-9_-]{24})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:onesignal-rich-authentication-token',
    keywords: ['os_v2_app_', 'os_v2_org_'],
    source: String.raw`\b(os_v2_(?:app|org)_[a-z2-7]{103})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:onfido-live-api-token-ca',
    keywords: ['api_live_ca.'],
    source: String.raw`\b(api_live_ca\.[A-Za-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:onfido-live-api-token-eu',
    keywords: ['api_live.'],
    source: String.raw`\b(api_live\.[A-Za-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:onfido-live-api-token-us',
    keywords: ['api_live_us.'],
    source: String.raw`\b(api_live_us\.[A-Za-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:openai-api-key',
    keywords: ['t3blbkfj'],
    source: String.raw`\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58}|[A-Za-z0-9_-]{20})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58}|[A-Za-z0-9_-]{20})\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:openrouter-api-key',
    keywords: ['sk-or-v1-'],
    source: String.raw`(?i:\b(sk-or-v1-[0-9a-f]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:openshift-user-token',
    keywords: ['sha256~'],
    source: String.raw`\b(sha256~[\w-]{43})(?:[^\w-]|$)`,
  },
  {
    id: 'secret:opsgenie-api-key.1',
    keywords: ['opsgenie'],
    source: String.raw`(?i:(?:(?i:(?:opsgenie)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:opsgenie)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:opsgenie)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:opsgenie)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:opsgenie)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:ovh-application-secret',
    keywords: ['ovh'],
    source: String.raw`(?i:(?:app(?:lication)?[_.-]{0,1}secret)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9-]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:paddle-live-api-key',
    keywords: ['pdl_live_apikey_'],
    source: String.raw`\b(pdl_live_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:pagerduty-authorization-token.1',
    keywords: ['pagerduty'],
    source: String.raw`(?:(?i:(?:pagerduty)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:pagerduty)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:pagerduty)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:pagerduty)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:pagerduty)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(u\+[A-Za-z0-9_+-]{18})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:perplexity-api-key',
    keywords: ['pplx-'],
    source: String.raw`\b(pplx-[a-zA-Z0-9]{48})(?:[\x60'"\s;]|\\[nr]|$|\b)`,
  },
  {
    id: 'secret:persona-production-api-key',
    keywords: ['persona_production_'],
    source: String.raw`\b(persona_production_[a-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:pinecone-api-key.2',
    keywords: ['pcsk_'],
    source: String.raw`\b(pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{63})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:pinterest-access-token',
    keywords: ['pina_'],
    source: String.raw`\b(pina_[A-Za-z0-9_-]{20,200})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:plaid-api-token',
    keywords: ['plaid'],
    source: String.raw`(?i:(?:(?i:(?:plaid)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:plaid)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:plaid)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:plaid)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:plaid)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:planetscale-api-token',
    keywords: ['pscale_tkn_'],
    source: String.raw`\b(pscale_tkn_(?i:[\w=\.-]{32,64}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:planetscale-oauth-token',
    keywords: ['pscale_oauth_'],
    source: String.raw`\b(pscale_oauth_[\w=\.-]{32,64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:planetscale-password',
    keywords: ['pscale_pw_'],
    source: String.raw`(?i:\b(pscale_pw_(?i:[\w=\.-]{32,64}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:plivo-auth-token',
    keywords: ['plivo'],
    source: String.raw`(?i:(?:plivo(?:[_. -]*(?:auth))?[_. -]*(?:secret|token|key))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9_-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:polar-oauth-access-token',
    keywords: ['polar_at_'],
    source: String.raw`\b(polar_at_[A-Za-z0-9_-]{20,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:polar-organization-access-token',
    keywords: ['polar_oat_'],
    source: String.raw`\b(polar_oat_[A-Za-z0-9_-]{20,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:polar-personal-access-token',
    keywords: ['polar_pat_'],
    source: String.raw`\b(polar_pat_[A-Za-z0-9_-]{20,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:polymarket-api-key',
    keywords: ['poly'],
    source: String.raw`(?i:(?:poly.{0,20}key)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:posthog-personal-api-key',
    keywords: ['phx_'],
    source: String.raw`(?i:\b(phx_[a-zA-Z0-9_\-]{41,49})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:postman-api-token',
    keywords: ['pmak-'],
    source: String.raw`\b(PMAK-(?i:[a-f0-9]{24}\-[a-f0-9]{34}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:postmark-api-token.1',
    keywords: ['postmark'],
    source: String.raw`(?i:(?:(?i:(?:postmark)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:postmark)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:postmark)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:postmark)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:postmark)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:prefect-api-token',
    keywords: ['pnu_'],
    source: String.raw`\b(pnu_[a-zA-Z0-9]{36})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:proof-full-access-api-key',
    keywords: ['prf_'],
    source: String.raw`\b(prf_(?:cli_)?[A-Za-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:pulumi-api-token',
    keywords: ['pul-'],
    source: String.raw`\b(pul-[a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:pypi-upload-token',
    keywords: ['pypi-ageichlwas5vcmc'],
    source: String.raw`pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}`,
  },
  {
    id: 'secret:ramp-client-secret',
    keywords: ['ramp_sec_'],
    source: String.raw`\b(ramp_sec_[A-Za-z0-9]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:rapidapi-access-token',
    keywords: ['rapidapi'],
    source: String.raw`(?i:(?:(?i:(?:rapidapi)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:rapidapi)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:rapidapi)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:rapidapi)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:rapidapi)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9_-]{50})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:razorpay-key-secret.1',
    keywords: ['razorpay'],
    source: String.raw`(?i:(?:razorpay[_.-]?(?:(?:api|key)[_.-]?)?(?:secret|private|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9]{24})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:readme-api-token',
    keywords: ['rdme_'],
    source: String.raw`\b(rdme_[a-z0-9]{70})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:redirect-pizza-api-token.1',
    keywords: ['rpa_'],
    source: String.raw`\b(rpa_[A-Za-z0-9]{30})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:render-api-key',
    keywords: ['rnd_'],
    source: String.raw`\b(rnd_[A-Za-z0-9]{28})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:replicate-api-token',
    keywords: ['r8_'],
    source: String.raw`(?i:\b(r8_[A-Za-z0-9]{37})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:resend-api-key.1',
    keywords: ['re_'],
    source: String.raw`\b(re_[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:retell-api-key.1',
    keywords: ['retell'],
    source: String.raw`(?:(?i:(?:retell)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:retell)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:retell)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:retell)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:retell)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(key_[a-f0-9]{28})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:rootly-api-key.1',
    keywords: ['rootly_'],
    source: String.raw`\b(rootly_[a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:rubygems-api-token',
    keywords: ['rubygems_'],
    source: String.raw`\b(rubygems_[a-f0-9]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:runpod-api-key.1',
    keywords: ['rpa_'],
    source: String.raw`\b(rpa_[A-Z0-9]{40}[A-Za-z0-9]{6})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:salesforce-access-token.1',
    keywords: ['salesforce.com'],
    source: String.raw`\b(00[A-Za-z0-9]{13}![A-Za-z0-9._-]{80,260})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:samsara-api-token.1',
    keywords: ['samsara_api_'],
    source: String.raw`\b(samsara_api_[A-Za-z0-9]{26,32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:scaleway-secret-key',
    keywords: ['scaleway', 'scw'],
    source: String.raw`(?i:(?:(?:scaleway|scw).{0,20}?(?:secret|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:scalingo-api-token',
    keywords: ['tk-us-'],
    source: String.raw`\b(tk-us-[\w-]{48})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:scalr-api-access-token.1',
    keywords: ['scalr'],
    source: String.raw`(?i:(?:scalr(?:[_. -]*(?:api|access))?[_. -]*(?:secret|key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJpc3MiOiJ1c2VyIiwianRpIjoiYXQt[A-Za-z0-9_-]{20,40}\.[A-Za-z0-9_-]{43})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:segment-public-api-token.1',
    keywords: ['sgp_'],
    source: String.raw`\b(sgp_[A-Za-z0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:sendbird-access-id',
    keywords: ['sendbird'],
    source: String.raw`(?i:(?:sendbird)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:sendbird-access-token',
    keywords: ['sendbird'],
    source: String.raw`(?i:(?:(?i:(?:sendbird)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:sendbird)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:sendbird)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:sendbird)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:sendbird)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:sendgrid-api-token',
    keywords: ['sg.'],
    source: String.raw`\b(SG\.(?i:[a-z0-9=_\-\.]{66}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:sendinblue-api-token',
    keywords: ['xkeysib-'],
    source: String.raw`\b(xkeysib-[a-fA-F0-9]{64}-[a-zA-Z0-9]{16})\b`,
  },
  {
    id: 'secret:sentry-org-token',
    keywords: ['sntrys_eyjpyxqio'],
    source: String.raw`\b(sntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43})(?:[^a-zA-Z0-9+/]|$)`,
  },
  {
    id: 'secret:sentry-user-token',
    keywords: ['sntryu_'],
    source: String.raw`\b(sntryu_[a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:settlemint-application-access-token',
    keywords: ['sm_aat'],
    source: String.raw`\b(sm_aat_[a-zA-Z0-9]{16})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:settlemint-personal-access-token',
    keywords: ['sm_pat'],
    source: String.raw`\b(sm_pat_[a-zA-Z0-9]{16})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:settlemint-service-access-token',
    keywords: ['sm_sat'],
    source: String.raw`\b(sm_sat_[a-zA-Z0-9]{16})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:shippo-api-token',
    keywords: ['shippo_'],
    source: String.raw`\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:shopify-access-token',
    keywords: ['shpat_'],
    source: 'shpat_[a-fA-F0-9]{32}',
  },
  {
    id: 'secret:shopify-custom-access-token',
    keywords: ['shpca_'],
    source: 'shpca_[a-fA-F0-9]{32}',
  },
  {
    id: 'secret:shopify-private-app-access-token',
    keywords: ['shppa_'],
    source: 'shppa_[a-fA-F0-9]{32}',
  },
  {
    id: 'secret:shopify-shared-secret',
    keywords: ['shpss_'],
    source: 'shpss_[a-fA-F0-9]{32}',
  },
  {
    id: 'secret:sidekiq-secret',
    keywords: ['bundle_enterprise__contribsys__com', 'bundle_gems__contribsys__com'],
    source: String.raw`(?i:(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:sidekiq-sensitive-url',
    keywords: ['enterprise.contribsys.com', 'gems.contribsys.com'],
    source: String.raw`(?i:\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems.contribsys.com|enterprise.contribsys.com)(?:[\/|\#|\?|:]|$))`,
  },
  {
    id: 'secret:slack-app-token',
    keywords: ['xapp'],
    source: String.raw`(?i:xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)`,
  },
  {
    id: 'secret:slack-bot-token',
    keywords: ['xoxb'],
    source: 'xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*',
  },
  {
    id: 'secret:slack-config-access-token',
    keywords: ['xoxe.xoxb-', 'xoxe.xoxp-'],
    source: String.raw`(?i:xoxe.xox[bp]-\d-[A-Z0-9]{163,166})`,
  },
  {
    id: 'secret:slack-config-refresh-token',
    keywords: ['xoxe-'],
    source: String.raw`(?i:xoxe-\d-[A-Z0-9]{146})`,
  },
  {
    id: 'secret:slack-legacy-bot-token',
    keywords: ['xoxb'],
    source: 'xoxb-[0-9]{8,14}-[a-zA-Z0-9]{18,26}',
  },
  {
    id: 'secret:slack-legacy-token',
    keywords: ['xoxo', 'xoxs'],
    source: String.raw`xox[os]-\d+-\d+-\d+-[a-fA-F\d]+`,
  },
  {
    id: 'secret:slack-legacy-workspace-token',
    keywords: ['xoxa', 'xoxr'],
    source: String.raw`xox[ar]-(?:\d-)?[0-9a-zA-Z]{8,48}`,
  },
  {
    id: 'secret:slack-session-cookie',
    keywords: ['xoxd-'],
    source: String.raw`(xoxd-[\w\/\\+-]{100,}={0,2})(?:[^\w\/+=-]|$)`,
  },
  {
    id: 'secret:slack-session-token',
    keywords: ['xoxc-'],
    source: String.raw`xoxc-\d{9,15}-\d{9,15}-\d{9,15}-[a-f0-9]{64}\b`,
  },
  {
    id: 'secret:slack-user-token',
    keywords: ['xoxe-', 'xoxp-'],
    source: 'xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}',
  },
  {
    id: 'secret:slack-webhook-url',
    keywords: ['hooks.slack.com'],
    source: '(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}',
  },
  {
    id: 'secret:snowflake-programmatic-access-token.1',
    keywords: ['sf_token', 'snowflake'],
    source: String.raw`(?i:(?:(?:snowflake[_. -]*(?:programmatic[_. -]*)?(?:access[_. -]*)?token|sf[_. -]*token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9_-]{100,500})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:snyk-api-token',
    keywords: ['snyk'],
    source: String.raw`(?i:(?:snyk[_.-]?(?:(?:api|oauth)[_.-]?)?(?:key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:sonar-api-token',
    keywords: ['sonar'],
    source: String.raw`(?i:(?:sonar[_.-]?(login|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:squ_|sqp_|sqa_)?[a-z0-9=_\-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
    valueGroup: 2,
  },
  {
    id: 'secret:sourcegraph-access-token',
    keywords: ['sgp_'],
    source: String.raw`(?i:\b(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:square-access-token',
    keywords: ['eaaa', 'sq0atp-'],
    source: String.raw`\b((?:EAAA|sq0atp-)[\w-]{22,60})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:sslmate-api-key.1',
    keywords: ['sslmate'],
    source: String.raw`(?i:(?:sslmate(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([A-Za-z0-9]{36})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:stackradar-api-token',
    keywords: ['sr_api_'],
    source: String.raw`\b(sr_api_[0-9A-Za-z]{43})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:supabase-management-token',
    keywords: ['sbp_'],
    source: String.raw`\b(sbp_[a-z0-9_-]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:supabase-project-api-key',
    keywords: ['sb_secret_'],
    source: String.raw`\b(sb_secret_[A-Za-z0-9_-]{31})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:tableau-personal-access-token.1',
    keywords: ['==:'],
    source: String.raw`(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{22}==:[A-Za-z0-9]{32})\b`,
  },
  {
    id: 'secret:tailscale-api-key.1',
    keywords: ['tskey-api-k'],
    source: String.raw`\b(tskey-api-k[A-Za-z0-9]{4,16}CNTRL-[A-Za-z0-9]{28,40})\b`,
  },
  {
    id: 'secret:tailscale-auth-key',
    keywords: ['tskey-auth-k'],
    source: String.raw`\b(tskey-auth-k[A-Za-z0-9]{4,16}CNTRL-[A-Za-z0-9]{28,40})\b`,
  },
  {
    id: 'secret:tailscale-key',
    keywords: ['tskey-k'],
    source: String.raw`\b(tskey-k[A-Za-z0-9]{4,16}CNTRL-[A-Za-z0-9]{20,40})\b`,
  },
  {
    id: 'secret:tailscale-oauth-client-secret',
    keywords: ['tskey-client-k'],
    source: String.raw`\b(tskey-client-k[A-Za-z0-9]{4,16}CNTRL-[A-Za-z0-9]{28,40})\b`,
  },
  {
    id: 'secret:tailscale-scim-key',
    keywords: ['tskey-scim-'],
    source: String.raw`\b(tskey-scim-[A-Za-z0-9]{8,24}-[A-Za-z0-9]{28,40})\b`,
  },
  {
    id: 'secret:tailscale-webhook-secret',
    keywords: ['tskey-webhook-k'],
    source: String.raw`\b(tskey-webhook-k[A-Za-z0-9]{4,16}CNTRL-[A-Za-z0-9]{28,40})\b`,
  },
  {
    id: 'secret:tavily-api-key',
    keywords: ['tvly-'],
    source: String.raw`\b((?:tvly-[A-Za-z0-9]{32}|tvly-[A-Za-z0-9]{6}-[A-Za-z0-9]{42}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:telegram-bot-api-token',
    keywords: ['telegr'],
    source: String.raw`(?i:(?:(?i:(?:telegr)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:telegr)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:telegr)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:telegr)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:telegr)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9]{5,16}:(?-i:A)[a-z0-9_\-]{34})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:telnyx-api-v2-key.1',
    keywords: ['telnyx'],
    source: String.raw`(?i:(?:telnyx(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(KEY[0-9A-Za-z_-]{55})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:temporal-cloud-api-key.1',
    keywords: ['inrlbxbvcmfslmlv'],
    source: String.raw`\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*Y2NvdW50X2lk[A-Za-z0-9_-]*InRlbXBvcmFsLmlv[A-Za-z0-9_-]*(?:ICJrZXlfaWQiOi|a2V5X2lk|rZXlfaWQi)[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:thunderstore-api-token.1',
    keywords: ['tss_'],
    source: String.raw`\b(tss_[A-Za-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:togetherai-api-key',
    keywords: ['tgp_v1_'],
    source: String.raw`(?i:\b(tgp_v1_[A-Za-z0-9_-]{43})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:tuist-api-token',
    keywords: ['tuist_'],
    source: String.raw`\b(tuist_[0-9a-zA-Z]{8}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{12}_[A-Za-z0-9+/=]{8,28})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:twilio-api-key',
    keywords: ['twilio'],
    source: 'SK[0-9a-fA-F]{32}',
  },
  {
    id: 'secret:twitter-access-secret',
    keywords: ['twitter'],
    source: String.raw`(?i:(?:(?i:(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:twitter)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:twitter)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:twitter)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:twitter)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{45})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:twitter-access-token',
    keywords: ['twitter'],
    source: String.raw`(?i:(?:(?i:(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:twitter)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:twitter)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:twitter)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:twitter)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:twitter-bearer-token',
    keywords: ['twitter'],
    source: String.raw`(?i:(?:(?i:(?:twitter)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:twitter)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:twitter)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:twitter)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:twitter)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(A{22}[a-zA-Z0-9%]{80,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:typeform-api-token',
    keywords: ['tfp_'],
    source: String.raw`(?i:(?:(?i:(?:typeform)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:typeform)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:typeform)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:typeform)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:typeform)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(tfp_[a-z0-9\-_\.=]{59})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:unkey-root-key.1',
    keywords: ['unkey_'],
    source: String.raw`\b(unkey_[A-Za-z0-9]{20,32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:upcloud-api-token',
    keywords: ['ucat_'],
    source: String.raw`\b(ucat_[0-9A-Za-z]{24,32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:upstash-blob-token.1',
    keywords: ['agakadam'],
    source: String.raw`\b(AgAkADAM[A-Za-z0-9+/_-]{128})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:upstash-box-api-key.1',
    keywords: ['box_'],
    source: String.raw`\b(box_[0-9a-f]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:upstash-developer-api-key.1',
    keywords: ['upstash'],
    source: String.raw`(?i:(?:upstash[_. -](?:developer[_. -])?api[_. -](?:key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:[a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|(?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?))(?:\\?['"\x60]|[\s;)]|\\[nr]|$)|(?i:\bhttps://api\.upstash\.com(?:[/\s'"\x60?#]|$)[\s\S]{0,300}?\b(?:([a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|basic[ \t]+((?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?))(?:[\s'"\x60,;)}\]]|$))|(?i:\b(?:([a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|basic[ \t]+((?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?))(?:[\s'"\x60,;)}\]]|$)[\s\S]{0,300}?\bhttps://api\.upstash\.com(?:[/\s'"\x60?#]|$)))`,
  },
  {
    id: 'secret:upstash-qstash-signing-key.1',
    keywords: ['sig_'],
    source: String.raw`\b(sig_[A-Za-z0-9]{27,28})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:upstash-qstash-token.1',
    keywords: ['eyjvc2vysuqioi'],
    source: String.raw`\b(eyJVc2VySUQiOi[IJ][A-Za-z0-9_-]{112}(?:=?|[A-Za-z0-9_-]{25}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:upstash-redis-rest-token.1',
    keywords: ['upstash'],
    source: String.raw`(?i:(?:upstash)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}((?:[A-Za-z0-9]{32,48}|AYNgAS[A-Za-z0-9+/_-]{26,90}={0,2})|[A-Za-z0-9_\-]{58,100})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:upstash-vector-rest-token.1',
    keywords: ['upstash'],
    source: String.raw`\b(A[A-D][AEIMQUYcgkosw048][FI]M[A-H][A-Za-z0-9+/_-]{74,161}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:val-town-api-token.1',
    keywords: ['vtwn_'],
    source: String.raw`\b(vtwn_[A-Za-z0-9_-]{20,80})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:vault-batch-token',
    keywords: ['hvb.'],
    source: String.raw`\b(hvb\.[\w-]{138,300})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:vault-service-token',
    keywords: ['hvs.', 'vault'],
    source: String.raw`\b((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:vercel-ai-gateway-key',
    keywords: ['vck_'],
    source: String.raw`(?i:\b(vck_[A-Za-z0-9_-]{56})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:vercel-api-token',
    keywords: ['vercel'],
    source: String.raw`(?i:(?:(?i:(?:vercel)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:vercel)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:vercel)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:vercel)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:vercel)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([A-Z0-9]{24})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:vercel-app-access-token',
    keywords: ['vca_'],
    source: String.raw`(?i:\b(vca_[A-Za-z0-9_-]{56})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:vercel-app-refresh-token',
    keywords: ['vcr_'],
    source: String.raw`(?i:\b(vcr_[A-Za-z0-9_-]{56})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:vercel-integration-token',
    keywords: ['vci_'],
    source: String.raw`(?i:\b(vci_[A-Za-z0-9_-]{56})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:vercel-personal-access-token',
    keywords: ['vcp_'],
    source: String.raw`(?i:\b(vcp_[A-Za-z0-9_-]{56})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:virustotal-api-key.1',
    keywords: ['virustotal'],
    source: String.raw`(?i:(?:(?i:(?:virustotal)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:virustotal)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:virustotal)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:virustotal)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:virustotal)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:wakatime-api-key.1',
    keywords: ['waka time', 'waka-time', 'waka.time', 'waka_time', 'wakatime'],
    source: String.raw`(?i:(?:waka[_. -]?time(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:wakatime-api-key.2',
    keywords: ['waka_'],
    source: String.raw`(?i:\b(waka_[a-z0-9]{36,64})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:weights-and-biases-api-key-v1',
    keywords: ['wandb_v1_'],
    source: String.raw`(?i:\b(wandb_v1_[A-Za-z0-9_]{77})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:woocommerce-consumer-secret.1',
    keywords: ['cs_', 'woo-', 'woo_', 'wooc'],
    source: String.raw`(?i:(?:(?i:(?:woo)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:woo)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:woo)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:woo)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:woo)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(cs_[a-f0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:workato-developer-api-token.1',
    keywords: ['wrka'],
    source: String.raw`\b(wrka(?:[a-z]{2})?-eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{64,})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:workos-production-api-key.1',
    keywords: ['workos'],
    source: String.raw`(?i:(?:workos(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token))(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}(sk_live_a2V5Xz[A-Za-z0-9+/]{69}={0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$)`,
  },
  {
    id: 'secret:xai-api-key',
    keywords: ['xai-'],
    source: String.raw`(?i:\b(xai-[A-Za-z0-9_-]{70,120})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<]))`,
  },
  {
    id: 'secret:xendit-production-api-key.1',
    keywords: ['xnd_production_'],
    source: String.raw`\b(xnd_production_[A-Za-z0-9]{56,72})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
  {
    id: 'secret:yandex-access-token',
    keywords: ['yandex'],
    source: String.raw`(?i:(?:(?i:(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:yandex)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:yandex)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:yandex)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:yandex)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(t1\.[A-Z0-9a-z_-]+[=]{0,2}\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:yandex-api-key',
    keywords: ['yandex'],
    source: String.raw`(?i:(?:(?i:(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:yandex)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:yandex)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:yandex)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:yandex)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(AQVN[A-Za-z0-9_\-]{35,38})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:yandex-aws-access-token',
    keywords: ['yandex'],
    source: String.raw`(?i:(?:(?i:(?:yandex)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:yandex)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:yandex)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:yandex)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:yandex)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(YC[a-zA-Z0-9_\-]{38})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:zendesk-secret-key',
    keywords: ['zendesk'],
    source: String.raw`(?i:(?:(?i:(?:zendesk)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:zendesk)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:zendesk)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:zendesk)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:zendesk)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-z0-9]{40})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:zhipu-api-key',
    keywords: ['bigmodel', 'zhipu'],
    source: String.raw`(?i:(?:(?i:(?:zhipu|bigmodel)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:zhipu|bigmodel)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:zhipu|bigmodel)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:zhipu|bigmodel)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:zhipu|bigmodel)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))([a-f0-9]{32}\.[A-Za-z0-9]{16,17})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:zoho-oauth-token.1',
    keywords: ['zoho'],
    source: String.raw`(?i:(?:(?i:(?:zoho)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:zoho)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:zoho)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:zoho)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:zoho)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))(1000\.[a-f0-9]{32}\.[a-f0-9]{32})(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:zoho-zapi-key.1',
    keywords: ['zoho'],
    source: String.raw`(?i:(?:(?i:(?:zoho)(?:[ \t\w.-]{0,20})[\s'"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}|(?i:(?:(?:(?:(?m:^)|[^=!\s"'\x60]|[^=!]=)[ \t]*["'\x60]?\b(?:new|create|make|init|configure|setup|async)?_?(?:zoho)[^\n(){}\[\];,]*(?:\r?\n[ \t]*(?:\.|::)[^\n(){}\[\];,]*)?[({\[]|(?m:^)[ \t]*\[\[?[^\]\n]*?\b(?:zoho)[\w-]*["']?(?:\.(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client))?[ \t]*\]\]?[ \t]*(?:#[^\n]*)?\r?\n)(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?\(?\r?\n){0,8}?(?:(?:[^\n()\]}"'\x60]|"[^"\n]*"|'[^'\n]*'|\x60[^\x60\n]*\x60|\([^()\n]*\)|\{[^{}\n]*\}|[^\n()\]}"'\x60]\[[^\[\]\n]*\])*?(?:[^\w\n"'\x60()\]}.-]|(?:options|config(?:uration)?|settings|credentials|auth|dict)\())??(?:(?:self|this|config|options|opts)\.)?|(?m:^)[ \t]*["']?(?:zoho)[\w-]*["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n(?:[ \t]+["']?(?:(?:client[ _.-]?)?(?:options|config|settings|credentials|auth)|client)["']?[ \t]*:[ \t]*(?:#[^\n]*)?\r?\n)?(?:(?:[ \t]+["']?[\w.-]+["']?[ \t]*:[ \t]+[^\s#][^\n]*)?[ \t]*(?:#[^\n]*)?\r?\n){0,8}?[ \t]+)["'\x60]?(?:(?:x[ _.-]?)?(?:(?:api|access|auth|client|app|private|secret|consumer)[ _.-]?)*(?:key|token|secret)|secret[ _.-]?value|(?:bearer|oauth2[_.-]?access)[_.-]?token)["'\x60]?[ \t]*(?:=>|[:=])[ \t]*(?:\r?\n[ \t]*)?["'\x60]?|\b(?:name|key)["']?[ \t]*(?:=>|[:=])[ \t]*["']?(?:zoho)(?:[\w.-]|:\w)*["']?(?:[ \t]*,[ \t]*|[ \t]*\r?\n[ \t]*|[ \t]+)["']?value["']?[ \t]*(?:=>|[:=])[ \t]*["']?))((?:1001\.[a-f0-9]{32}\.[a-f0-9]{32}(?:-d)?|1003\.[a-f0-9]{32,64}))(?:\\?['"\x60]|[\s;)]|\\[nr]|$))`,
  },
  {
    id: 'secret:zuplo-consumer-api-key.1',
    keywords: ['zpka_'],
    source: String.raw`\b(zpka_[a-z0-9]{32}_[0-9a-f]{8})(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])`,
  },
];

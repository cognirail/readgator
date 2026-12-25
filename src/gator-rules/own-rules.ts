// 自己维护的规则。命中范围只能放宽、不能收窄：gitGator 的推送拦截靠它们。
// 每条正则都要能在很长的一行上线性跑完：它们按整段文本匹配，不分段。

export const OWN_PATTERNS = {
  // PGP 的私钥头比其他格式多一个 BLOCK
  'secret:private-key': /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/,
  'secret:anthropic': /sk-ant-[\w-]{20,}/,
  // 带前缀的新格式正文是 base64url（含 _ 与 -）；无前缀的旧格式只有字母数字
  'secret:openai': /sk-(?:(?:proj|svcacct|admin)-[\w-]{32,}|[A-Za-z0-9]{32,})/,
  'secret:github': /gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{60,}/,
  // glpat 个人令牌、gldt 部署令牌、glrt runner 令牌；glptt 流水线触发令牌的正文是 40 位十六进制
  'secret:gitlab': /gl(?:pat|dt|rt)-[\w-]{20,}|glptt-[0-9a-f]{40}/,
  // AKIA 长期 key；ASIA 是 STS 临时凭据，前后加词边界，不拦以 ASIA 开头的更长大写词
  'secret:aws': /AKIA[0-9A-Z]{16}|\bASIA[0-9A-Z]{16}\b/,
  // xox? 各类令牌、xapp 应用级令牌、webhook 地址（拿到地址就能往频道发消息）。
  // 地址不设长度上限：workflows 与 triggers 的路径比 services 长，截断会漏出尾部
  'secret:slack':
    /xox[abprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9]+-\d+-[A-Za-z0-9]+|hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/]{43,}/,
  // AIza API key；ya29. OAuth access token（服务账号签发的是 ya29.c.<正文>，尾部可能用 . 补齐，所以字符集含 .）
  'secret:google': /AIza[\w-]{35}|ya29\.[\w.-]{30,}/,
  'secret:npm': /\bnpm_[A-Za-z0-9]{36}\b/,
  // 前缀后的 AgEIcHlwaS5vcmc 是 macaroon 头的 base64，所有 PyPI 上传令牌都带
  'secret:pypi': /pypi-AgEIcHlwaS5vcmc[\w-]{50,}/,
  'secret:huggingface': /\bhf_[A-Za-z0-9]{34}\b/,
  // 只拦线上密钥（sk_live_ 与受限的 rk_live_）；sk_test_ 常出现在示例代码里，不拦
  'secret:stripe': /\b[sr]k_live_[A-Za-z0-9]{10,}/,
} as const satisfies Record<`secret:${string}`, RegExp>;

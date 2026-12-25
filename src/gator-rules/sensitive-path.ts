// 哪些文件的值要全部遮盖：里面的密码没有格式特征，规则认不出来。只看路径字符串，不读文件。
// 私钥文件（.pem、id_rsa）不在这里：它们有格式，规则能认。

const SENSITIVE_PATHS: readonly RegExp[] = [
  // .env、prod.env、.envrc
  /\.env(?:rc)?$/i,
  // .env.local、.env-local
  /(?:^|\/)\.env[.-][\w.-]+$/i,
  // prod.env.local；不含 vite.env.d.ts 这类源码
  /\.env\.(?!(?:[\w-]+\.)*[cm]?[jt]sx?$)[\w.-]+$/i,
  // secrets.yaml、db-credentials.json、secrets.prod.yaml
  /(?:^|\/)(?:credentials?|secrets?)$/i,
  /(?:^|[/._-])(?:credential|secret)s?(?:[._-]\w+)?\.(?:json|yaml|yml|toml|ini|properties|txt|xml|conf|cfg)$/i,
  // 登录凭据与令牌
  /(?:^|\/)(?:[._]netrc|\.authinfo|\.git-credentials|\.htpasswd|\.htdigest|\.vault-token|auth\.json|master\.key)$/i,
  // 包管理器
  /(?:^|\/)(?:\.npmrc|\.yarnrc(?:\.yml)?|\.pypirc|\.?pip\.conf|\.m2\/settings\.xml|\.gradle\/gradle\.properties)$/i,
  // 数据库客户端
  /(?:^|\/)(?:\.pgpass|\.?pg_service\.conf|\.my\.cnf)$/i,
  // 云与基础设施
  /(?:^|\/)\.aws\/(?:credentials|config)$/i,
  /(?:^|\/)(?:\.docker\/config\.json|\.mc\/config\.json|\.azure\/accessTokens\.json|\.s3cfg|\.boto|\.?rclone\.conf)$/i,
  /(?:^|\/)(?:application_default_credentials\.json|credentials\.tfrc\.json|\.terraformrc)$/i,
  /(?:^|\/)\.kube\/config$|(?:^|[/.])kubeconfig$/i,
  /\.tfvars(?:\.json)?$|\.tfstate$/i,
];

/** 备份和原文件一样含密码：app.secret.yaml_bak、secrets.json.old、credentials.json~ */
const BACKUP_SUFFIX = /(?:[._-](?:bak|backup|old|orig)[\d._-]*|~)$/i;
const EXAMPLE_FILE = /\.(?:example|sample|template|dist|defaults)$/i;

export function isSensitivePath(path: string): boolean {
  const normalized = path.replaceAll('\\', '/').replace(BACKUP_SUFFIX, '');
  return (
    !EXAMPLE_FILE.test(normalized) && SENSITIVE_PATHS.some((pattern) => pattern.test(normalized))
  );
}

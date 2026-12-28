// 假密钥在运行时拼出来：仓里不留成形的密钥。
import { placeholderFor } from '../gator-rules/index.ts';

export const FAKE_TOKEN = ['ghp', 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5'].join('_');
/** 没有格式特征的密码：只有知道它来自 .env 才认得出 */
export const PLAIN_PASSWORD = ['correct', 'horse', 'battery'].join('-');
/** 没有厂商前缀的随机串：只能靠前面的名字认 */
export const FAKE_RANDOM = ['Zq3vT8mKx1RbW', '6nYpL0sHd4GfJ', '9cUeA2iXo7Mt'].join('');
export const MASKED_VALUE = placeholderFor('secret:value');
export const MASKED_TOKEN = placeholderFor('secret:github');

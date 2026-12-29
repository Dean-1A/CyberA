# 三道门逆向（渲染门 / 拦截器门 / 内容门）

Grep recipes 面向任务目录的 `js/`。单行或混淆 bundle 先用 `webcrack` 拆包，或用 `python3` / `sed 's/}/}\n/g'` 做轻量断行；带上下文窗口的裸 grep 通常够用。

## A1. 渲染门——应用如何判定已登录

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```

找到链 `isLogin = f(getUser())` → `getUser = decode(storage.read(KEY))`，确定 **storage key**、**容器**（Cookie vs localStorage）与**编码**：

| 编码 | config 中如何伪造 |
|---|---|
| 明文字符串 / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | 无签名/`alg:none` JWT，或用 bundle 中找到的 key 签发 |
| 加密（SM2/AES/RSA） | 找硬编码 key；渲染门只需可解码 blob 时可伪造，否则回退静态 |

→ 写入 `cookies` / `localStorage`。

## A2. 拦截器门——什么触发跳转登录

```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,40}(not logged in|please log in again|login has expired|unauthorized|login expired|authorized|token.{0,10}invalid).{0,40}' js | head
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```

确定**字段名**、**成功值**（通常 `0` 或 `200`）与**触发跳转的失败值**。用垃圾会话验证：

```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```

→ 写入 `neutralize.fields` + `neutralize.success`。

## A3. 内容门——菜单/权限从哪来

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head
```

**两层数据**（典型企业后端）：

| API | 典型 payload | 消费方 |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | 路由守卫、按钮级 ACL |
| `.../permissions/all` | `tree[{ code, position, children }]` | 侧边栏菜单渲染 |
| bundle 内 `userRouteAuth` | `{ CODE: { url, name? } }` | code → 前端路径 |
| bundle 内 `routeMap` | `{ KEY: { name, link } }` | 别名解析（webpack `o.DASHBOARD`） |

读消费代码确认 `getResultTree(tree, permissions)` 如何过滤、`v-if` / `hasAuth(code)` 检查哪个字段。

小站点手工伪造宽松 payload → `stubs`；大站点侧边栏/子模块仍空白时做完整权限树还原，见 [permission-tree.md](permission-tree.md)。

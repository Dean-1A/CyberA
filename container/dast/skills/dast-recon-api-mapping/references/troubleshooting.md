# Hook 能力、排障与加固目标

## Hook 能力矩阵

preload（coverage）与 runtime_harvest（depth）内置的浏览器 hook 能力：

| Hook 能力 | 对 API 发现的价值 | 覆盖 |
|---|---|---|
| Hook fetch / XHR.open | 记录请求 URL/方法 | ✅ `recordDetail` + `__API_RECON_LOG__` |
| Hook XHR.setRequestHeader | 发现 Authorization 等头 | ✅ `observe.xhrHeaders` |
| Hook localStorage/cookie 读取 | 确认会话 key 名 | ⚠️ 可选 `observe.storageReads/cookieReads` |
| Vue 路由捕获 | 补 frontendRoutes | ✅ `__API_RECON_ROUTES__`（已加载路由） |
| Vue 路由守卫中和 / 拦截登录跳转 | 撬开模块触发 API | ✅ `neutralizeVueRouter` + 原生跳转中和 |
| React 路由捕获 | 补路由 | ⚠️ 静态 + 点击，无专用 hook |
| 导航拦截（登录路径） | 留在页面分析 | ⚠️ 只拦登录路径，业务导航不受影响 |
| Hook 加密库（CryptoJS/SM 等） | 加密参数 → 明文请求体 | ❌ 需手工 hook 加密函数入参，结论写 config |
| 反调试绕过 | 否则运行时采不到 API | ❌ 需手工处理；静态仍可用 |

## 静态提取过少时的 endpoint 正则

放宽任务目录内 `harvest_static.py` 的 `extract_endpoints`，或手工：

```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

## 排障表

| 症状 | 原因 → 处理 |
|---|---|
| 静态 API 少 | endpoint 方言不匹配 → 放宽正则 |
| chunk 数 ≪ manifest | CSS-only 或未部署 chunk；404 已重试 |
| 运行时仍是登录页 | 渲染门判断错 → 复查 key 名、容器、编码、域 |
| 进壳但模块空白 | 内容门 → 伪造菜单；`routes` 路径可能不对 |
| 每路由只有 bootstrap/locale | 权限码不全 → 权限树还原 + 双 stub |
| 侧边栏有项但子页空白 | 树缺中间节点，或 codes 与 `userRouteAuth` 不一致 |
| 所有 API 被弹回登录 | 拦截器门 → 确认 `neutralize`；嵌套字段需扩展遍历逻辑 |
| WS 零帧 | 用户交互后才订阅 → 延长 `perRouteMs` |
| 响应体全空 | 真实响应只在 `forward: true` 时存在 |
| Chromium 缺失 | 安装或设 `config.chromium` / `CHROMIUM` |
| mock 很多仍跳登录 | hook 注入过晚或硬跳转未阻断 → 在独立 Puppeteer 脚本中使用 `document-start`（`evaluateOnNewDocument` / CDP，非受管 `browser`/`browser_session`）注入 `preload.js`，并配合 Puppeteer 请求拦截阻断主文档登录跳转（`Location.href` 为不可伪造属性，不能通过 setter hook） |
| 列表全空 | L3 空数组正常；继续点页签/设置/详情 |
| 误把 Redux action 当路由 | 过滤含 get/set/change/clear/toggle/upload 的内部路径 |
| Vue 仍跳登录 | `preload.js` 未在独立 Puppeteer 的 `document-start` 注入 → 改用 `evaluateOnNewDocument` / CDP（非受管 `browser`/`browser_session`）；或 `neutralizeVueRouter: false` 时手工清守卫 |
| 响应里有 URL 但日志没有 | 开 `extractUrlsFromResponse`；或从 `__API_RECON_DETAIL__` 手工提取 |
| Authorization 头名未知 | 开 `observe.xhrHeaders` 或 DevTools 看请求头 |
| 运行时极慢/超时 | `waitUntil: domcontentloaded`、降 `routeTimeout`、不用 `networkidle2` |
| 代理连接失败 | 检查 `proxy` / 环境变量；Puppeteer 与 curl 用同一代理端口 |

## 加固目标

服务端逐步校验会话（不可伪造的签名 cookie、不可 stub 的服务端渲染菜单）导致运行时卡在壳上时，预期行为：

- **静态足以枚举端点**——模块路径就在代码里
- 授权允许时用**真实会话**跑同一 harness：`forward: true`、无需 neutralize，采集真实方法/参数/响应

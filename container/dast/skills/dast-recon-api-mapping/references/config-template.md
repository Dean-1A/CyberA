# config.json 与 preload 配置模板

## config.json 模板

```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "",

  "cookies": [
    { "name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"func\":{},\"permissions\":[\"*\"]}" }
  ],
  "localStorage": { "token": "faketoken", "isLogin": "1" },

  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": { "success": true, "message": "ok" }
  },
  "forward": false,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",

  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {
    "storageReads": false,
    "cookieReads": false,
    "xhrHeaders": true
  },
  "neutralizeVueRouter": true,
  "stubs": [
    {
      "match": "permissions/all|/menu|role_permissions",
      "body": {
        "response_code": 0, "code": 0,
        "data": {
          "permissions": ["*"],
          "menus": [
            { "name": "dashboard", "path": "/dashboard", "show": true, "children": [] },
            { "name": "alert", "path": "/alert", "show": true, "children": [] }
          ]
        }
      }
    }
  ],

  "explore": {
    "clickTabs": true,
    "clickTables": true,
    "pushStateFallback": true,
    "maxMenuItems": 50
  },

  "routes": ["/dashboard", "/alert", "/asset", "/device", "/report", "/config", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded",
  "routeTimeout": 12000,
  "proxy": "",

  "captureResponses": true, "recordWs": true, "respMax": 600
}
```

字段说明：

- `runtimeMode`：`depth`（独立 Puppeteer 脚本）、`coverage`（独立 Puppeteer 脚本加载 `preload.js` 做页面点击探索；Pi 受管 `browser`/`browser_session` 禁用 per-Run CDP 注入，不能直接注入 `preload.js`）、`both`
- `chromium`：留空时优先读取 `CHROMIUM` 环境变量，并自动探测 `/opt/cyberagent-browser/chromium` 与系统 Chromium
- `cookies[].value` 前缀：`b64json:` → base64(JSON)；`json:` → 原始 JSON；无前缀 → 字面量
- `forward`：免凭证本地回放默认 `false`（纯 stub/离线，与 [CyberAgent 集成](cyberagent.md) 一致）；仅在配合真实会话或需采真实响应样本时显式设 `true`（经 Chromium `--proxy-server` 走代理，保留真实状态码与 Content-Type）
- `mockTier`：coverage 模式下 preload 启用的层级，如 `L1+L2`、`L1+L2+L3`
- `routes` 来自 `routes.txt`；伪造菜单后 harness 自动追加 `<a href>`
- `captureResponses` / `recordWs` 仅 depth 模式生效
- `waitUntil`：大 SPA 用 `domcontentloaded`，避免挂在 `networkidle2`
- `routeTimeout`：每路由 `page.goto` 超时（毫秒）
- `proxy`：Puppeteer `--proxy-server`；也可设 `HTTP_PROXY` / `HTTPS_PROXY`

## 双 stub 模板（role_permissions + permissions/all）

```json
"stubs": [
  {
    "match": "role_permissions",
    "body": {
      "response_code": 0,
      "data": {
        "permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"],
        "role_type": "SUPER_ADMIN"
      }
    }
  },
  {
    "match": "permissions/all",
    "body": {
      "response_code": 0,
      "data": [
        {
          "code": "MONITOR",
          "position": "top",
          "children": [
            { "code": "MONITOR_ALERT", "position": "left", "children": [] }
          ]
        }
      ]
    }
  }
]
```

外层字段名（`response_code` / `code` / `data`）必须匹配拦截器门；`permissions` 要覆盖树中每个叶子 code。

## coverage 模式：preload 配置

改 `scripts/preload.js` 顶部的 `CONFIG` 对象，并在**独立 Puppeteer 脚本**中通过 `page.evaluateOnNewDocument` 或 CDP `Page.addScriptToEvaluateOnNewDocument`（或用户脚本）在 `document-start` 注入；注意 Pi 的受管 `browser` / `browser_session` 禁止 per-Run CDP，不适用于 `preload.js` 注入：

```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: false,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* 同 config.json stubs */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```

验证：`window.__API_RECON_PRELOAD__ === true` 且 pathname 稳定。导出采集结果：

```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

## 脚本适配点速查

`scripts/` 每个文件都是参考模板，运行前按目标适配；改写后的文件放任务目录（如 `recon/`），报告注明相对参考脚本的改动。

| 脚本 | 常见调整 |
|---|---|
| `harvest_static.py` | endpoint 正则、webpack/Vite manifest 解析、微前端 publicPath、重试/并发 |
| `runtime_harvest.js` | neutralize 字段名与成功值、stub 匹配规则与 body 结构、routes 来源、WS 记录、`waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`、L1 stub、`neutralize.fields`、`apiPattern`、是否启用 L3、`recordDetail`、`observe.*`、`neutralizeVueRouter` |
| `spider_mpa.py` | `--exclude` 破坏性链接、cookie、depth/max、同域过滤 |
| `extract_route_map.py` | `routeMap`/`routeLink` 正则、KEY 命名模式 |
| `build_perm_tree.py` | `userRouteAuth` 解析、`ROOTS`/`PREFIX_PARENT` 层级启发式、stub 外层字段名 |

---
name: dast-app-browser-context
description: 验证浏览器来源隔离、DOM 注入、跨站请求与跨域通信边界，覆盖 XSS、CSRF、CORS、postMessage、开放跳转、WebSocket 与前端持久化状态；前端 bundle 静态拆包审计用 dast-recon-frontend-audit，交付前必读 dast-ops-finding-gate。
---

# 浏览器安全与来源边界

## 数据到执行（XSS / DOM Sink）

- 跟踪可控输入进入 HTML 文本、属性、JavaScript、URL 协议、CSS 或 DOM Sink（`innerHTML`、`outerHTML`、`v-html`、`dangerouslySetInnerHTML`、`insertAdjacentHTML`、`location.href`）的完整路径；反射型、存储型与 DOM 型在不同编码阶段表现不同，同一数据在管理端、预览页与通知页也可能落入不同上下文。
- 区分字符串回显、纯 HTML 展示与目标来源（Origin）下的实际脚本执行。结合受影响身份与传播路径评估危害：仅本人可见或需要自身粘贴控制台的 Self-XSS 不单独构成高危结论；须实测目标来源下可读取的受保护状态或可执行的高权操作，并排除 CSP/Trusted Types 等实际拦截。

## 跨站请求与跨域读取（CSRF / CORS）

| 机制 | 核心协议不变量与核实点 |
| --- | --- |
| **CSRF** | 核查浏览器是否自动附带凭证：现代浏览器默认 `SameSite=Lax` 会拦截跨站 `POST`/子资源请求携带 Cookie，仅在顶层安全导航（如 GET）携带；另需核对自定义非简单头触发的预检、`Origin`/`Referer` 校验、抗 CSRF Token 与二次认证。缺失可见 Token 不单独构成漏洞，须在真实会话下证明跨站请求引起非预期业务变更。 |
| **CORS** | 依 Fetch 规范，**`Access-Control-Allow-Origin: *` 与 `Access-Control-Allow-Credentials: true` 不可同时生效**（浏览器会直接阻断带凭据读取）；重点核实服务端是否动态反射任意 `Origin`、错误信任前缀/后缀匹配或接受 `Origin: null`（沙箱 iframe 可产生 `null` 来源），且同时允许凭据并暴露非公开敏感数据。 |

## 来源、窗口与导航

- **`postMessage`**：核查监听回调是否严格比对 `event.origin`（精确相等而非 `includes`/`startsWith`）与 `event.source`，以及消息体进入 DOM Sink 或敏感操作触发器的条件；注意弹窗、iframe 跳转后 `window.opener`/`parent` 信任对象变化。
- **开放跳转（Open Redirect）**：区分普通站外跳转（单纯钓鱼引导不收录，见 [发现质量门槛](../dast-ops-finding-gate/SKILL.md)）与破坏认证/回调信任链的跳转（如 OAuth `redirect_uri` 校验绕过导致授权码或令牌泄露）。

## 连接与持久状态（WebSocket / Storage）

- **WebSocket**：握手鉴权、频道订阅鉴权与逐消息对象鉴权常分层实现；核对跨站握手（CSWH）是否校验 `Origin`、以及登出/降权/切换组织后既有长连接是否残留原权限。
- **前端存储与缓存**：核查 Service Worker、Cache Storage、`localStorage`/`sessionStorage` 与第三方脚本对敏感令牌或跨账号残留状态的访问边界。

## CyberAgent 浏览器与台账纪律

- **受管浏览器约束**：使用 `browser` / `browser_session` 在真实目标页面验证执行上下文；注意运行时的 `page.on` 仅支持 `console` 与 `pageerror` 事件，不得依赖未开放的页面网络拦截回调。HTTP 请求/响应对照统一用 `traffic_search` + `traffic_get` 核对，WebSocket 握手与双向帧使用 `traffic_messages` 取证。
- **覆盖登记与交付**：验证告一段落后调用 `record_risk_coverage` 按风险类（`xss`、`csrf`、`open_redirect`、`access_control`）登记结论与缺口，`evidence` 引用已核对的 Fact、观察或流量 ID；最终影响必须落到被突破的来源、身份或数据边界，交付前过 [发现质量门槛](../dast-ops-finding-gate/SKILL.md)。

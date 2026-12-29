---
name: dast-recon-frontend-audit
description: 对线上抓取的 SPA、微前端子应用、SSR 业务壳与混淆/压缩 JS bundle 做逐应用、逐页面的白盒代码逻辑审计（路由守卫、请求拦截与加解密签名、业务状态机、DOM Sink 与跨源通信）。需要反混淆拆包并读懂前端业务/加密/DOM 逻辑时使用；批量恢复接口路径、参数面与三道门运行时采集用 dast-recon-api-mapping；外部工作区镜像/二进制/APK 逆向用 dast-recon-artifact-reverse。
---

# 前端代码逻辑审计

目标不是用正则从 JS 里捞完 URL 列表就收口（接口与参数批量测绘归 `dast-recon-api-mapping`），而是把线上前端应用还原为可读模块，按白盒代码思路读懂每个页面/子应用的客户端逻辑，找出隐藏入口、弱前端加密/签名、仅前端拦截的越权面以及客户端 DOM 注入链，并回到线上目标实测验证。

## 工具链（按打包器与混淆形态选型）

| 阶段 | 工具 | 用法要点 |
| --- | --- | --- |
| 1. 全量页面与脚本采集 | `katana`（`-jc` / `-headless`）+ 项目浏览器 + `curl` | 盘点全部同源前端子应用（如微前端 `config.json`、登录/管理/H5 子应用、SSR 编辑器页），拉取入口 HTML、内联脚本、主 bundle 及异步 chunk（核对非 HTML 软 404）；先测 `.js.map` 是否暴露 |
| 2. 反混淆与模块拆包 | `webcrack` / `rea` + `rg` | **`webcrack` 适用于 Webpack 4/5、Browserify 打包体以及 `obfuscator.io` 类混淆**（`_0x` 字符串数组/控制流平坦化），执行 `webcrack bundle.js -o unpacked/` 拆分为可读模块；**Vite/Rollup 原生 ESM bundle** 直接交 `rea` 的 `analyze_web_bundle` / `rg`（或 `python3` 断行）处理，禁止把 >100KB 单行 bundle 直接读进上下文 |
| 3. 结构图谱与静态追踪 | `rea` MCP（`analyze_web_bundle` / `analyze_javascript_application` / `inspect_analysis_view`） | `rea` 的 Web/JS 工具直接适用于线上下载或 `webcrack` 拆包后的目录，不限于 `/home/user/materials/`：`analyze_web_bundle` 提取 chunk 边、路由、端点与 source-map 证据；`analyze_javascript_application` 构建模块依赖与语义图谱，配合 `inspect_analysis_view` 按模块下钻 |
| 4. 定向源码阅读 | `rg` + `read` | 在拆包目录按文件与函数阅读命中代码，还原完整调用链、参数构造与条件分支 |

## 五维代码逻辑审计重点

对每个已发现的高价值前端应用/页面，结合拆包后的模块代码核查以下五个维度，产出可复核的 Fact，并将线上可验证线索推进为实测：

1. **路由表与前端权限守卫**
   - 核对完整路由定义（含懒加载 chunk 路由、hash 路由）、`beforeEach` 守卫、`meta.roles`/权限码判断与隐藏管理/测试页面；
   - 重点识别「仅在前端菜单隐藏或靠前端守卫拦截、但后端 API 未校验权限或匿名可达」的业务接口。
2. **请求拦截器与加解密/签名实现**
   - 追踪 `axios`/`fetch` 统一封装：基础路径拼接规则、自动附加的认证/租户 Header（如 `Authorization`、`__tenant`、`X-App-Id`）以及免认证白名单数组；
   - 定位并读透客户端加密、签名与防重放实现（AES/3DES/RSA/SM2/SM4/HMAC/WASM）：检查硬编码密钥、公开示例公钥、可离线复算的签名或前端验签跳过条件，并回到线上核实服务端是否接受降级/伪造载荷。
3. **业务状态机与隐藏参数**
   - 阅读关键业务流程（登录/SSO 换票、验证码校验、找回密码、邀请注册、文件上传/预览/下载、审批/工作流触发）的完整调用顺序与参数拼装；
   - 关注前端写死的默认参数、可切换的租户/角色/类型开关、多步流程中可跳步或复用凭据的节点。
4. **客户端 DOM Sink 与跨源通信**
   - 跟踪 URL query/hash、`location`、`document.referrer`、`postMessage`、storage 与服务端下发字段进入 `innerHTML`/`outerHTML`/`v-html`/`dangerouslySetInnerHTML`/`insertAdjacentHTML`/`eval`/`Function`/`location.href`/iframe SDK 桥接的数据流；
   - 区分「仅服务端可信数据写入」与「攻击者可控输入触发同源脚本执行」，可疑链在真实目标的受管浏览器中实测触发（配合 `dast-app-browser-context`）。
5. **受阻场景与运行环境边界**
   - **遇匿名 SPA 登录墙且无测试账号**：按 `dast-recon-api-mapping` 的三道门策略（渲染门/拦截器门/内容门）做客户端 stub 撬开业务壳，触发懒加载 chunk 与运行时 XHR，而非停留在登录页放弃；
   - **遇边缘 WAF 拦截浏览器请求**：受管 Chromium 强制启用 `<-loopback>` SSRF 防护且所有出站流量均经 `egress-gateway`（带统一 `ua_marker`），**禁止**尝试在本地起反代或托管页面让受管浏览器访问 `127.0.0.1`/`localhost`。正确路径为：用 `curl` 拉取目标静态前端资源到本地工作目录，离线使用 `webcrack` + `rea` MCP 完成白盒代码与数据流审计，再回到授权线上目标通过合规的 `curl`（配 `gateway_grant`）或 `browser_session` 验证真实安全影响。

## 产出与台账语义

- 每个前端审计 Step 结束前明确交代**前端应用盘点范围**（已拆包审计了哪些子应用/页面与 chunk，哪些尚未覆盖及原因），用 `record_fact` 记录代码位置（文件名/模块/函数符号）与机制结论；
- **严格区分观测基线**：从本地拆包 JS 静态提取但尚未在线上发起探测的隐藏路由，须以 `basis="static_material"`（或仅作为候选写入 Fact）记录，不得冒充线上实测；仅在授权线上目标实际发出请求并拿到真实响应后，才以 `basis="live_probe"` 登记为 `endpoint` 资产；
- 静态发现本身不等于已验证漏洞：硬编码密钥、签名可伪造、疑似未授权路由、DOM Sink 均须回到授权线上目标做正常/异常对照实测，并按 `record_risk_coverage` 登记 `xss`、`crypto_weakness`、`access_control`、`authn` 等风险结论；
- 仅用于探索与对照验证的静态路由猜想或变形路径不逐条登记为独立 `endpoint` 资产；仅对确认存在的真实业务端点入账。

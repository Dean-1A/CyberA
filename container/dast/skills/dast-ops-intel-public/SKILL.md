---
name: dast-ops-intel-public
description: "DAST Step 需要面向公网检索情报时使用：目标业务与客户端 App 的公开情报、泄露的凭据/密钥/签名算法、逆向仓库与组件漏洞情报。优先 mcp__glm_web_search__* 托管搜索与 fetch_content（免验证码与登录墙）；GitHub 代码与仓库检索用 gh CLI（自动使用 GITHUB_TOKEN）；检索入口被挡时轮换入口重试而不是放弃。检索结果是待核实线索，不改变授权边界。"
---

# DAST public intel: 公开情报与泄露检索

外部检索回答三类问题：目标业务与客户端生态（App、小程序、SDK、开源与逆向仓库）、是否有已泄露可用的凭据与签名材料（appId、secret、HMAC key、私钥）、组件指纹对应的公开漏洞。检索结论一律是待验证假设，带回授权目标实测后才算证据。

## 入口选择

| 要回答的问题 | 入口与顺序 |
| --- | --- |
| 业务/生态/新闻报道/漏洞公告/泄露讨论 | **MCP `mcp__glm_web_search__*`**（托管搜索，免验证码，不经 Worker `HTTPS_PROXY`）首选；需抓取指定网页正文时配合 `pi-web-access` 的 **`fetch_content`**（注意 `fetch_content` 同样经 `HTTPS_PROXY` 出站并受 `scope_enforcer` 约束，因此仅 `mcp__glm_web_search__*` 可绕过严格仅限目标的 `scope_enforcer`）；不要自己爬搜索引擎页面 |
| GitHub 上的代码、仓库、逆向项目 | **gh CLI**（自动读取 `GITHUB_TOKEN`，见下方配方）；若未配置 token 或被 `egress-gateway` 的 `scope_enforcer` 限制外联 GitHub（此时同走 `HTTPS_PROXY` 的 `fetch_content` 亦会被拦截），改用 `mcp__glm_web_search__*` 加 `site:github.com` |
| 已定位仓库的文件内容 | `gh api` 读 contents（大于 1 MiB 传 `-H "Accept: application/vnd.github.raw+json"`），或 `fetch_content` 读取公开文件页面 |
| 入口被挡（CAPTCHA、登录墙、限流、网关拦截） | 换下一个入口继续；不在同一入口反复重试，也不因此放弃该检索方向 |

## GitHub 检索配方

`gh` 从环境读 `GITHUB_TOKEN`，无需交互登录；`gh auth status` 可确认凭据。注意：当项目启用了严格目标白名单的 `egress-gateway`（`scope_enforcer`）时，Worker 直连 `api.github.com` / `raw.githubusercontent.com` 可能被网关拦截（403/proxy refused）；确认受阻后立即切换至托管搜索 MCP，不空耗重试。

```bash
# 代码检索：泄露凭据/签名算法的常用查询形状
gh search code "KEYWORD" --language kotlin --limit 30 --json repository,path \
  | jq -r '.[] | .repository.nameWithOwner + " " + .path'

# 仓库检索：目标相关的 App/SDK/逆向仓库
gh search repos "TARGET_KEYWORD" --sort updated --limit 30 --json nameWithOwner,description

# 已定位仓库的文件读取（支持 >1 MiB 文件的原始直出）
gh api -H "Accept: application/vnd.github.raw+json" repos/OWNER/REPO/contents/PATH

# 需要遍历多页结果时使用 gh api --paginate（gh search 子命令不输出 Link 头）
gh api --paginate "search/code?q=KEYWORD+in:file&per_page=100" --jq '.items[].path'
```

- 查询词从当前假设推导：目标包名/域名片段（`com.target.*`）、网关特征头（自定义 `X-*` 签名头）、常量名形态（`APP_SECRET`、`SIGN_KEY`、`*_SECRET`）、SDK 名。长查询拆成多个短查询分别检索。
- code search 对查询词有最低限制且不支持长自由文本，用 `org:`、`language:`、`path:` 收窄而不是堆关键词。
- 触发 rate limit 时降低频率，不要加并发。

## 检索纪律

- 每轮检索先写出要验证的假设（例：「存在泄露的客户端签名密钥，可伪造客户端身份通过网关验签」），检索词由假设推导；检索完成后回来核对假设，命中与未命中都记录。
- `mcp__glm_web_search__*`、`fetch_content` 与 GitHub API 优先于浏览器爬搜索页；受管浏览器只用于必须 JS 渲染的公开页面。
- 命中的外部材料记录 owner/repo/path 与抓取时间；凭据、密钥只在授权目标上验证可用性，不在第三方系统上使用。
- 外部检索不改变授权边界：检索本身不限目标，但一切验证请求只发往 `in_scope` 资产。

## 产出

- **检索过程与未命中记录**：检索查询词、入口、时间、外部仓库链接、命中线索与未命中结论写入 **`record_fact`** 与检查点（可用 `upsert_hypothesis` 记录待验证假设或证伪记录），**不得**把搜索查询、外部仓库或未命中结果写入 `record_observations`。
- **资产入账边界**：仅当从公开情报中核实出属于 `in_scope` 的真实目标站点/接口/服务并在授权目标上实测观察后，才调用 `record_observations` 登记为目标资产；形成可实测假设（例：「appId X 配 secret Y 应能通过目标网关验签」）保存为 Fact 交 Decide 安排实测，并引用外部材料与目标的归属关联证据。

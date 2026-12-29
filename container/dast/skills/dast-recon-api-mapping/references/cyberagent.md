# 测绘结果在 CyberAgent 中的使用

将 `api_static.txt`、`routes.txt` 和 `runtime_api.json` 留在任务工件目录。从运行时请求记录 `rec` 取方法、参数和触发页面。相同路径上的查询、导出与写入分别核对。真实匿名重放后用 `record_observations` 登记结果，以回执中的资产和观察 ID 连接 Fact。

在任务工作目录调整脚本副本和站点配置。Worker 已提供 Puppeteer 和 Chromium。模拟菜单和登录响应时，独立 Chromium 只在隔离的本地回放环境运行，并显式设置 `forward: false`，未匹配 `apiPattern` 的请求仍会发送。真实目标的页面交互使用当前 Step 的项目浏览器；带身份的探索使用 `browser_session` 的隔离实验（见[带身份的接口探索](authenticated-recon.md)）。

若当前版本只露出登录壳，可从旧 manifest、历史分片、埋点字段、服务端错误码及 Service Worker 清单寻找遗漏的业务操作。对复杂 JS 或客户端包，使用 `dast-recon-artifact-reverse` 在 Worker 内定位消费方。历史分片和客户端签名的核查方法见[前端产物提取](bundle-extraction.md)。

大量请求被同形响应拒绝时，用[覆盖台账](coverage-ledger.md)选择代表样本，单列具有独立业务意义的写入、导出与下载。未实测的成员保留为候选。

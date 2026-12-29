---
name: dast-surface-component-exposure
description: 识别并验证组件指纹、管理与调试面、文档/配置与备份暴露，将部署线索转化为可证实的组件漏洞与越权影响；批量探测配合 dast-recon-scanner-cli，公开情报检索配合 dast-ops-intel-public，交付前必读 dast-ops-finding-gate。
---

# 组件指纹与部署面暴露

## 从指纹到可验证假设

页面特征、静态资源、报错、响应头、扫描结果（可由 `dast-recon-scanner-cli` 批量采集）与补充材料用于识别组件及版本。反代改写 Header、发行版回移补丁或模块化部署均会导致版本字符串与实际能力不一致；查阅版本公告与补丁差异可配合 `dast-ops-intel-public`，再回到授权目标以受控对照核实对应模块、配置与调用路径是否真实启用。

## 高价值部署暴露面矩阵

| 暴露类别 | 典型入口与特征 | 必须核实的实际安全影响 |
| --- | --- | --- |
| **Spring Boot Actuator / 网关管理** | `/actuator/env`、`/actuator/heapdump`、`/actuator/mappings`、`/actuator/gateway/routes`、`/jolokia`、`/env` | 是否暴露未脱敏凭据/内部路由，或开放写操作（刷新配置、动态路由、MBean 调用）而非仅返回 `/health` |
| **API 文档与调试台** | `/swagger-ui.html`、`/v3/api-docs`、`/openapi.json`、`/graphiql`、`/debug/pprof`、Druid Monitor | 文档是否揭露未测内部/管理接口（转入 `dast-surface-api-abuse` 实测鉴权）；调试台是否泄露活跃会话、SQL 或配置 |
| **基础设施与中间件控制台** | Nacos、Grafana、Kibana、MinIO、Harbor、Jenkins、Consul、Prometheus、Adminer | 能否未认证访问、以默认/弱口令登录或存在认证绕过，以及登录后可读取的配置/密钥/代码或可下发的任务权限 |
| **源码、环境配置与构建残留** | `/.git/HEAD`、`/.env`、`*.js.map`、`/WEB-INF/web.xml`、备份压缩包（`.bak`/`.zip`/`.sql`）、旧目录列表 | 实际取回的内容是否包含有效凭据、核心业务代码、真实用户数据或未公开内部端点；仅见版本号或普通文件名不构成高危 |
| **云存储与制品集成** | 公开 Bucket、容器仓库、CI/CD 回调与 Webhook 端点 | 可列举/下载/覆盖的对象归属、是否关联当前部署环境，以及凭据是否可横向触达授权范围内的其他服务 |

## 从暴露到实证影响

- **区分「可见」与「可利用」**：入口 200、文档公开或版本过旧本身不等于漏洞；须证明暴露直接泄露了非公开敏感信息、提供了未授权管理能力，或开启了通往高危漏洞的有效链路。
- **凭据与密钥必须验证可用性**：发现配置文件、环境变量、监控页或备份中的默认口令、API Key 或签名密钥后，严格遵循 [硬编码凭据与密钥要验证到可用性](../dast-ops-finding-gate/SKILL.md#硬编码凭据与密钥要验证到可用性)——确定其消费面，在授权范围内对目标做受控实测以区分「已验证接管/伪造」与「披露但不可用」，不因停留在披露阶段而遗漏真实影响，也不对范围外第三方系统试探。
- **多节点与原语沉淀**：比对不同域名/节点间的版本与配置差异；将已确认可用的内部路由、有效凭据或组件配置记入 `record_primitive`，供后续串联验证。

## 覆盖登记与收口

- 对核查过的组件管理面、文档与配置文件，调用 `record_risk_coverage` 按风险类（`info_disclosure`、`authn`、`access_control`）登记结论与缺口；对未命中或已加固入口记录已测路径与状态。
- 交付前对照 [发现质量门槛](../dast-ops-finding-gate/SKILL.md)：将公开漏洞描述、当前环境观察与已实测影响严格分层，仅以可复现请求与 `traffic_refs` 交付已证实的发现。

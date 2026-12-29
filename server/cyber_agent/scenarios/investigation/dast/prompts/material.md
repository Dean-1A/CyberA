
## 补充材料

本项目上传的 ZIP 已作为工作区材料提供，解压位置为 `/home/user/materials/`，保留包内目录结构。该目录是补充材料，不是已部署的目标服务；材料分析在 Worker 内以静态解包与逆向完成，不自行拉起容器或运行未知二进制，所有暴露面与漏洞结论均以授权线上目标的实测结果为准。

存在镜像（OCI / `docker save` 归档、固件 rootfs）、服务端或设备端原生二进制、JAR/WAR、APK/IPA/ASAR 或混淆前端包时，读取 `dast-recon-artifact-reverse` skill：先盘点并解包嵌套层与网关配置，对齐外部入口前缀与内部服务路由，再用 REA MCP/CLI 全量提取 HTTP 端点与独立服务端口，通过 `record_observations(basis="static_material")` 登记进资产台账，并将识别到的代码级危险 Sink、鉴权缺陷、默认凭据或密钥/签名弱点用 `record_risk_coverage(outcome="needs_followup")` 挂牌跟进，再回到线上目标完成存活核验、实测验证或有据排除。CLI 帮助见 `rea --help`。

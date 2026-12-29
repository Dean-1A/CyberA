# 镜像与二进制暴露面提取细则

## 1. 容器镜像与固件文件系统拆解

- **容器镜像（`docker save` / OCI layout）**：
  - 优先用 `inventory_materials.py --extract-dir ./rea_unpacked` 自动解析 `manifest.json` 或 OCI `index.json` + image config：
    - 从 `config.ExposedPorts`、`Entrypoint`、`Cmd`、`WorkingDir`、`Env` 提取声明端口、监听参数、默认特性开关及内部上下游地址；
    - 镜像层必须按 `Layers` 顺序叠加并处理 `.wh.<name>` 与 `.wh..wh..opq` whiteout 删除标记，防止把基础层已覆盖或已删除的测试配置误判为最终运行配置。
- **固件与嵌入式归档（SquashFS / CPIO / rootfs tar）**：
  - 解包到当前任务工作目录（如 `unsquashfs -d ./rea_unpacked/rootfs <img_path>`，跳过设备节点与越界软链），不得修改 `/home/user/materials/` 原目录。
  - 先读启动编排（`/etc/init.d/*`、`systemd` unit、`supervisord.conf`、`entrypoint.sh`、`inittab`），列出实际会随系统拉起的守护进程、Web 服务器与监听地址（区分 `0.0.0.0` 对外监听与 `127.0.0.1` / Unix Socket 仅本地监听）。

## 2. 外部入口与内部路由对齐

二进制内部注册的路径未必直接等于外部 URL，入账前先核对网关与反代层：

1. **反代与网关映射**：检查 Nginx/OpenResty（`location`、`proxy_pass`、`rewrite`）、Envoy、Traefik、Spring Cloud Gateway 或 Ingress 配置：
   - 外部前缀转发到内部服务时，将二进制内部路径拼合为真实外部路径登记为 `endpoint`；
   - 网关显式拦截内部管理前缀（如 `/internal/`、`/actuator/`、`/debug/pprof`）但同服务挂载在反代后时，一方面核查反代路径规范化差异（`;`、`%2e%2e`、大小写、Host 头），另一方面只将线上实测可达或需验证绕过的目标纳入对应验证计划。
2. **动态路径模板归一**：把 `/api/v1/devices/:id/cmd`、`/users/<uid>/profile` 统一写成 `/api/v1/devices/{id}/cmd` 并标记 `route_kind="declared_template"`，路径占位符同步写入 `parameters`（`location="path"`）。
3. **非 HTTP 独立服务端口**：镜像 `ExposedPorts` 或二进制监听的 gRPC、MQTT、RTSP、私有 TCP/UDP 协议端口，映射到授权主机登记为 `service`（`port` + `transport` + `descriptor`）。
4. **暂无法确定外部主机的纯相对路由或本地 IPC/CLI 入口**：留在 `rea_surfaces.json`（`ingest_rea_surfaces.py` 会归入 `unmapped_surfaces`）并写入汇总 Fact：
   - 若 HTTP 接口内部通过 IPC/Unix Socket/命令行调用后端二进制（如 Web CGI 调 `nvram`/管理守护进程），攻击入口仍是该对外 HTTP `endpoint`，内部 IPC 作为漏洞利用链写入 `mechanism` 与 `risk_coverage` 的 `reason`。

## 3. 各技术栈暴露面逆向要点

- **Go / Rust 原生二进制**：
  - Go 二进制即使 stripped 也常保留 `.gopclntab` 与类型/字符串表。用 REA `open_binary` + `search_procedures` / `search_strings` 检索 `gin`、`echo`、`chi`、`mux`、`http.Handle`、`grpc.ServiceDesc`、`pb.Register*Server`，定位路由表初始化函数，顺着 handler 函数还原读取的 Header、Query、JSON tag 字段及鉴权 middleware 包裹关系。
- **C / C++ / 嵌入式守护进程与 CGI**：
  - 检索 Web 嵌入式库特征（`mg_http`、`civetweb`、`MHD_start_daemon`、`uhttpd`、`lighttpd`、`boa`、`goahead`、`websDefineAction`）或 CGI 入口（`getenv("REQUEST_METHOD")`、`QUERY_STRING`、`CONTENT_LENGTH`、`HTTP_COOKIE`）。
  - 对自定义二进制协议，定位 `bind`/`listen`/`accept`/`recvfrom` 后的分发 switch/函数表（opcode -> handler）。
- **Java / Spring（JAR / WAR / FatJar）**：
  - 解压 `BOOT-INF/classes`（及关键业务依赖 jar），核对 `server.servlet.context-path`、Actuator 暴露配置、Shiro/Spring Security/自定义 Filter 链的 `permitAll`/`excludePathPatterns` 顺序与后缀匹配差异，提取全部 `@RequestMapping`/`@GetMapping`/`@PostMapping` 及 RPC 暴露端点。
- **客户端与前端包（APK / IPA / HAP / Electron / WASM / 混淆 JS）**：
  - 提取多环境域名（仅对 `in_scope` 登记，新子域以 `unknown` 留待核实授权）、完整 API 列表、隐藏管理开关，以及客户端本地请求签名（HMAC/RSA/AES）密钥与拼接顺序，使后续线上深挖能合法签发变异载荷。

## 4. 代码级风险线索到 `RISK_AREAS` 的映射口径

REA 定位到高危代码实现时，在暴露面入账后用 `record_risk_coverage(outcome="needs_followup")` 挂牌：

| 代码逆向发现的特征 | 对应 `risk_area` | `reason` 必写要素 |
|---|---|---|
| `system`/`popen`/`execve`、`os/exec`、SQL 字符串拼接、模板/表达式动态求值 | `injection` | 可控参数名、拼接点函数符号、过滤缺失情况、REA `evidence_id` |
| 路由未挂载鉴权中间件、Filter 白名单路径可绕过、仅依赖前端/网关头（如 `X-User-Id`）判定身份，或存在默认/弱口令、硬编码账号密码/后门凭据 | `authn` | 认证绕过条件或默认凭据线索位置、REA `evidence_id` |
| 业务 handler 直接使用请求中的 `userId`/`tenantId`/`deviceId` 操作资源且无归属校验 | `access_control` | 受控对象标识参数、缺失校验位置、REA `evidence_id` |
| 硬编码 AES/DES/RSA/HMAC/JWT 密钥、固定 IV/盐、签名可本地复算或验签逻辑可跳过、弱 PRNG 生成重置码/票据 | `crypto_weakness` | 算法、密钥/签名函数位置与复算方法、REA `evidence_id` |
| `ObjectInputStream`、Fastjson/Jackson 多态、`yaml.load`、`pickle`、`gob`/自定义不受限反序列化 | `deserialization` | 反序列化器类型、可达入口参数、REA `evidence_id` |
| 文件路径拼接未做规范化（`..`）、任意配置/日志下载、固件升级包解压存在 ZipSlip | `path_traversal` / `file_upload` | 目标文件操作函数、参数来源、REA `evidence_id` |
| C/C++ handler 中 `strcpy`/`sprintf`/`memcpy`/`sscanf` 长度受请求控制、整数溢出分配后拷贝、格式化字符串 | `memory_corruption` | 危险拷贝点函数与偏移、输入来源字段、REA `evidence_id` |
| 服务端按请求参数发起可控 URL 请求（Webhook、镜像拉取、代理转发） | `ssrf` | HTTP 客户端调用点、协议/主机限制情况、REA `evidence_id` |

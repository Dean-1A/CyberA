---
name: dast-recon-artifact-reverse
description: "对随项目提供的容器/固件镜像、服务端与设备端原生二进制（ELF/PE/Mach-O）、Java/Spring 包（JAR/WAR）、APK/IPA/HAP、Electron/ASAR、WASM 和混淆 JS 做静态逆向：全量提取网络暴露面（HTTP 路由、gRPC/TCP/UDP 端口）、鉴权边界、硬编码密钥/签名逻辑与危险调用链，并批量登记到资产与风险覆盖台账。"
---

# REA：镜像、二进制与补充材料暴露面逆向

REA 的 CLI 和 stdio MCP 均在当前 Worker 容器内，Pi 已连接 MCP。直接可见的工具按当前 schema 调用；其他工具用 `tool_search` 搜索 `rea` 加具体问题关键词，加载后使用返回的工具名和参数。读取本技能不会改变 MCP 暴露状态。

材料只是静态线索底座，不代表目标服务已运行或默认暴露；所有逆向出的暴露面必须先以 `basis="static_material"` 登记进资产台账，再回到授权的线上目标完成存活探测、实测验证或有据排除。

## 标准拆解与入账链路

1. **全量盘点与嵌套镜像解包**：用 `~/.pi/agent/skills/dast-recon-artifact-reverse/scripts/inventory_materials.py` 扫描 `/home/user/materials/`，自动识别多镜像 OCI / `docker save` 镜像 tar、固件归档（squashfs/cpio）、JAR/WAR（含镜像 rootfs 内嵌应用包）、原生二进制、客户端包与网关配置，优先遍历应用目录并按层（含 `.wh.*` whiteout 覆盖关系）安全解包到当前任务临时目录，避免漏掉嵌套层中的守护进程或读到旧层已废弃配置。
2. **先对齐网关与部署边界，再深挖二进制**：先读镜像 `ExposedPorts`、`Entrypoint`/`Cmd` 及 Nginx/Envoy/Spring Gateway 等反代配置，明确「外部入口前缀 ↔ 内部服务端口/二进制」映射；随后使用 REA MCP 逐个提取二进制与包体中的路由表、监听端口、鉴权白名单与高危 Sink。方法细则见 [references/image-and-binary-surfaces.md](references/image-and-binary-surfaces.md)。
3. **确定性入账与风险挂牌**：将逆向整理出的暴露面 JSON 交给 `~/.pi/agent/skills/dast-recon-artifact-reverse/scripts/ingest_rea_surfaces.py` 生成标准批次：
   - 调用 `record_observations`（`basis="static_material"`，带 `material_ref`、`descriptor`、参数列表及 `exact`/`declared_template` 路由类型）全量入账，纳入项目覆盖分母；
   - 对 REA 识别出明确危险 Sink（命令执行、SQL 拼接、反序列化、栈/堆长度未检、硬编码密钥或可伪造签名、缺失鉴权中间件）的资产，按回执 `asset_id` 调用 `record_risk_coverage`（`outcome="needs_followup"`，`reason` 写明代码符号、风险机制与 REA `evidence_id`），驱动后续线上定向验证。

## 材料类型与 REA 工具选择

文件路径传当前容器可见的绝对路径（如 `/home/user/materials/app.apk` 或解包目录中的 `/tmp/.../rootfs/usr/bin/httpd`），无需转换为宿主机路径。

| 材料或问题 | 分析入口 |
|---|---|
| 容器镜像 tar、OCI 目录、固件 rootfs、FatJar/WAR | 先运行 `inventory_materials.py --extract-dir <tmp>` 解包并提取暴露端口、启动命令与网关配置，再对产出的二进制/包体调用下述 REA 工具 |
| 原生二进制（ELF/PE/Mach-O：Go/Rust/C/C++ 服务或守护进程） | `open_binary` 打开目标后，用 `binary_overview` 并通过 `tool_search` 加载延迟工具 `search_strings`、`search_procedures` 及交叉引用/调用图工具恢复 HTTP/gRPC/自定义协议入口、鉴权函数与危险 Sink；切换目标或结束时 `close_binary` |
| Spring/Java JAR、WAR 与字节码包 | 解压配置（`application*.yml`、`web.xml`）结合 JADX/REA 类与方法检索，恢复 Controller 路由、Filter/Interceptor 白名单、Actuator 与反序列化入口 |
| APK 的权限、导出组件、接口、签名和鉴权实现 | `inspect_android_package` 查看包与组件；`inspect_android_class`、`inspect_android_method` 定向读取相关类和方法（存在重载时按列表指定 `overload_index`） |
| Flutter 构建与 ABI 线索 | `identify_flutter_build` 提取构建事实；保留其覆盖限制，不据此声称已恢复全部 Dart 业务逻辑 |
| Electron/ASAR、解包后的混淆 JavaScript 应用 | `analyze_javascript_application` 恢复静态应用图；按 `source_paths` 缩小分析，用 `inspect_analysis_view` 查询保留结果 |
| 固件镜像（裸 flash、squashfs/UBI/cpio/ext 等，含厂商魔改 SquashFS） | `tool_search` 加载 `inspect_firmware_regions`（Binwalk 定位区域）与 `extract_firmware`（Unblob 提取到新的输出目录），再把提取出的 rootfs 交给 `inventory_materials.py` 与原生二进制入口 |
| APK 资源与清单（解码后的 `AndroidManifest.xml`、字符串表、网络安全配置） | `decode_android_resources`（Apktool） |
| WASM 模块 | `tool_search` 加载 `inspect_wasm_artifact`（WABT）读取导入导出与解码后的 WAT |
| 桌面应用目录、IPA/HAP 等打包材料 | `tool_search` 查对应格式的清单或分析工具；桌面目录可用 `inspect_desktop_application` 判断组件与后续入口 |

APK 和 JavaScript 的按路径分析工具可直接调用，无需先 `open_binary`。`binary_overview`、字符串和调用图工具共用同一 MCP 进程中的当前文档，新进程需重新 `open_binary`。

### 脚本与调用示例

```bash
# 1. 盘点 /home/user/materials 并将容器镜像/JAR 解包到任务临时目录
python3 ~/.pi/agent/skills/dast-recon-artifact-reverse/scripts/inventory_materials.py \
  --input /home/user/materials \
  --extract-dir ./rea_unpacked \
  --output ./material_inventory.json

# 2. 将逆向出的暴露面清单转为 record_observations(basis="static_material") 批次
python3 ~/.pi/agent/skills/dast-recon-artifact-reverse/scripts/ingest_rea_surfaces.py \
  --input ./rea_surfaces.json \
  --base-url https://app.example.com \
  --scope-host app.example.com \
  --output ./rea_batches.json

# 3. 拿到 record_observations 回执后，生成 record_risk_coverage(needs_followup) 批次
python3 ~/.pi/agent/skills/dast-recon-artifact-reverse/scripts/ingest_rea_surfaces.py \
  --input ./rea_surfaces.json \
  --base-url https://app.example.com \
  --scope-host app.example.com \
  --receipts ./obs_receipts.json \
  --output ./rea_risk_batches.json
```

需要将 REA 原始分析包留存为工件时，也可使用 CLI（如 `rea analyze-javascript-application <dir> --json > rea-evidence.json`）。

## 实用说明与证据纪律

- 完整 DAST Worker 镜像已预装并验证 Ghidra 12.1.4、JADX 1.5.3、Apktool 3.0.3、Binwalk 3.1、Unblob 26.6、WABT 1.0.42 以及 `file`/`readelf`/`strings`/`unsquashfs`/`cpio`/`7z` 等解包与静态分析工具。`open_binary` 省略 `provider_id` 自动选择可用后端，运行时可用 `rea doctor --json` 核对当前激活的 provider；`search_strings`、`search_procedures` 等延迟 MCP 工具按需通过 `tool_search` 加载。
- 按类、方法、字符串、源文件缩小查询；截断、解析失败、无符号剥离（stripped）和部分覆盖属于结论限制，如实记入 `limitations` 与风险缺口。
- `record_fact` 中区分静态代码观察（注明材料 SHA-256、包内路径、函数符号与 REA `evidence_id`）与线上实测结论；静态发现本身不构成已验证漏洞，静态入账（`basis="static_material"`）也不替代线上存活探测（必须先做线上 `live_probe` 观察后才能验证收口或调用 `record_exclusions` 排除）。

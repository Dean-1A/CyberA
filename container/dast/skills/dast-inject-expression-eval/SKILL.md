---
name: dast-inject-expression-eval
description: 验证规则、公式、筛选、校验、工作流和脚本接口中的表达式或代码注入，覆盖 SpEL、OGNL、Java EL、MVEL、QLExpress、Aviator、JEXL、Groovy 及 Python/Node 求值环境；区分普通数据、预期计算能力与越界执行。
---

# 表达式与脚本注入验证

## 职责与任务

判断用户输入是否被服务端表达式或脚本引擎求值、发生在哪个阶段（校验、编译还是运行），以及是否突破了功能与身份预期边界。规则引擎、动态公式、Bean 校验报错、工作流条件、自定义路由与脚本调试接口均需评估；模板渲染场景转交 [模板注入专项](../dast-inject-template-ssti/SKILL.md)。

## 引擎范围与典型触发面

| 引擎类别 | 常见入口与关注点 |
| --- | --- |
| **JVM 主流求值器** | **SpEL**（规则过滤、注解动态解析，区分 `StandardEvaluationContext` 与 `SimpleEvaluationContext`）、**OGNL**（Struts 动作与 **MyBatis** `${}`/动态绑定表达式）、**Java EL**（JSP/JSF 及 **Bean Validation / Hibernate Validator** 自定义校验消息插值）、**MVEL**，细则见 [Java 表达式上下文](references/java-evaluators.md) |
| **企业规则引擎** | **QLExpress**、**Aviator**、**Apache Commons JEXL**：常见于风控、营销规则、报表公式与低代码平台；重点核查是否开启安全沙箱、允许反射/类型导入或访问宿主 Bean |
| **Groovy** | 规则脚本与流水线接口：注意 `GroovyClassLoader.parseClass` 在**编译期**即会触发 `@ASTTest` / `@Grab` 等编译期注解扩展，切勿因接口名为「语法校验/预编译」而忽略；边界见 [Groovy 求值边界](references/groovy.md) |
| **非 JVM 运行时** | **Python**（`eval`/受限表达式求值/规则插件）、**Node.js**（`vm` 模块并非安全隔离边界，原型链可触达宿主上下文）、Lua/Ruby 规则脚本 |

## 调查原则与验证边界

- **区分求值与普通变量**：识别输入是完整表达式、模板片段、脚本源码，还是传入既有表达式的绑定变量；绑定变量中出现 `${...}` 不代表会被二次求值。
- **无害对照确认求值**：使用可预测且随输入变化的无害算术或字符串操作（如两组不同常量对比），配普通文本与语法错误对照，排除原样反射、前端计算与静态错误模板。算术结果相同不能唯一识别引擎，须结合报错特征、上下文对象与组件线索判断。
- **追踪异步与多阶段链路**：当保存、校验、编译、预览与任务调度分离时，关联同一对象 ID、版本、身份与执行日志，确认本次求值真实发生且非旧缓存结果。
- **预期能力 vs 越界影响**：对本来允许公式或脚本的功能，核实调用角色、租户隔离、暴露的宿主对象与沙箱约束；仅证明四则运算或管理员预期脚本能力不构成漏洞，须进一步验证越权读取宿主属性/跨租户标记、非预期对象调用或越过隔离边界。
- **盲测与带外关联**：无直接回显时，优先用受控业务状态差异或交错时延对照；需要带外确认时使用 `allocate_oob_token` 生成专属标记并以 `poll_oob_interactions` 核对回连，同时写明回连仅证明外发能力，不外推为命令执行。组件特定入口的适用条件参照 [组件暴露专项](../dast-surface-component-exposure/SKILL.md)。

## 产出与收口

按 [API 注入覆盖记录](../dast-surface-api-abuse/references/cyberagent.md#注入覆盖记录) 调用 `record_risk_coverage`（`risk_area="injection"`）登记输入位置、求值阶段、引擎证据、对照与未验证能力；若定位到可跨阶段复用的求值原语，通过 `record_primitive` 沉淀。

交付遵循 [发现质量门槛](../dast-ops-finding-gate/SKILL.md)：严格区分非预期求值、受限沙箱执行、越权宿主访问与实际代码执行，保留完整请求对与 `traffic_refs`。

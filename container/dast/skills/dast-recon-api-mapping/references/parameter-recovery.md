# 参数逆向方法论（静态候选 → 运行时多样本 → 合并）

**这是方法论，不是通用脚本**：路径用正则提取；参数用锚窗口扩展 + UI 绑定链 + 多样本差分 + 报错驱动推断。

## 传输形态速查

| 形态 | 参数位置 | 静态优先看 |
|---|---|---|
| REST JSON | body + query | 路径锚点旁的 `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql 模板、`$page: Int` |
| 传统表单 | urlencoded | `<form>`、`FormData` |
| 文件上传 | multipart | `FormData.append` |
| 路径参数 | `/user/:id` | 路由表 + `useParams` / `$route.params` |
| 加密/签名 | 包在 `sign`/`data` 里 | hook 加密函数入参 |

每个端点标注 `transport: query|json|form|graphql|encrypted`。

## 1. 锚窗口扩展——从路径找 payload 组装对象

```bash
# 以静态已知的路径为锚
grep -n '"/api/user/list"' js/*.js
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' js | head
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' js | head
grep -rhoaE '(get|post|put|delete|patch)\([^,]+,\s*\{' js | head
```

| 包装层 | 参数线索 |
|---|---|
| axios 实例 | `data` / `params` |
| 统一请求封装 | 拦截器注入的全局字段 |
| OpenAPI client | 生成的方法签名 |
| React Query / SWR | hook 的第二个参数 |
| Vue composable | composable 入参 |

类型残留：`yup`/`zod`/rules、`Form.Item name=`、内嵌 Swagger。

→ `param_candidates.json`：`{ path, fields[], source: "static-callsite", confidence }`

## 2. 包装层与传输形态 grep

```bash
grep -rhoaE '(axios|request)\.(get|post|put|delete|patch)\(' js | head
grep -rhoaE 'interceptors\.(request|response)' js | head
grep -rhoaE '(query|mutation)\s+\w+|gql`|graphql\(' js | head
grep -rhoaE '\$[a-zA-Z_]+\s*:\s*(Int|String|Boolean|\[)' js | head
grep -rhoaE 'FormData|\.append\(' js | head
grep -rhoaE 'path:\s*"/[^"]*:[^"]+"' js | head
grep -rhoaE 'useParams|route\.params|\$route\.params' js | head
```

## 3. 校验门——必填/格式/枚举

```bash
grep -rhoaE '(required|message|pattern|enum|validator)\s*:' js | head
grep -rhoaE 'yup\.|zod\.|async-validator|Form\.Item|a-form-item|el-form-item' js | head
grep -rhoaE 'rules\s*:\s*\[|name:\s*["\'][a-zA-Z_]+["\']' js | head
grep -rhoaE 'label.*value|options\s*:\s*\[' js | head
```

## 4. 绑定层——表单 → API

```
表单字段 → onFinish/handleSubmit → transform → API payload
```

```bash
grep -rhoaE 'onFinish|handleSubmit|getFieldsValue|validateFields' js | head
grep -rhoaE '(pick|omit|transform|dayjs|moment)\(' js | head
```

静态看不全时：DevTools → Network → 请求 → **Initiator** 调用栈，从 `fetch`/`send` 向上走到 payload 组装函数。

## 5. 加密参数

```bash
grep -rhoaE 'encrypt|decrypt|sign|CryptoJS|sm2|sm3|sm4|RSA|AES' js | head
```

**不从密文猜字段**——hook 加密函数**入参**，记录加密前的明文 payload，结论写入 config / `param_candidates.json`。

## 6. 参数触发矩阵（运行时多样本）

每个模块按操作类型各采一次，diff 请求体/query；stub 下出站 body/headers 依然真实，请求即事实来源：

| 操作 | 通常获得的参数 |
|---|---|
| 列表首屏 | 分页 + 默认筛选 |
| 点击搜索 | keyword、filter |
| 高级筛选 | 更多选填字段 |
| 新建/编辑 | 完整实体 |
| 批量/导出/排序 | `ids[]`、`exportType`、`sortField` |

产出 `param_samples.json`：`[{ "path", "method", "action": "search", "body", "query", "headers" }]`

## 7. 置信度规则

| 置信度 | 条件 |
|---|---|
| **高** | 静态调用点 + ≥2 次一致的运行时样本 |
| **中** | 仅静态，或仅 1 次运行时样本 |
| **低** | 由响应/报错推断，无二次验证 |
| **待触发** | 静态已知字段，但 UI/权限路径从未走到 |

## 8. 场景速查

| 场景 | 顺序 |
|---|---|
| REST 列表页 | 锚窗口 payload 对象 → 触发矩阵四次差分 → 校验规则 |
| 新建/编辑表单 | Form name → 提交链 → 运行时提交 + 故意留空看 400 |
| GraphQL | variables 声明 → 运行时逐操作记录 variables |
| 加密 body | hook 加密入参 → 加密前字段即真实参数 |

## 9. 报错驱动推断

授权范围内可发不完整请求读 400（`field 'x' is required`、枚举报错等）推断参数；注意 `data` 包装、`variables` 与加密前的 `bizData`。

## 10. 排障

| 症状 | 处理 |
|---|---|
| 静态字段运行时不出现 | 标「待触发」；补权限树 / 点高级筛选 / 逐项试联动选择 |
| 同路径不同 body 形态 | 正常——按 `action` 各记一条，不强并 schema |
| stub 响应是假的但要看参数 | 看出站请求 body/headers，不从 stub 响应推断 |
| 400 报嵌套字段 | 注意 `data`/`bizData`/`variables` 外层包装 |
| GraphQL 只见操作名 | 展开 `variables` JSON；静态找 `$var: Type` |

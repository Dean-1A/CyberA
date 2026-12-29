# 权限树还原（内容门深潜）

触发条件：伪造简单 `menus: [{ path, show: true }]` 无效、子模块仍不挂载（每路由只有 bootstrap/locale 级 API、`routes.txt` 远小于 bundle 体量）。

## 1. 定位权限模块

```bash
grep -l 'userRouteAuth' js/*.js
grep -l 'routeMap\|routeLink' js/*.js
grep -rhoaE 'getResultTree|role_permissions|permissions/all' js | head
```

记录：**权限 API 路径**、**响应字段名**、**消费 chunk 文件名**。

## 2. 提取 routeMap

```bash
python3 recon/extract_route_map.py recon/js recon/
# 产出 recon/route_map.json
```

`[!] no routeMap pattern found` 时放宽脚本内正则，或手工：

```bash
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head -20
```

## 3. 构建权限树 + stub

```bash
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

脚本逻辑：

1. 通过括号平衡扫描通用解析 `userRouteAuth={CODE:{url:...},...}`（不绑定特定产品键名，支持 webpack 别名如 `He=o.DASHBOARD` 与成员引用 `o.DASHBOARD`）
2. 用 `route_map.json` 解析别名 → 真实路径
3. 自动按最长公共前缀推断父子层级（如 `MODULE_SUB` → `MODULE`）并补齐顶层根与孤儿节点
4. 输出 `permissions_tree.json`、`permissions_all_stub.json`、`role_permissions_stub.json`、`userRouteAuth.json`、`perm_codes_all.txt`
5. 带 `--config` 时自动写回 `config.json` 的 `stubs`（`permissions/all` 与 `role_permissions`）并将提取出的路由去重合并进 `routes`

默认自动推断层级；仅在存在无前缀关联的特殊父子结构时，在任务目录脚本副本顶部补充 `DEFAULT_ROOTS`、`DEFAULT_PREFIX_PARENT`、`DEFAULT_EXTRA_PARENT`。

## 4. 校验 stub 一致性

```bash
wc -l recon/perm_codes_all.txt   # permissions 数应 ≈ userRouteAuth 条目数
python3 -c "import json; m=json.load(open('recon/route_map.json')); r=set(json.load(open('recon/config.json'))['routes']); print('missing', [v['link'] for v in m.values() if v['link'] not in r])"
```

stub 外层 `response_code` 匹配拦截器门；扁平 codes 与树对齐；`routes` 覆盖 route_map 的每个 link。

## 5. 重跑运行时并对比

```bash
node recon/runtime_harvest.js recon/config.json
```

| 伪造前 | 伪造成功后 |
|---|---|
| 每路由同样 3–5 个 bootstrap 调用 | 不同路由触发不同模块 API |
| 只有 `/api/locale/language` | 出现 `/api/web/...` 模块端点 |
| `routes.txt` 个位数路由 | 来自 route_map 的 80–110+ 条 |

## 6. 仍失败时

- coverage 模式：点侧边栏 + 页签；权限校验可能只在交互后请求
- stub 字段：用真实 API（curl + 真实会话）对照 stub 的嵌套结构
- 额外守卫：grep `hasPermission|checkRole|func.` 等按钮级检查，扩展 `role_permissions.permissions`
- 静态兜底：模块 API 路径仍在 `api_static.txt`，运行时只补 METHOD/body；参数留在 `param_candidates.json` + 已采样本

# DAST 技能 Eval 约定

技能与提示词的行为质量不靠文本断言替代；每个技能目录下的 `evals/cases.json` 描述代表性用例，既支持通过 CLI 做静态 Schema 与覆盖率门禁检查，也作为改动后手动回放对比新旧版本的基准用例集。

## 用例格式

每个技能目录的 `evals/cases.json` 必须使用顶层对象格式：

```json
{
  "skill": "<skill-dir-name>",
  "cases": [
    {
      "id": "kebab-case 稳定标识",
      "type": "routing | execution | negative",
      "input": "任务/消息描述（回放时的用户或 Decide 派工文本）",
      "expect": {
        "skill": "应触发的技能名；negative 用例为 null",
        "behavior": "预期行为一句话（execution 用例）",
        "forbidden": ["不应触发的技能或不应出现的行为"]
      },
      "judge": "人工判据：看什么产物/日志/终态判定通过"
    }
  ]
}
```

- `routing`：同一段输入应路由到哪个技能（重点覆盖相邻技能的竞争边界）
- `execution`：应触发并正确执行（判据是产物与终态，不是回复文本）
- `negative`：不该触发/不该报告的场景（防误报）

## 静态校验与覆盖检查（CLI）

在 `server/` 目录下可通过 `cyber-agent skill` 子命令执行静态结构与覆盖率政策校验（**仅检查 frontmatter、相对链接、`evals/cases.json` Schema 及用例数量下限，不能替代真实运行时的手动行为回放**）：

```bash
cd server
uv run cyber-agent skill list           # 列出 container/dast/skills/ 下全部技能及 refs/scripts/evals 计数
uv run cyber-agent skill lint --strict  # 严格校验 frontmatter、Markdown 相对链接、{baseDir} 路径与 eval Schema
uv run cyber-agent skill eval           # 校验各技能 evals/cases.json 是否满足 routing>=2、execution>=1、negative>=1
```

当前仓库全部 15 个标准化 DAST 技能已全部补齐 `evals/cases.json` 并满足上述覆盖策略（15/15 通过）。

## 手动行为回放协议

静态检查通过后，实质性的提示词或工作流改动仍需通过手动回放验证运行时质量：

1. 用相同输入分别跑改动前后的版本（提示词、description 或 SKILL.md 任一变更都算版本变化）
2. 判据优先级：靶服务日志 > 对象归属与终态 > 产物文件（`site_map.json`、Finding、Fact）> 回复文本
3. 记录：每个用例 pass/fail + 一句原因，存入当次变更说明；不追求自动化跑分，先积累对照记录

## 覆盖要求

新增或重构技能时至少补齐：2 个 `routing`（含一个相邻技能竞争用例）、1 个 `execution`、1 个 `negative`（即 `routing>=2`、`execution>=1`、`negative>=1`）。

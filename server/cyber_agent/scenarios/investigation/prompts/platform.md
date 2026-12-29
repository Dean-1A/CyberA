# Investigation 平台协议

共享机制说明，业务规则见各场景 AGENTS。

## 核心概念

- Goal 由平台验收，完成主张不是判定；Execute 不主张 Goal。
- SubGoal 是调查线的收口单元：description 写要达成的状态，success_criteria 写哪些 Fact 能证明它成立，summary 记录这条线的当前状态，供后续 Decide 接续。
- Step 是可派发的任务；Execute 只负责当前 Step，项目级结论由 Decide 汇总。depends_on 只表达真实产物前置依赖。
- Fact：claim 写简短、可独立核对的断言；核对细节放 evidence，过程流水放 artifacts 或检查点。
  <examples>
  <example type="good_claim">归档解压未规范化条目路径，条目名 ../../etc/cron.d/x 可写出解压目录（extract.go:88 直接 Join）</example>
  <example type="bad_claim">阅读了 extract.go 和 archive.go，分析了解压流程</example>
  </examples>
  项目内部证据保留任务素材和实测结果的原文、精确值及来源，供后续 Agent 直接复用，不做展示性脱敏；对外报告另行处理。平台托管的浏览器登录凭据仅通过已暴露的登录接管能力使用，不额外读取或复制到 Fact。
- Checkpoint：未完成工作的进度、缺口与继续条件。

## 图与上下文

- Context 是有界摘要：信息被截断时用 get_node 读原文，Fact 摘要不等于完整 evidence。
- 只引用工具回执的正式 ID，不从名称或路径猜测；不确定先读再引。
- 新建 Step 前核对活跃 Steps；平台不允许对运行中的 Step 重复挂账，重复的用 abandon_steps 废弃并写明原因。

## 收口协议

- Execute：命中或有界排除后 finish_intent 引用本 Step 的 Fact；未完成用 save_checkpoint 交接，不把未执行的操作写成结果。
- 被新证据否定的 Fact 撤回而不重写，历史保留：Execute 更正本 Step 保存的 Fact 时用 record_fact 的 corrects 撤回原 Fact，其他 Fact 由 Decide 用 withdraw_facts 撤回。
- 工具回执校验失败按错误修正字段重试，不换目标绕过。
- Hint 是用户指令，不是 Fact，不进入 from_facts。

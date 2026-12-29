import type { Run } from "../lib/types";
import { DetailFields, DetailSection, DetailValue } from "../shared/DetailFields";
import { runStatusClass, runStatusLabel, taskKindLabel } from "../domain/status";
import { formatTime } from "../shared/lib/time";
import { budgetReason, budgetTime, runTurns } from "./trajectory-turns";
import { retryLabel, continuationLabel } from "./run-recovery";

const state = (status: string) => (
  <span className={`ctx-chip ${runStatusClass(status)}`}>
    {runStatusLabel(status)}
  </span>
);

export default function RunDetails({ runs }: { runs: Run[] }) {
  return (
    <div className="metadata-scroll run-details">
      {runs.map((run) => (
        <section key={run.run_id}>
          <DetailSection title={taskKindLabel(run.task_kind)}>
            <DetailFields
              rows={[
                ["Run ID", <span className="mono">{run.run_id}</span>],
                ["状态", state(run.status)],
                ["任务范围", run.work_ref || "Project"],
                ["Worker", run.worker],
                ["模型", run.model || run.llm_model_id],
                ["模型配置 ID", run.llm_model_id],
                ["执行环境", run.environment_id],
                ["创建时间", formatTime(run.created_at)],
                ["结束时间", formatTime(run.finished_at)],
                ["轮数", runTurns(run) || "未记录"],
                ["时间预算", run.budget ? budgetTime(run.budget) : "未记录"],
                ["执行阶段", run.settlement ? "收口" : "正常执行"],
                ["交接原因", budgetReason(run.budget?.yield_reason) || "无"],
                ["父 Run", <DetailValue value={run.parent_run_ids || []} />],
                ["重试标记", retryLabel(run) || "非 retry Run"],
                ["恢复会话", continuationLabel(run) || "未标记续接"],
                ["失败原因", run.error_detail || "无"],
              ]}
            />
          </DetailSection>
          {run.model_switch && (
            <DetailSection title="额度故障切换">
              <DetailFields
                rows={[
                  ["原模型", run.model_switch.from_model],
                  ["替代模型", run.model_switch.to_model],
                  ["来源 Run", run.model_switch.from_run_id],
                  [
                    "切换原因",
                    run.model_switch.reason === "quota_exhausted"
                      ? "供应商额度耗尽"
                      : run.model_switch.reason,
                  ],
                  ["续跑方式", "恢复原会话"],
                ]}
              />
            </DetailSection>
          )}
          <DetailSection title="Token 用量">
            {run.usage ? (
              <DetailFields
                rows={[
                  ["输入", run.usage.input_tokens.toLocaleString()],
                  ["输出", run.usage.output_tokens.toLocaleString()],
                  ["缓存读取", run.usage.cache_read_tokens.toLocaleString()],
                  ["缓存写入", run.usage.cache_write_tokens?.toLocaleString()],
                  [
                    "缓存命中率",
                    run.usage.cache_hit_rate == null
                      ? undefined
                      : `${Math.round(run.usage.cache_hit_rate * 100)}%`,
                  ],
                ]}
              />
            ) : (
              <p className="detail-muted">尚未记录用量</p>
            )}
          </DetailSection>
          <DetailSection title={`执行尝试 · ${run.attempts?.length || 0}`}>
            {run.attempts?.length ? (
              run.attempts.map((attempt) => (
                <article className="attempt-card" key={attempt.attempt}>
                  <header>
                    <b>第 {attempt.attempt} 次</b>
                    {state(attempt.status)}
                  </header>
                  <DetailFields
                    rows={[
                      ["会话 ID", attempt.session_id],
                      ["执行实例", attempt.worker_replica],
                      ["环境 ID", attempt.environment_id],
                      ["开始时间", formatTime(attempt.started_at)],
                      ["结束时间", formatTime(attempt.finished_at)],
                      ["租约到期", formatTime(attempt.lease_expires_at)],
                      [
                        "轮数",
                        attempt.budget
                          ? `${attempt.budget.turns_completed} / ${attempt.budget.limits.max_turns ?? "不限制"}`
                          : "未记录",
                      ],
                      [
                        "时间预算",
                        attempt.budget ? budgetTime(attempt.budget) : "未记录",
                      ],
                      [
                        "交接原因",
                        budgetReason(attempt.budget?.yield_reason) || "无",
                      ],
                      ["错误码", attempt.error_code || "无"],
                      ["错误详情", attempt.error_detail || "无"],
                    ]}
                  />
                </article>
              ))
            ) : (
              <p className="detail-muted">尚未开始执行</p>
            )}
          </DetailSection>
          <DetailSection title="提交结果">
            {run.result ? (
              <>
                <DetailFields rows={[["提交工具", run.result.tool_name]]} />
                <DetailValue value={run.result.arguments} />
              </>
            ) : (
              <p className="detail-muted">尚未提交结果</p>
            )}
          </DetailSection>
        </section>
      ))}
    </div>
  );
}

import { DownOutlined, LinkOutlined } from "@ant-design/icons";
import type { Run } from "../lib/types";
import { runStatusClass, runStatusLabel, taskKindLabel } from "../domain/status";
import { formatTokenCount } from "../shared/lib/format";
import { formatDurationMs } from "../shared/lib/time";
import { budgetReason, budgetTime } from "./trajectory-turns";
import { retryNumber } from "./run-recovery";
import "./run-recovery.css";


export default function RunRecoverySummary({
  run,
  durationMs,
  usage,
  cacheRate,
}: {
  run: Run;
  durationMs?: number | null;
  usage: {
    input_tokens: number;
    cache_read_tokens: number;
    output_tokens: number;
  };
  cacheRate: number | null;
}) {
  const retry = retryNumber(run);
  const confirmed = run.resumed_from_session === true;
  const sessionId = run.attempts
    ?.filter((attempt) => attempt.session_id)
    .at(-1)?.session_id;
  const parents = run.parent_run_ids || [];
  const sourceRetry =
    parents.length === 1 ? retryNumber({ run_id: parents[0] }) : undefined;
  const shortSession =
    sessionId && sessionId.length > 18
      ? `${sessionId.slice(0, 8)}…${sessionId.slice(-4)}`
      : sessionId;
  const usedTokens =
    usage.input_tokens + usage.cache_read_tokens + usage.output_tokens;

  return (
    <section className="run-recovery-summary" aria-label="重试与会话信息">
      <div className="run-recovery-heading">
        <div className="run-recovery-title">
          <h4>{retry === undefined ? "继续执行" : `第 ${retry} 次重试`}</h4>
          <span>
            {taskKindLabel(run.task_kind)}
          </span>
        </div>
        <span className={`run-recovery-state ${runStatusClass(run.status)}`}>
          <i aria-hidden="true" />
          {runStatusLabel(run.status)}
        </span>
      </div>
      <div
        className={`run-recovery-connection ${confirmed ? "is-confirmed" : "is-unconfirmed"}`}
      >
        <LinkOutlined aria-hidden="true" />
        <div>
          <strong>{confirmed ? "原会话已续接" : "尚未确认会话续接"}</strong>
          <span>
            {sourceRetry === undefined
              ? confirmed
                ? "保留已有上下文"
                : "以执行端确认结果为准"
              : `${confirmed ? "接续自" : "请求接续自"}第 ${sourceRetry} 次重试`}
          </span>
        </div>
      </div>
      <div className="run-recovery-execution">
        <span>{run.model || run.worker || "模型未记录"}</span>
        <div>
          {run.budget && <span>{run.budget.turns_completed} 轮</span>}
          {run.budget ? (
            <span>{budgetTime(run.budget)}</span>
          ) : (
            durationMs != null && <span>{formatDurationMs(durationMs)}</span>
          )}
        </div>
      </div>
      {run.budget?.yield_reason && (
        <p className="run-recovery-note">
          {budgetReason(run.budget.yield_reason) || run.budget.yield_reason}
        </p>
      )}
      <details className="run-recovery-identifiers">
        <summary>
          <span>会话标识</span>
          <code>{shortSession || "尚未记录"}</code>
          <DownOutlined aria-hidden="true" />
        </summary>
        <dl>
          <dt>当前 Run</dt>
          <dd>{run.run_id}</dd>
          <dt>来源 Run</dt>
          <dd>
            {parents.length
              ? parents.map((parent) => <span key={parent}>{parent}</span>)
              : "未记录"}
          </dd>
          <dt>会话 ID</dt>
          <dd>{sessionId || "尚未记录"}</dd>
        </dl>
        {usedTokens > 0 && (
          <div className="run-recovery-usage" aria-label="累计用量">
            <span>输入 {formatTokenCount(usage.input_tokens)}</span>
            <span>缓存读取 {formatTokenCount(usage.cache_read_tokens)}</span>
            <span>输出 {formatTokenCount(usage.output_tokens)}</span>
            {cacheRate != null && (
              <span>缓存命中 {Math.round(cacheRate * 100)}%</span>
            )}
          </div>
        )}
      </details>
    </section>
  );
}

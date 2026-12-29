import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useQueries, useQueryClient } from "@tanstack/react-query";
import { Collapse, Empty } from "antd";
import type { Run, RunEvent } from "../lib/types";
import { api, projectPath } from "../lib/api";
import {
  eventBody,
  eventCursor,
  mergeRunEvents,
  pairToolEvents,
  statusEventView,
  toolDescription,
} from "../domain/logic";
import { runStatusClass, runStatusLabel, taskKindLabel } from "../domain/status";
import { formatTokenCount } from "../shared/lib/format";
import { formatDurationMs, formatTime, spanDurationMs } from "../shared/lib/time";
import { FollowScroll, QueryState } from "../shared/components";
import RunDetails from "./RunDetails";
import { retryNumber } from "./run-recovery";
import RunRecoverySummary from "./RunRecoverySummary";
import {
  budgetReason,
  budgetTime,
  groupTurns,
  runTurns,
} from "./trajectory-turns";

export const phaseTitle = (event: RunEvent) => {
  const body = eventBody(event.content);
  const record =
    body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  const phase = String(record.phase || "");
  const state = String(record.state || "");
  if (phase === "human_login")
    return state === "waiting"
      ? "等待人工登录 · 此 Agent 已暂停"
      : state === "resumed"
        ? "人工已交还 · 继续验证登录"
        : "人工登录等待已结束";
  if (phase === "agent_budget")
    return budgetReason(String(record.yield_reason || "")) || "执行预算";
  if (phase === "agent_control") {
    const kind = String(record.kind || "");
    if (kind === "steer")
      return record.state === "applied"
        ? "纠偏已应用"
        : record.state === "queued"
          ? "纠偏已排队"
          : "纠偏已送达";
    if (kind === "stop") return "规划器停止此方向";
    if (kind === "checkpoint") return "交回规划器检查";
    return "规划器控制";
  }
  if (phase === "compaction")
    return state === "started"
      ? "Context compact 开始"
      : "Context compact 完成";
  if (phase === "pi_auto_retry")
    return state === "started" ? "自动重试" : "自动重试结束";
  return "Phase change";
};

const eventTitle = (event: RunEvent) => {
  const status = statusEventView(event);
  if (status) return status.title;
  if (event.kind === "session_resumed") return "已恢复原会话";
  if (event.kind === "think") return "Reasoning";
  if (event.kind === "tool_use") return event.tool_name || "Tool call";
  if (event.kind === "tool_result")
    return `${event.tool_name || "Tool"} result`;
  if (event.kind === "phase") return phaseTitle(event);
  if (event.kind === "agent_status") return "Agent status";
  return event.kind.replaceAll("_", " ");
};

const eventMarker = (event: RunEvent) => {
  const status = statusEventView(event);
  if (status) return status.marker;
  if (event.kind === "session_resumed") return "↩";
  if (event.kind === "think") return "R";
  if (event.kind === "tool_use") return "T";
  if (event.kind === "tool_result") return "O";
  if (event.kind === "phase") {
    const body = eventBody(event.content);
    const phase =
      body && typeof body === "object"
        ? String((body as Record<string, unknown>).phase || "")
        : "";
    return phase === "compaction" ? "C" : phase === "agent_control" ? "↪" : "P";
  }
  if (event.kind === "agent_status") return "A";
  if (
    /retry|capacity/i.test(event.content) &&
    ["error", "phase"].includes(event.kind)
  )
    return "↻";
  return "!";
};

const eventDotClass = (event: RunEvent) => {
  const status = statusEventView(event);
  if (status) return status.dot;
  if (event.kind === "session_resumed") return "dot-resume";
  if (event.kind === "think") return "dot-think";
  if (event.kind === "tool_use") return "dot-tool";
  if (event.kind === "tool_result") return "dot-result";
  if (event.kind === "warning") return "dot-warning";
  if (event.kind === "phase") {
    const body = eventBody(event.content);
    const phase =
      body && typeof body === "object"
        ? String((body as Record<string, unknown>).phase || "")
        : "";
    if (phase === "compaction" || phase === "agent_control" || phase === "human_login")
      return "dot-resume";
  }
  if (
    /retry|capacity/i.test(event.content) &&
    ["error", "phase"].includes(event.kind)
  )
    return "dot-retry";
  return "dot-error";
};

const eventContent = (event: RunEvent) => {
  const body = eventBody(event.content);
  return typeof body === "string" ? body : JSON.stringify(body, null, 2);
};

function ToolPayload({ event }: { event: RunEvent }) {
  const [open, setOpen] = useState(false);
  return (
    <details
      className="context-tool"
      onToggle={(e) => setOpen(e.currentTarget.open)}
    >
      <summary>Input / output</summary>
      {open && (
        <div>
          <pre>{eventContent(event)}</pre>
          {event.result ? (
            <pre className="context-tool-result">
              {eventContent(event.result)}
            </pre>
          ) : (
            <p className="context-tool-pending">尚未记录工具输出</p>
          )}
        </div>
      )}
    </details>
  );
}

function ControlPayload({ record }: { record: Record<string, unknown> }) {
  const prompt = typeof record.prompt === "string" ? record.prompt : undefined;
  const message =
    typeof record.message === "string" ? record.message : undefined;
  return (
    <>
      {prompt ? (
        <>
          <p className="context-command">实际注入提示词</p>
          <pre>{prompt}</pre>
        </>
      ) : message ? (
        <>
          <p className="context-command">
            {record.kind === "steer" ? "纠偏消息" : "控制原因"}
          </p>
          <pre>{message}</pre>
          {record.kind === "steer" && (
            <p className="context-tool-pending">实际注入提示词未记录</p>
          )}
        </>
      ) : (
        <p className="context-tool-pending">
          此事件未记录{record.kind === "steer" ? "纠偏提示词" : "控制原因"}
        </p>
      )}
      <details className="context-tool">
        <summary>控制详情</summary>
        <div>
          <pre>{JSON.stringify(record, null, 2)}</pre>
        </div>
      </details>
    </>
  );
}

function Steps({
  events,
  depth = 0,
  parent,
}: {
  events: RunEvent[];
  depth?: number;
  parent?: string;
}) {
  const childrenByCall = useMemo(() => {
    const groups = new Map<string, RunEvent[]>();
    for (const event of events) {
      if (event.parent_id) {
        const group = groups.get(event.parent_id) || [];
        group.push(event);
        groups.set(event.parent_id, group);
      }
    }
    return groups;
  }, [events]);
  const main = events.filter((event) => !event.parent_id);
  const calls = new Set(
    events
      .filter((e) => e.kind === "tool_use" && e.call_id)
      .map((e) => e.call_id),
  );
  const orphaned = events.filter(
    (event) => event.parent_id && !calls.has(event.parent_id),
  );
  const rows = (
    parent ? childrenByCall.get(parent) || [] : [...main, ...orphaned]
  ).sort((a, b) => a.recorded_at.localeCompare(b.recorded_at) || a.seq - b.seq);
  return (
    <ol className="context-steps">
      {rows.map((event, index) => {
        const retry =
          event.kind === "session_resumed" ||
          (/retry|capacity/i.test(event.content) &&
            ["error", "phase"].includes(event.kind));
        const status = statusEventView(event);
        const failed =
          event.is_error ||
          event.result?.is_error ||
          event.kind === "error" ||
          status?.dot === "dot-error";
        const children = event.call_id
          ? childrenByCall.get(event.call_id) || []
          : [];
        const isTool = event.kind === "tool_use";
        const body = event.kind === "phase" ? eventBody(event.content) : null;
        const control =
          body &&
          typeof body === "object" &&
          (body as Record<string, unknown>).phase === "agent_control"
            ? (body as Record<string, unknown>)
            : null;
        return (
          <li
            key={event.id ?? `${event.recorded_at}:${event.seq}:${index}`}
            className={`context-step ${event.kind === "think" ? "is-reason" : ""} ${
              isTool ? "is-tool" : ""
            } ${retry ? "is-backoff" : ""} ${event.kind === "session_resumed" ? "is-resume" : ""}`}
          >
            <span
              className={`context-step-dot ${eventDotClass(event)} ${failed ? "dot-error" : ""}`}
            >
              {eventMarker(event)}
            </span>
            <div className="context-step-body">
              <div className="context-step-head">
                <strong>{eventTitle(event)}</strong>
                <time>{formatTime(event.recorded_at)}</time>
              </div>
              {isTool ? (
                <>
                  <p className="context-command">{toolDescription(event)}</p>
                  <ToolPayload event={event} />
                </>
              ) : control ? (
                <ControlPayload record={control} />
              ) : (
                <pre>{event.content}</pre>
              )}
              {children.length > 0 && depth < 5 && (
                <details className="context-tool">
                  <summary>Delegated agent</summary>
                  <div className="context-delegated">
                    <Steps
                      events={events}
                      parent={event.call_id}
                      depth={depth + 1}
                    />
                  </div>
                </details>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

/** Present paired Agent events without requiring persisted Run metadata. */
export function AgentTrajectory({
  events,
  revision,
  defaultOpen = true,
  loading = false,
  fetching = false,
  emptyDescription = "尚未记录执行事件",
  renderTurnLabel,
  statusLabel,
}: {
  events: RunEvent[];
  revision: string | number;
  defaultOpen?: boolean;
  loading?: boolean;
  fetching?: boolean;
  emptyDescription?: string;
  statusLabel?: string;
  renderTurnLabel?: (group: ReturnType<typeof groupTurns>[number]) => ReactNode;
}) {
  const turns = groupTurns(events);
  return (
    <details className="context-trajectory" open={defaultOpen}>
      <summary>
        <span>Agent trajectory</span>
        <span className="context-trajectory-summary">
          {statusLabel ?? (fetching ? "加载中…" : "已加载")}
        </span>
      </summary>
      <FollowScroll revision={revision}>
        {events.length ? (
          <>
            {turns.map((group) =>
              group.turn == null ? (
                <Steps key={group.key} events={group.events} />
              ) : (
                <details className="context-tool" open key={group.key}>
                  <summary>
                    {renderTurnLabel ? renderTurnLabel(group) : `第 ${group.turn} 轮`}
                  </summary>
                  <Steps events={group.events} />
                </details>
              ),
            )}
          </>
        ) : (
          !loading && (
            <Empty description={emptyDescription} image={Empty.PRESENTED_IMAGE_SIMPLE} />
          )
        )}
      </FollowScroll>
    </details>
  );
}

export function SessionTrajectory({
  projectId,
  runs,
  defaultOpen = true,
}: {
  projectId: string;
  runs: Run[];
  defaultOpen?: boolean;
}) {
  const cache = useQueryClient();
  const queries = useQueries({
    queries: runs.map((run) => {
      const key = ["events", projectId, run.run_id];
      return {
        queryKey: key,
        queryFn: async ({ signal }: { signal: AbortSignal }) => {
          const previous =
            cache.getQueryData<{ events: RunEvent[] }>(key)?.events || [];
          const since = eventCursor(previous.at(-1));
          const next = await api<{ events: RunEvent[] }>(
            projectPath(
              projectId,
              `runs/${encodeURIComponent(run.run_id)}/events?since=${since}&limit=${previous.length ? 2000 : 200}`,
            ),
            { signal },
          );
          return {
            events: mergeRunEvents(previous, next.events),
            hasMore: eventCursor(next.events.at(-1)) > since,
            expectedCount: run.event_count,
          };
        },
        staleTime: Infinity,
        refetchInterval: [
          "succeeded",
          "failed",
          "cancelled",
          "yielded",
        ].includes(run.status)
          ? false
          : 3000,
      };
    }),
  });
  useEffect(() => {
    queries.forEach((query, index) => {
      const data = query.data;
      if (
        data &&
        !query.isFetching &&
        !query.isError &&
        data.events.length < runs[index].event_count &&
        (data.hasMore || data.expectedCount !== runs[index].event_count)
      )
        void query.refetch();
    });
  }, [
    runs
      .map((run) => `${run.run_id}:${run.status}:${run.event_count}`)
      .join("|"),
    queries
      .map(
        (query) =>
          `${query.dataUpdatedAt}:${query.isFetching}:${query.isError}`,
      )
      .join("|"),
  ]);
  const rows = useMemo(
    () =>
      queries
        .flatMap((query, index) =>
          pairToolEvents(query.data?.events || []).map((event) => ({
            ...event,
            run_id: runs[index].run_id,
          })),
        )
        .sort(
          (a, b) => a.recorded_at.localeCompare(b.recorded_at) || a.seq - b.seq,
        ),
    [queries.map((query) => query.dataUpdatedAt).join("|")],
  );
  const last = runs.at(-1)!;
  const current =
    runs.find(
      (run) =>
        !["succeeded", "failed", "cancelled", "yielded"].includes(run.status),
    ) || last;
  const status = current.status;
  const task = taskKindLabel(runs[0].task_kind.replace(/_conclude$/, ""));
  const hasRecovery = retryNumber(current) !== undefined || current.resumed_from_session === true;
  const usage = runs.reduce(
    (value, run) => ({
      input_tokens: value.input_tokens + (run.usage?.input_tokens || 0),
      cache_read_tokens:
        value.cache_read_tokens + (run.usage?.cache_read_tokens || 0),
      output_tokens: value.output_tokens + (run.usage?.output_tokens || 0),
    }),
    { input_tokens: 0, cache_read_tokens: 0, output_tokens: 0 },
  );
  const usedTokens = usage.input_tokens + usage.cache_read_tokens;
  const cacheRate =
    usedTokens > 0 && runs.some((run) => run.usage?.cache_hit_rate != null)
      ? Math.max(
          ...runs.map((run) => {
            const inSum =
              (run.usage?.input_tokens || 0) +
              (run.usage?.cache_read_tokens || 0);
            return inSum > 0 ? (run.usage?.cache_read_tokens || 0) / inSum : 0;
          }),
        )
      : null;
  const durationMs =
    spanDurationMs(rows[0]?.recorded_at, rows.at(-1)?.recorded_at) ??
    spanDurationMs(
      runs[0].attempts?.[0]?.started_at,
      runs.at(-1)?.attempts?.at(-1)?.finished_at,
    );
  const error = queries.find((query) => query.error)?.error;
  return (
    <article className={`context-run ${runStatusClass(status)}`}>
      {hasRecovery ? (
        <RunRecoverySummary run={current} durationMs={durationMs} usage={usage} cacheRate={cacheRate} />
      ) : (
      <header className="context-run-head">
        <div className="min-w-0">
          <div className="context-run-badges">
            <span className="ctx-chip is-kind">{task}</span>
            <span className={`ctx-chip ${runStatusClass(status)}`}>
              {runStatusLabel(status)}
            </span>

          </div>
          <p className="context-model">
            <span>{last.model || last.worker || "worker"}</span>
            {!last.model && (
              <span className="context-model-missing"> · 历史模型未记录</span>
            )}
            {usedTokens > 0 ? (
              <span className="context-usage">
                <span className="context-usage-tokens">
                  {"in "}
                  <b>{formatTokenCount(usage.input_tokens)}</b>
                  {" · cache "}
                  <b>{formatTokenCount(usage.cache_read_tokens)}</b>
                  {" · out "}
                  <b>{formatTokenCount(usage.output_tokens)}</b>
                </span>
                {cacheRate != null && (
                  <span
                    className={`context-cache-rate ${cacheRate >= 0.5 ? "is-high" : "is-low"}`}
                  >
                    cache <b>{Math.round(cacheRate * 100)}%</b>
                  </span>
                )}
              </span>
            ) : (
              <span className="context-model-missing">
                {" "}
                · usage not recorded
              </span>
            )}
          </p>
        </div>
        <div className="context-run-meta">
          {runTurns(current) && <span>{runTurns(current)}</span>}
          {current.budget ? (
            <span>{budgetTime(current.budget)}</span>
          ) : (
            durationMs != null && <span>{formatDurationMs(durationMs)}</span>
          )}
          {current.budget?.yield_reason && (
            <span>{budgetReason(current.budget.yield_reason)}</span>
          )}
        </div>
      </header>
      )}
      <QueryState
        loading={queries.some((query) => query.isPending)}
        error={error}
      />
      {(queries.some((query) => query.data) || !error) && (
        <AgentTrajectory
          events={rows}
          defaultOpen={defaultOpen}
          revision={queries.map((query) => query.dataUpdatedAt).join(":")}
          loading={queries.some((query) => query.isPending)}
          fetching={queries.some((query) => query.isFetching)}
          renderTurnLabel={(group) => (
            <>
              第 {group.turn} 轮 ·{" "}
              {runs.find((run) => run.run_id === group.runId)?.task_kind.replaceAll("_", " ")}{" "}
              · 第 {group.attempt ?? 1} 次执行
            </>
          )}
        />
      )}
      <Collapse
        size="small"
        className="metadata context-metadata"
        ghost
        items={[
          {
            key: "metadata",
            label: "Run metadata",
            children: <RunDetails runs={runs} />,
          },
        ]}
      />
    </article>
  );
}
export function Trajectory({
  projectId,
  run,
}: {
  projectId: string;
  run: Run;
}) {
  return <SessionTrajectory projectId={projectId} runs={[run]} />;
}

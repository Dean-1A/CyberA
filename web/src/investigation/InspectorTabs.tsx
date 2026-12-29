import { useMemo, type MutableRefObject } from "react";
import { BulbOutlined } from "@ant-design/icons";
import type { GraphApi } from "../graph/Graph";
import { projectPath } from "../lib/api";
import { runFact, runOutputs } from "../domain/logic";
import { runStatusClass, runStatusLabel, taskKindLabel } from "../domain/status";
import { formatTime } from "../shared/lib/time";
import type { Detail, GraphData, Run, Selection } from "../lib/types";
import { QueryState } from "../shared/components";
import { ActionForm } from "../shared/Actions";
import { retryNumber } from "../runs/run-recovery";
import { isPlanningRun, planningNodeId } from "./fgs-presentation";
import RunProgress from "./RunProgress";

/** The Hints tab of the investigation inspector. */
export function HintsTab({
  data,
  actionsDisabled,
}: {
  data: Detail;
  actionsDisabled: boolean;
}) {
  const path = (s: string) => projectPath(data.project.id, s);
  return (
    <section className="quiet-section">
      <div className="quiet-section-head">
        <span className="overline">Hint</span>
        <ActionForm
          label="+ Hint"
          disabled={actionsDisabled}
          icon={<BulbOutlined />}
          buttonClassName="frosted-brand"
          title="添加 Hint"
          path={path("hints")}
          fields={[
            {
              name: "content",
              label: "内容",
              multiline: true,
              required: true,
            },
          ]}
          body={(v) => ({ ...v, creator: "user" })}
        />
      </div>
      {data.hints?.length ? (
        <div className="hint-list">
          {data.hints.map((h) => (
            <article className="hint-card" key={h.id}>
              <header className="hint-card-head">
                <span className="hint-identity">
                  <BulbOutlined aria-hidden="true" />
                  <span className="mono">{h.id}</span>
                </span>
                <span className="hint-source">{h.creator}</span>
              </header>
              <p>{h.content}</p>
            </article>
          ))}
        </div>
      ) : (
        <p className="context-hint-text">暂无 Hint</p>
      )}
    </section>
  );
}

/** The Log tab: run progress and every run, each locating its node on the graph. */
export function RunLogTab({
  data,
  runs,
  runError,
  graph,
  focusedRun,
  setFocusedRun,
  setScope,
  select,
  productsActive,
  graphApi,
  openInput,
}: {
  data: Detail;
  runs: Run[];
  runError: Error | null;
  graph: GraphData;
  focusedRun: string | undefined;
  setFocusedRun: (runId: string) => void;
  setScope: (scope: "work" | "all") => void;
  select: (v?: Selection) => void;
  productsActive: boolean;
  graphApi: MutableRefObject<GraphApi | undefined>;
  /** Opens the input this Run was started with. */
  openInput: (runId: string) => void;
}) {
  const intentById = useMemo(
    () => new Map((data.intents || []).map((i) => [i.id, i])),
    [data.intents],
  );
  return (
    <section className="quiet-section">
      <RunProgress runs={runs} />
      <div className="quiet-section-head">
        <span className="overline">Runs</span>
      </div>
      <QueryState error={runError} />
      {runs.map((run) => {
        const intent = run.work_ref
          ? intentById.get(run.work_ref)
          : undefined;
        const producedFact = runFact(run, intent, data.facts || []);
        const retry = retryNumber(run);
        const resumed = run.resumed_from_session === true;
        return (
          <div className="run-log-row" key={run.run_id}>
          <button
            className={`run-log-item ${runStatusClass(run.status)} ${focusedRun === run.run_id ? "is-focused" : ""}`}
            aria-pressed={focusedRun === run.run_id}
            onClick={() => {
              const stepId = "intent:" + run.work_ref;
              const nodeId = isPlanningRun(run)
                ? planningNodeId(run)
                : graph.nodes.some((node) => node.id === stepId)
                  ? stepId
                  : producedFact?.id || "run:" + run.run_id;
              const target: Selection = { type: "node", id: nodeId };
              setFocusedRun(run.run_id);
              setScope("all");
              select(target);
              if (!productsActive && graph.nodes.some((node) => node.id === nodeId))
                graphApi.current?.focus(target);
            }}
          >
            <span className="run-log-body">
              <span className="run-log-badges">
                <span className="ctx-chip is-kind">
                  {taskKindLabel(run.task_kind)}
                </span>
                <span
                  className={`ctx-chip ${runStatusClass(run.status)}`}
                >
                  {runStatusLabel(run.status)}
                </span>
                {run.work_ref && (
                  <span className="mono run-log-ref">
                    {run.work_ref}
                  </span>
                )}
              </span>
              {(retry !== undefined || resumed) && (
                <span
                  className="run-log-recovery"
                  title={resumed
                    ? "已复用原会话继续执行，执行结果以运行状态为准"
                    : "重试已创建，尚未确认恢复原会话"}
                >
                  {retry !== undefined && <span>第 {retry} 次重试</span>}
                  <span>{resumed ? "原会话已续接" : "待确认续接"}</span>
                </span>
              )}
              {runOutputs(run, data).map((output, index) => (
                <span
                  className={`run-log-quote is-${output.kind}`}
                  key={index}
                >
                  {output.kind !== "error" && (
                    <span className={`fact-id-badge is-${output.kind}`}>
                      {output.id || "Intent"}
                    </span>
                  )}
                  <span className="run-log-text">{output.text}</span>
                  {output.evidence && (
                    <span className="run-log-evidence">
                      <span className="section-label">Evidence</span>
                      {output.evidence}
                    </span>
                  )}
                </span>
              ))}
            </span>
            <small>
              {run.event_count} events · {formatTime(run.created_at)}
            </small>
          </button>
          <button
            type="button"
            className="run-log-input"
            aria-label={`查看 ${[taskKindLabel(run.task_kind), run.work_ref].filter(Boolean).join(" ")} 的模型输入`}
            onClick={() => openInput(run.run_id)}
          >
            模型输入
          </button>
          </div>
        );
      })}
    </section>
  );
}

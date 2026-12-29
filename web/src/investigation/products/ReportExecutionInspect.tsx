import { useMemo } from "react";
import { Alert } from "antd";
import { pairToolEvents } from "../../domain/logic";
import { AgentTrajectory } from "../../runs/Trajectory";
import { isReportBusy, reportStages, type ReportExecution } from "./report-state";

export function ReportExecutionInspect({ execution }: { execution: ReportExecution | null }) {
  const phase = execution?.phase ?? "idle";
  const busy = isReportBusy(phase);
  const events = useMemo(
    () => pairToolEvents(execution?.events ?? []),
    [execution?.events],
  );
  const statusClass = busy ? "is-busy" : phase === "error" ? "is-bad" : phase === "done" ? "is-ok" : "is-idle";
  return <section className="report-execution context-inspector" aria-label="报告实时执行">
    <article className={`context-run ${statusClass}`}>
      <header className="context-run-head">
        <div className="min-w-0">
          <div className="context-run-badges">
            <span className="ctx-chip is-kind">报告生成</span>
            <span className={`ctx-chip ${statusClass}`} role="status">{reportStages[phase]}</span>
          </div>
          {execution?.modelId && <p className="context-model" title={execution.modelId}>{execution.modelName || execution.modelId}</p>}
        </div>
        {execution && <div className="context-run-meta">
          {execution.turn != null && <span>第 {execution.turn} 轮</span>}
          <span>{Math.floor(execution.elapsed / 60)}分 {execution.elapsed % 60}秒</span>
        </div>}
      </header>
      {execution?.error && <Alert type="error" message={execution.error} showIcon />}
      {execution?.eventsError && <Alert type="warning" message={execution.eventsError} showIcon />}
      <AgentTrajectory
        events={events}
        revision={execution?.events.length ?? 0}
        statusLabel={busy ? (execution?.activeTool ? `正在调用 ${execution.activeTool}` : reportStages[phase]) : reportStages[phase]}
        emptyDescription={busy ? "等待模型返回思考或工具调用…" : "暂无本次执行事件"}
      />
    </article>
  </section>;
}

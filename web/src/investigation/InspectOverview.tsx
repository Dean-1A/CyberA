import { useMemo } from "react";
import { Button } from "antd";
import { EditOutlined } from "@ant-design/icons";
import { projectPath } from "../lib/api";
import { isProjectTerminal } from "../domain/logic";
import { compact } from "../shared/lib/format";
import type { Detail, Goal, GraphData, Run, Selection } from "../lib/types";
import { ActionForm } from "../shared/Actions";
import {
  noProgress,
  planningLabel,
  progressHead,
  subgoalLabels,
  subgoalNodeId,
  subgoalProgressById,
} from "./fgs-presentation";

/** Inspect with nothing selected: goals, investigation lines and open Steps. */
export default function InspectOverview({
  data,
  graph,
  progressById,
  select,
  actionsDisabled,
  refresh,
  completionRunFor,
  showCompletionRun,
}: {
  data: Detail;
  graph: GraphData;
  progressById: ReturnType<typeof subgoalProgressById>;
  select: (v?: Selection) => void;
  actionsDisabled: boolean;
  refresh: () => void;
  completionRunFor: (g: Goal) => Run | undefined;
  showCompletionRun: (run: Run) => void;
}) {
  const path = (s: string) => projectPath(data.project.id, s);
  // The empty inspector lists lines (open first) instead of every open Step.
  const lineSubgoals = useMemo(() => {
    return (data.subgoals || [])
        .filter((sg) => sg.goal_id === data.active_goal_id)
        .map((sg) => ({
          sg,
          progress: progressById.get(sg.id) ?? noProgress,
        }))
        .sort(
          (a, b) =>
            Number(b.sg.status === "open") - Number(a.sg.status === "open") ||
            b.progress.active - a.progress.active ||
            a.sg.id.localeCompare(b.sg.id),
        );
  }, [data, progressById]);
  const looseOpenSteps = (data.intents || []).filter(
    (step) =>
      !step.concluded_at &&
      !(lineSubgoals.length && step.sub_goal_id),
  );
  const goals = (
    <section className="quiet-section">
      <div className="quiet-section-head">
        <span className="overline">Goals</span>
      </div>
      {data.goals?.map((g) => {
        const completingRun = completionRunFor(g);
        return (
          <div className="quiet-row" key={g.id}>
            <div className="quiet-row-meta">
              <span className="mono">{g.id}</span>
              <span
                className={`goal-status ${
                  g.status === "active"
                    ? "is-live"
                    : g.status === "achieved"
                      ? "is-done"
                      : "is-idle"
                }`}
              >
                {g.status}
              </span>
              <div className="goal-actions">
                {g.status === "active" && (
                  <ActionForm
                    label="编辑"
                    disabled={actionsDisabled}
                    icon={<EditOutlined />}
                    title="编辑目标"
                    path={path(`goals/${g.id}`)}
                    method="PATCH"
                    fields={[
                      {
                        name: "description",
                        label: "目标",
                        value: g.description,
                        multiline: true,
                        required: true,
                      },
                    ]}
                    onSuccess={refresh}
                  />
                )}
                {g.status === "achieved" && completingRun && (
                  <Button
                    type="link"
                    size="small"
                    onClick={() => showCompletionRun(completingRun)}
                  >
                    查看完成 {planningLabel(completingRun)}
                  </Button>
                )}
              </div>
            </div>
            <p>{g.description}</p>
          </div>
        );
      })}
    </section>
  );
  return (
    <>
      {goals}
      {!!lineSubgoals.length && (
        <section className="quiet-section">
          <div className="quiet-section-head">
            <span className="overline">调查线</span>
          </div>
          {lineSubgoals.map(({ sg, progress }) => (
            <button
              className="intent-row"
              key={sg.id}
              onClick={() =>
                select({ type: "node", id: subgoalNodeId(sg.id) })
              }
            >
              <span className="mono intent-row-id">{sg.id}</span>
              <span className="intent-row-text">
                {compact(sg.description, 30)}
              </span>
              <span
                className={`intent-status line-step-state subgoal-status is-${sg.status}`}
              >
                {sg.status === "open"
                  ? `${subgoalLabels[sg.status]} · ${progressHead(progress)}`
                  : subgoalLabels[sg.status]}
              </span>
            </button>
          ))}
        </section>
      )}
      {!isProjectTerminal(data.project.status) &&
        !!looseOpenSteps.length && (
          <section className="quiet-section">
            <div className="quiet-section-head">
              <span className="overline">
                {lineSubgoals.length ? "未归属的 Open Steps" : "Open Steps"}
              </span>
            </div>
            {looseOpenSteps.map((i) => (
              <button
                className="intent-row"
                key={i.id}
                onClick={() => {
                  const e = graph.edges.find((e) => e.intentId === i.id);
                  if (e) select({ type: "edge", id: e.id });
                }}
              >
                <span className="mono intent-row-id">{i.id}</span>
                <span className="intent-row-text">
                  {compact(i.description, 34)}
                </span>
                <span className="intent-row-arrow">→</span>
              </button>
            ))}
          </section>
        )}
    </>
  );
}

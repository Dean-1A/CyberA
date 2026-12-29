import { useMemo, type Dispatch, type SetStateAction } from "react";
import { Button, Space } from "antd";
import type { UseQueryResult } from "@tanstack/react-query";
import { projectPath } from "../lib/api";
import {
  activeGoal,
  contextModel,
  goalDecisionRun,
  intentRunContext,
} from "../domain/logic";
import { formatTime } from "../shared/lib/time";
import type {
  Detail,
  Fact,
  Goal,
  GraphData,
  HeatProjection,
  Run,
  Selection,
} from "../lib/types";
import { Metadata, QueryState, Row, Rows } from "../shared/components";
import { ActionForm, ConfirmAction } from "../shared/Actions";
import { SessionTrajectory } from "../runs/Trajectory";
import { InvestigationProductLinks } from "./products/Products";
import { DecidePanel, FactPanel, ReasonDecision, StepPanel, SubgoalPanel } from "./InspectPanels";
import { fgsSteps, planningLabel, subgoalNodeId, subgoalProgressById } from "./fgs-presentation";
import { ColdCardSection } from "./HeatView";
import { coldCardOf } from "./heat-presentation";
import InspectOverview from "./InspectOverview";

/** The Inspect tab of the investigation view: whatever the graph selection points at. */
export default function InvestigationInspect({
  data,
  runs,
  runQuery,
  graph,
  visible,
  selected,
  select,
  scope,
  setScope,
  collapsedSubgoals,
  setExpandedSubgoals,
  progressById,
  projection,
  hasProducts,
  pollProject,
  actionsDisabled,
  refresh,
  showCompletionRun,
  openInput,
  stepFacts,
}: {
  data: Detail;
  runs: Run[];
  runQuery: UseQueryResult<{ runs: Run[] }>;
  graph: GraphData;
  visible: GraphData;
  selected: Selection | undefined;
  select: (v?: Selection) => void;
  scope: "work" | "all";
  setScope: (scope: "work" | "all") => void;
  collapsedSubgoals: Set<string>;
  setExpandedSubgoals: Dispatch<SetStateAction<Record<string, boolean>>>;
  progressById: ReturnType<typeof subgoalProgressById>;
  projection: HeatProjection | null | undefined;
  hasProducts: boolean;
  pollProject: boolean;
  actionsDisabled: boolean;
  refresh: () => void;
  showCompletionRun: (run: Run) => void;
  /** Opens the input a Run was started with. */
  openInput: (runId: string) => void;
  /** Main line only: which Steps show their produced Facts on the graph. */
  stepFacts?: { open: ReadonlySet<string>; toggle: (stepId: string) => void };
}) {
  const id = data.project.id;
  const path = (s: string) => projectPath(id, s);
  const allSteps = useMemo(() => fgsSteps(data), [data]);
  const edge =
    selected?.type === "edge"
      ? graph.edges.find((e) => e.id === selected.id) ||
        visible.edges.find((e) => e.id === selected.id)
      : undefined;
  const nodeIntentId =
    selected?.type === "node"
      ? selected.id.startsWith("intent:")
        ? selected.id.slice(7)
        : selected.id.startsWith("decision:")
          ? selected.id.slice(9)
          : undefined
      : undefined;
  const context: { type: string; id: string } | undefined = edge?.intentId
    ? { type: "intent", id: edge.intentId }
    : nodeIntentId
      ? { type: "intent", id: nodeIntentId }
      : edge?.runId
        ? { type: "node", id: `reason:${edge.runId}` }
        : edge?.subgoalId
          ? { type: "node", id: subgoalNodeId(edge.subgoalId) }
          : selected;
  const edgeIntent =
    context?.type === "intent"
      ? data.intents?.find((item) => item.id === context.id)
      : undefined;
  const coldCard = edgeIntent ? coldCardOf(projection, edgeIntent.id) : undefined;
  const goal = activeGoal(data);
  const subgoal = context?.id.startsWith("subgoal:")
    ? data.subgoals?.find((sg) => sg.id === context.id.slice(8))
    : undefined;
  const directRun = context?.id.startsWith("run:")
    ? runs.find((run) => run.run_id === context.id.slice(4))
    : undefined;
  const fact = resolveFact(context, data, goal);
  const producer = fact
    ? fact.id === "goal"
      ? data.intents?.find((item) => item.id === goal?.achieved_via_intent_id)
      : data.intents?.find(
          (item) => item.to === fact.id || item.produced?.includes(fact.id),
        )
    : undefined;
  const intent = edgeIntent || producer;
  const reason = context?.id.startsWith("reason:")
    ? runs.find((item) => item.run_id === context.id.slice(7))
    : goalDecisionRun(edgeIntent, runs);
  const runContext = intent ? intentRunContext(intent, runs) : undefined;
  const planning = runContext?.planning;
  const sessionRuns = reason
    ? [reason]
    : directRun
      ? [directRun]
      : runContext?.session || [];
  const outcome = reason ? undefined : runContext?.outcome;
  const producerModel = producer
    ? contextModel(runContext?.session || [])
    : undefined;
  const completionRunFor = (g: Goal) =>
    goalDecisionRun(
      data.intents?.find((item) => item.id === g.achieved_via_intent_id),
      runs,
    );
  const completionRun = goal ? completionRunFor(goal) : undefined;
  return (
    <>
      {!context && (
        <InspectOverview
          data={data}
          graph={graph}
          progressById={progressById}
          select={select}
          actionsDisabled={actionsDisabled}
          refresh={refresh}
          completionRunFor={completionRunFor}
          showCompletionRun={showCompletionRun}
        />
      )}
      {context && !!projection?.heat_reasons[context.id]?.length && <Rows><Row label="热依赖 / 复热原因">{projection.heat_reasons[context.id].join("；")}</Row></Rows>}
      {fact && (
        <FactPanel fact={fact} producer={producer} producerModel={producerModel} select={select} />
      )}
      {context?.id === "goal" && completionRun && (
        <Button
          type="link"
          size="small"
          onClick={() => showCompletionRun(completionRun)}
        >
          查看完成 {planningLabel(completionRun)}
        </Button>
      )}
      {subgoal && (
        <SubgoalPanel
          subgoal={subgoal}
          allSteps={allSteps}
          runs={runs}
          select={select}
          collapsed={scope === "work" && collapsedSubgoals.has(subgoal.id)}
          onToggleBranch={() => {
            const expand = scope === "work" && collapsedSubgoals.has(subgoal.id);
            setExpandedSubgoals((before) => ({
              ...before,
              [`${id}/${subgoal.id}`]: expand,
            }));
            setScope("work");
          }}
          onShowNode={(nodeId) => {
            setScope("all");
            select({ type: "node", id: nodeId });
          }}
        />
      )}
      {edgeIntent && intent && !reason && (
        <StepPanel
          intent={intent}
          intents={data.intents || []}
          runs={runs}
          projectStatus={data.project.status}
          projectId={data.project.id}
          coverageLedger={data.project.capabilities.includes("asset_intel")}
          model={contextModel(runContext?.session || [])}
          select={select}
          facts={data.facts || []}
          openInput={openInput}
          factsOnGraph={
            stepFacts && {
              open: stepFacts.open.has(intent.id),
              toggle: () => stepFacts.toggle(intent.id),
            }
          }
          cold={coldCard && (
            <ColdCardSection
              card={coldCard}
              produced={[...(intent.produced || []), intent.to || ""]}
              onShowNode={(nodeId) => {
                setScope("all");
                select({ type: "node", id: nodeId });
              }}
            />
          )}
        />
      )}
      {reason && (
        <DecidePanel
          reason={reason}
          intents={data.intents || []}
          select={select}
          openInput={openInput}
        />
      )}
      {hasProducts && (edgeIntent || (fact && !["origin", "goal"].includes(fact.id))) && (
        <InvestigationProductLinks projectId={id} capabilities={data.project.capabilities} kind={fact ? "fact" : "intent"} id={fact?.id || edgeIntent!.id} poll={pollProject} />
      )}
      {context && !subgoal && (
        <section className="context-inspector">
          <header className="context-head">
            <span className="fact-id-badge context-source">
              {reason
                ? planningLabel(reason)
                : intent
                  ? fact
                    ? `由 ${intent.id} 产出`
                    : intent.id
                  : "执行上下文"}
            </span>
            <h3>
              {reason
                ? reason.task_kind === "decide"
                  ? "Decide 决策轨迹"
                  : "Reason decision trajectory"
                : fact
                  ? "Conversation behind this fact"
                  : "Agent trajectory"}
            </h3>
            {fact && intent && <p>{intent.description}</p>}
          </header>
          <QueryState
            loading={runQuery.isPending}
            error={runQuery.error}
            retry={refresh}
          />
          {planning && !reason && (
            <details className="context-decision">
              <summary>
                <span>
                  <b>{planningLabel(planning)}</b> planned this intent
                </span>
                <span>
                  {planning.model || planning.worker || "model unavailable"}
                </span>
              </summary>
              <div className="context-decision-body">
                <ReasonDecision run={planning} />
              </div>
            </details>
          )}
          {sessionRuns.length ? (
            <div className="context-session-chain">
              <SessionTrajectory projectId={id} runs={sessionRuns} />
            </div>
          ) : (
            !reason && <p className="context-empty">无执行记录</p>
          )}
          {outcome && (
            <details className="context-decision is-outcome">
              <summary>
                <span>
                  <b>Reason</b> reviewed the result
                </span>
                <span>
                  {outcome.model || outcome.worker || "model unavailable"}
                </span>
              </summary>
              <div className="context-decision-body">
                <div>
                  <strong>decision</strong>
                  <time>{formatTime(outcome.created_at)}</time>
                  <ReasonDecision run={outcome} />
                </div>
              </div>
            </details>
          )}
          {edgeIntent && <Metadata value={edgeIntent} />}
        </section>
      )}
      {data.phase === "awaiting_goal_decision" && (
        <section className="decision-card">
          <p className="section-label">
            {data.project.status === "completed" ? "项目已完成，可提交反证重开" : "确认结项或补充反证"}
          </p>
          <Space wrap>
            {data.project.status !== "completed" && (
              <ConfirmAction
                label="确认完成"
                disabled={actionsDisabled}
                path={path("finalize")}
                description={<p>确认完成项目「{data.project.title}」？</p>}
              />
            )}
            <ActionForm
              label="提交反证并重开"
              disabled={actionsDisabled}
              title="提交反证并重开"
              path={path("reopen")}
              fields={[
                {
                  name: "claim",
                  label: "反证",
                  required: true,
                  multiline: true,
                },
                { name: "evidence", label: "证据", multiline: true },
              ]}
              body={(v) => ({
                creator: "user",
                fact: { claim: v.claim, evidence: v.evidence || null },
              })}
            />
          </Space>
        </section>
      )}
    </>
  );
}

// origin / goal are virtual graph nodes without a persisted Fact record.
function resolveFact(
  context: { type: string; id: string } | undefined,
  data: Detail,
  goal: ReturnType<typeof activeGoal>,
): Fact | undefined {
  if (context?.type !== "node") return undefined;
  if (context.id === "origin")
    return { id: "origin", claim: data.origin?.description || "" };
  if (context.id === "goal")
    return { id: "goal", claim: goal?.description || "尚未设置目标" };
  return data.facts?.find((item) => item.id === context.id);
}

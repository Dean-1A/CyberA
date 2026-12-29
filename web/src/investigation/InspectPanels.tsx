import { useMemo, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Button, Space } from "antd";
import { compact } from "../shared/lib/format";
import { formatTime } from "../shared/lib/time";
import type { Fact, Intent, Run, Selection, SubGoal } from "../lib/types";
import { Row, Rows } from "../shared/components";
import { InspectorHead, InspectorSection } from "../shared/InspectorParts";
import { DetailValue } from "../shared/DetailFields";
import { intentStatusClass, isProjectTerminal } from "../domain/logic";
import { runStatusClass, runStatusLabel, taskKindLabel } from "../domain/status";
import {
  activeStates,
  planningLabel,
  planningNodeId,
  stepLabels,
  settledStates,
  stepState,
  subgoalLabels,
  subgoalNodeId,
  type StepState,
} from "./fgs-presentation";


// Inspector panels for one selected graph element. Layout and classes match the
// workspace; selection and graph state stay in InvestigationWorkspace.

export function FactPanel({
  fact,
  producer,
  producerModel,
  select,
}: {
  fact: Fact;
  producer?: Intent;
  producerModel?: string;
  /** Opens the producing Step, back from one of its Facts. */
  select?: (selection: Selection) => void;
}) {
  return (
    <article className="inspect-panel">
      <InspectorHead
        prose
        tags={
          <>
            <span
              className={`fact-id-badge ${
                fact.id === "origin"
                  ? "is-origin"
                  : fact.id === "goal"
                    ? "is-goal"
                    : "is-fact"
              }`}
            >
              #{fact.id}
            </span>
            <span className="fact-kind-label">
              {fact.id === "origin"
                ? "Origin"
                : fact.id === "goal"
                  ? "Goal"
                  : "Fact"}
            </span>
          </>
        }
        title={fact.claim}
      />
      {(fact.basis || fact.context_ref || fact.withdrawn_at) && <InspectorSection title="事实属性"><Rows>
        <Row label="证据性质">{fact.basis === "observed" ? "直接观察" : fact.basis === "inferred" ? "推断 / 间接" : "未知"}</Row>
        {!!fact.context_ref && <Row label="条件引用"><pre>{JSON.stringify(fact.context_ref, null, 2)}</pre></Row>}
        {fact.withdrawn_at && <Row label="已撤回">{fact.withdrawn_reason || fact.withdrawal_reason || "查看原始节点的撤回记录"}</Row>}
      </Rows></InspectorSection>}
      {fact.evidence && (
        <InspectorSection title="Evidence">
          <div className="evidence-block">
            <pre>{fact.evidence}</pre>
          </div>
        </InspectorSection>
      )}
      {fact.id === "origin" && (
        <InspectorSection title="角色">
          <Rows>
            <Row label="Role">Project starting point</Row>
          </Rows>
        </InspectorSection>
      )}
      {producer && (
        <InspectorSection
          title={fact.id === "goal" ? "Completed By" : "Produced By"}
        >
          <Rows>
            <Row label={fact.id === "goal" ? "Role" : "Intent"} mono>
              {fact.id === "goal" ? (
                "Project target fact"
              ) : select ? (
                <Button
                  type="link"
                  size="small"
                  aria-label={`查看产出它的 Step ${producer.id}`}
                  onClick={() => select({ type: "node", id: `intent:${producer.id}` })}
                >
                  {producer.id}
                </Button>
              ) : (
                producer.id
              )}
            </Row>
            <Row label="From" mono>
              {producer.from_facts.join(", ")}
            </Row>
            <Row label="Creator">{producer.creator || "—"}</Row>
            <Row label="Worker">{producer.worker || "—"}</Row>
            <Row label="Model" mono>
              {producerModel || "—"}
            </Row>
            <Row label="Concluded">
              {producer.concluded_at
                ? formatTime(producer.concluded_at)
                : "尚未单独收口"}
            </Row>
          </Rows>
        </InspectorSection>
      )}
    </article>
  );
}

const stepStateClass = (state: StepState) =>
  state === "completed" ? "is-ok" : activeStates.has(state) ? "is-busy" : "is-idle";

const stepOrder: StepState[] = [
  "running",
  "settling",
  "paused",
  "blocked",
  "ready",
  "gated",
  "completed",
  "abandoned",
];

// The withdrawal reason record_fact corrects writes (fgs/context.py).
const CORRECTION = /^由 (f\d+) 更正$/;

function factState(fact: Fact | undefined) {
  if (!fact?.withdrawn_at) return undefined;
  const corrector = CORRECTION.exec(
    fact.withdrawn_reason || fact.withdrawal_reason || "",
  )?.[1];
  return corrector ? `被 ${corrector} 更正` : "已撤回";
}

/** Facts a Step read or produced, each opening its own details. */
function FactRows({
  ids,
  facts,
  select,
}: {
  ids: string[];
  facts: Fact[];
  select: (selection: Selection) => void;
}) {
  const byId = new Map(facts.map((fact) => [fact.id, fact]));
  return (
    <>
      {ids.map((id) => {
        const fact = byId.get(id);
        const text =
          id === "origin" ? "项目原始任务" : fact?.claim || "未找到这条 Fact";
        const state = factState(fact);
        return (
          <button
            key={id}
            className="intent-row"
            onClick={() => select({ type: "node", id })}
          >
            <span className="mono intent-row-id">
              {id === "origin" ? "起点" : id}
            </span>
            <span className="intent-row-text" title={text}>
              {compact(text, 60)}
            </span>
            {state && <span className="intent-status is-idle">{state}</span>}
          </button>
        );
      })}
    </>
  );
}

/** A Step's or Decide's runs, each with the model input it started from. */
export function RunHistory({
  runs,
  openInput,
}: {
  runs: Run[];
  openInput: (runId: string) => void;
}) {
  return (
    <InspectorSection title="运行记录" count={runs.length > 1 ? runs.length : undefined}>
      {runs.map((run) => (
        <div className="intent-row step-run-row" key={run.run_id}>
          <span className="intent-row-text">
            {taskKindLabel(run.task_kind)}
            {run.created_at && (
              <span className="step-run-time">{formatTime(run.created_at)}</span>
            )}
          </span>
          <span className={`ctx-chip ${runStatusClass(run.status)}`}>
            {runStatusLabel(run.status)}
          </span>
          <Button
            type="link"
            size="small"
            aria-label={`查看${taskKindLabel(run.task_kind)}的模型输入`}
            onClick={() => openInput(run.run_id)}
          >
            模型输入
          </Button>
        </div>
      ))}
    </InspectorSection>
  );
}

function LineStepRow({
  step,
  state,
  onOpen,
}: {
  step: Intent;
  state: StepState;
  onOpen: () => void;
}) {
  return (
    <button className="intent-row" onClick={onOpen}>
      <span className="mono intent-row-id">{step.id}</span>
      <span className="intent-row-text">{compact(step.description, 40)}</span>
      <span
        className={`intent-status line-step-state ${stepStateClass(state)}`}
      >
        {stepLabels[state]}
      </span>
    </button>
  );
}

// Decide runs that shaped this line, newest first, with what each did here.
function lineDecisions(subgoal: SubGoal, steps: Intent[], runs: Run[]) {
  const decides = runs
    .filter((run) => run.task_kind === "decide")
    .sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""));
  const lineFacts = new Set(
    steps.flatMap((step) => [
      ...(step.produced || []),
      ...(step.to ? [step.to] : []),
    ]),
  );
  const lineSteps = new Set(steps.map((step) => step.id));
  return decides
    .map((run, index) => ({
      run,
      number: index + 1,
      created: run.run_id === subgoal.created_by_run_id,
      dispatched: steps
        .filter((step) => step.created_by_run_id === run.run_id)
        .sort((a, b) => a.id.localeCompare(b.id)),
      triggers: (run.trigger_sources || []).filter((source) =>
        source.kind === "step"
          ? lineSteps.has(source.id)
          : lineFacts.has(source.id),
      ),
    }))
    .filter(
      (item) => item.created || item.dispatched.length || item.triggers.length,
    )
    .reverse();
}

export function SubgoalPanel({
  subgoal,
  allSteps,
  runs,
  collapsed,
  onToggleBranch,
  onShowNode,
  select,
}: {
  subgoal: SubGoal;
  allSteps: Intent[];
  runs: Run[];
  collapsed: boolean;
  onToggleBranch: () => void;
  onShowNode: (id: string) => void;
  select: (selection: Selection) => void;
}) {
  const { steps, states, live, settled, decisions } = useMemo(() => {
    const steps = allSteps.filter((step) => step.sub_goal_id === subgoal.id);
    const states = new Map(
      steps.map((step) => [step.id, stepState(step, runs, allSteps)]),
    );
    const ordered = [...steps].sort(
      (a, b) =>
        stepOrder.indexOf(states.get(a.id)!) -
          stepOrder.indexOf(states.get(b.id)!) || a.id.localeCompare(b.id),
    );
    const isSettled = (step: Intent) => settledStates.has(states.get(step.id)!);
    return {
      steps,
      states,
      live: ordered.filter((step) => !isSettled(step)),
      settled: ordered.filter(isSettled),
      decisions: lineDecisions(subgoal, steps, runs),
    };
  }, [subgoal, allSteps, runs]);
  const openStep = (step: Intent) =>
    select({ type: "node", id: `intent:${step.id}` });
  return (
    <article className="inspect-panel">
      <InspectorHead
        prose
        tags={
          <>
            <span className="fact-id-badge is-reason">{subgoal.id}</span>
            <span className={`fact-kind-label subgoal-status is-${subgoal.status}`}>
              SubGoal · {subgoalLabels[subgoal.status]}
            </span>
          </>
        }
        action={
          <Button
            size="small"
            aria-label={`${collapsed ? "展开" : "折叠"}子目标 ${subgoal.id}`}
            onClick={onToggleBranch}
          >
            {collapsed ? "展开分支" : "折叠分支"}
          </Button>
        }
        title={subgoal.description}
      />
      <InspectorSection title="收口">
        <Rows>
          <Row label="收口条件">
            {subgoal.success_criteria || "历史记录未填写"}
          </Row>
          <Row label="阶段结论">
            {subgoal.summary || subgoal.reason || "尚未形成结论"}
          </Row>
          <Row label="进度">
            {steps.length
              ? `${live.length} 项未收口 · ${settled.length} 项已结束`
              : "尚未派发工作"}
          </Row>
        </Rows>
        {!!subgoal.evidence_facts.length && (
          <Space wrap size={4} className="line-evidence">
            <span className="decision-output-kind">收口证据</span>
            {subgoal.evidence_facts.map((ref) => (
              <Button
                key={ref}
                type="link"
                size="small"
                onClick={() => onShowNode(ref)}
              >
                {ref}
              </Button>
            ))}
          </Space>
        )}
      </InspectorSection>
      {!!steps.length && (
        <InspectorSection title="工作" className="line-section">
          {live.map((step) => (
            <LineStepRow
              key={step.id}
              step={step}
              state={states.get(step.id)!}
              onOpen={() => openStep(step)}
            />
          ))}
          {!!settled.length && (
            <details className="line-settled" open={!live.length}>
              <summary>已结束 {settled.length} 项</summary>
              {settled.map((step) => (
                <LineStepRow
                  key={step.id}
                  step={step}
                  state={states.get(step.id)!}
                  onOpen={() => openStep(step)}
                />
              ))}
            </details>
          )}
        </InspectorSection>
      )}
      {!!decisions.length && (
        <InspectorSection title="调度记录" className="line-section">
          {decisions.map(({ run, number, created, dispatched, triggers }) => {
            const summary =
              typeof run.result?.arguments.summary === "string"
                ? run.result.arguments.summary
                : "";
            return (
              <article className="decision-output" key={run.run_id}>
                <header className="decision-output-head">
                  <div>
                    <strong>Decide {number}</strong>
                    <span className="decision-output-kind">
                      {run.created_at ? formatTime(run.created_at) : ""}
                    </span>
                  </div>
                  <Button
                    type="link"
                    size="small"
                    aria-label={`查看 Decide ${number}`}
                    onClick={() =>
                      select({ type: "node", id: planningNodeId(run) })
                    }
                  >
                    查看
                  </Button>
                </header>
                <p className="line-decision-actions">
                  {[
                    created ? "建立此调查线" : "",
                    dispatched.length
                      ? `派发 ${dispatched.map((step) => step.id).join("、")}`
                      : "",
                    triggers.length
                      ? `因 ${triggers.map((source) => source.id).join("、")} 触发`
                      : "",
                  ]
                    .filter(Boolean)
                    .join("；")}
                </p>
                {summary && summary.length <= 90 && (
                  <p className="line-decision-summary">{summary}</p>
                )}
                {summary.length > 90 && (
                  <details className="decision-output-description">
                    <summary>
                      <span className="decision-output-preview">
                        {compact(summary, 90)}
                      </span>
                      <span className="decision-output-expand">决策摘要</span>
                    </summary>
                    <p>{summary}</p>
                  </details>
                )}
              </article>
            );
          })}
        </InspectorSection>
      )}
      {!!subgoal.revisions?.length && (
        <InspectorSection title="范围修订" className="line-section">
          {[...subgoal.revisions].reverse().map((revision) => (
            <div className="quiet-row" key={revision.at}>
              <div className="quiet-row-meta">
                <span>{formatTime(revision.at)}</span>
              </div>
              <p>{revision.reason || "未记录原因"}</p>
              {revision.previous.description && (
                <p className="context-hint-text">
                  原范围：{revision.previous.description}
                </p>
              )}
              {revision.previous.success_criteria && (
                <p className="context-hint-text">
                  原收口条件：{revision.previous.success_criteria}
                </p>
              )}
            </div>
          ))}
        </InspectorSection>
      )}
    </article>
  );
}

export function StepPanel({
  intent,
  intents,
  runs,
  projectStatus,
  projectId,
  coverageLedger,
  model,
  select,
  cold,
  facts,
  openInput,
  factsOnGraph,
}: {
  intent: Intent;
  intents: Intent[];
  runs: Run[];
  facts: Fact[];
  openInput?: (runId: string) => void;
  /** Main line only: whether the products are drawn on the graph. */
  factsOnGraph?: { open: boolean; toggle: () => void };
  projectStatus: string;
  projectId?: string;
  coverageLedger?: boolean;
  model?: string;
  select: (selection: Selection) => void;
  /** The cold summary the Agent reads in place of this Step. */
  cold?: ReactNode;
}) {
  const produced = [
    ...new Set([...(intent.produced || []), ...(intent.to ? [intent.to] : [])]),
  ].filter((id) => id !== "goal");
  const stepRuns = runs
    .filter((run) => run.work_ref === intent.id)
    .sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""));
  return (
    <article className="inspect-panel">
      <InspectorHead
        prose
        tags={
          <>
            <span className="fact-id-badge is-intent">{intent.id}</span>
            <span className={`intent-status ${intentStatusClass(intent)}`}>
              {!isProjectTerminal(projectStatus) ||
              intent.concluded_at
                ? stepLabels[stepState(intent, runs, intents)]
                : "已结束"}
            </span>
          </>
        }
        title={intent.description}
      />
      {cold}
      <InspectorSection
        title="产出"
        count={produced.length || undefined}
        extra={
          factsOnGraph &&
          !!produced.length && (
            <Button type="link" size="small" onClick={factsOnGraph.toggle}>
              {factsOnGraph.open ? "从图上收起" : "在图上展开"}
            </Button>
          )
        }
      >
        {produced.length ? (
          <FactRows ids={produced} facts={facts} select={select} />
        ) : (
          <p className="context-hint-text">
            {intent.execution?.coverage ? "已登记覆盖记录" : "尚未产出 Fact"}
          </p>
        )}
      </InspectorSection>
      {!!intent.from_facts.length && (
        <InspectorSection title="依据" count={intent.from_facts.length}>
          <FactRows
            ids={intent.from_facts}
            facts={facts}
            select={select}
          />
        </InspectorSection>
      )}
      {openInput && !!stepRuns.length && (
        <RunHistory runs={stepRuns} openInput={openInput} />
      )}
      <InspectorSection title="执行信息">
        <Rows>
          <Row label="Priority" mono>
            P{intent.priority || 0}
          </Row>
          {intent.sub_goal_id && (
            <Row label="SubGoal">
              <Button
                size="small"
                type="link"
                onClick={() =>
                  select({
                    type: "node",
                    id: subgoalNodeId(intent.sub_goal_id!),
                  })
                }
              >
                {intent.sub_goal_id}
              </Button>
            </Row>
          )}
          {intent.execution?.abandon_reason && (
            <Row label="放弃原因">{intent.execution.abandon_reason}</Row>
          )}
          {intent.execution?.checkpoint && (
            <details className="checkpoint-block">
              <summary>
                检查点
                <span className="checkpoint-toggle">展开</span>
              </summary>
              <p>{intent.execution.checkpoint}</p>
            </details>
          )}
          {(intent.depends_on || []).length > 0 && (
            <Row label="依赖">
              {(intent.depends_on || []).map((pred) => (
                <Button
                  key={pred}
                  type="link"
                  size="small"
                  onClick={() => select({ type: "node", id: `intent:${pred}` })}
                >
                  {pred}
                </Button>
              ))}
            </Row>
          )}
          {coverageLedger && projectId && <Row label="覆盖产出">
            <Link to={`/projects/${projectId}/coverage?ledger_view=history&intent_id=${encodeURIComponent(intent.id)}`}>
              {intent.execution?.coverage ? `覆盖记录 · ${intent.execution.coverage.count} 条排除` : "查看本 Step 排除记录"}
            </Link>
          </Row>}
          <Row label="Creator">{intent.creator || "—"}</Row>
          <Row label="Worker">{intent.worker || "—"}</Row>
          <Row label="Model" mono>
            {model || "—"}
          </Row>
          <Row label="Heartbeat">
            {intent.last_heartbeat_at
              ? formatTime(intent.last_heartbeat_at)
              : "—"}
          </Row>
          <Row label="Created">{formatTime(intent.created_at)}</Row>
          {intent.concluded_at && (
            <Row label="Concluded">{formatTime(intent.concluded_at)}</Row>
          )}
        </Rows>
      </InspectorSection>
    </article>
  );
}

export function DecidePanel({
  reason,
  intents,
  select,
  openInput,
}: {
  reason: Run;
  intents: Intent[];
  select: (selection: Selection) => void;
  openInput?: (runId: string) => void;
}) {
  return (
    <article className="inspect-panel">
      <InspectorHead
        tags={<span className="fact-kind-label">{reason.status}</span>}
        title={planningLabel(reason)}
      />
      {openInput && <RunHistory runs={[reason]} openInput={openInput} />}
        <ReasonDecision run={reason} />
        {intents
          .filter((step) => step.created_by_run_id === reason.run_id)
          .map((step) => (
            <article className="decision-output" key={step.id}>
              <header className="decision-output-head">
                <div>
                  <span className="decision-output-kind">创建 Step</span>
                  <strong>{step.id}</strong>
                </div>
                <Button
                  type="link"
                  size="small"
                  aria-label={`创建 Step ${step.id}`}
                  onClick={() =>
                    select({ type: "node", id: `intent:${step.id}` })
                  }
                >
                  查看
                </Button>
              </header>
              <details className="decision-output-description">
                <summary>
                  <span className="decision-output-preview">
                    {compact(step.description, 90)}
                  </span>
                  <span className="decision-output-expand">任务详情</span>
                </summary>
                <p>{step.description}</p>
              </details>
            </article>
          ))}
    </article>
  );
}

export function ReasonDecision({ run }: { run: Run }) {
  return (
    <div className="reason-decision-content">
      {run.result ? (
        <>
          {run.task_kind === "decide" &&
          typeof run.result.arguments.summary === "string" ? (
            <InspectorSection title="决策摘要">
              <p>{run.result.arguments.summary}</p>
            </InspectorSection>
          ) : (
            <DetailValue value={run.result.arguments} />
          )}
        </>
      ) : (
        <p className="context-hint-text">
          {["succeeded", "failed", "cancelled"].includes(run.status)
            ? "未记录决策结果"
            : "正在复核现有事实"}
        </p>
      )}
    </div>
  );
}

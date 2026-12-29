import type {
  CompletionOutcomeCategory,
  CompletionSummary,
  Detail,
  GraphData,
  Intent,
  Run,
} from "../lib/types";
import { retryNumber } from "../runs/run-recovery";

const terminal = new Set(["succeeded", "failed", "cancelled", "yielded"]);
export const isPlanningRun = (run: Run) =>
  ["decide", "reason", "reason_conclude"].includes(run.task_kind);
export const planningLabel = (run: Run) =>
  run.task_kind === "decide" ? "Decide" : "Reason";
export const planningNodeId = (run: Run) => `reason:${run.run_id}`;
export const subgoalNodeId = (id: string) => `subgoal:${id}`;

// How the latest Goal concluded. Only a completed project has a final outcome;
// a reopened Goal leaves the earlier completion Intent behind.
export function completionOutcome(data: Detail): string | undefined {
  if (data.project.status !== "completed") return undefined;
  const completion = [...(data.intents || [])]
    .reverse()
    .find((intent) => intent.to === "goal")?.execution?.completion;
  return completion?.outcome;
}

export type CompletionSummaryMeta = {
  label: string;
  description: string;
  tone: "ok" | "warn" | "bad" | "neutral";
};

const COMPLETION_CATEGORY_META: Record<
  CompletionOutcomeCategory,
  CompletionSummaryMeta
> = {
  empty_ledger: {
    label: "空台账",
    description: "未记录任何范围内资产或风险覆盖项，不可解读为目标无风险",
    tone: "warn",
  },
  zero_reported: {
    label: "零上报收敛",
    description: "范围内目标已形成覆盖记录且探索收敛，未上报有效发现",
    tone: "neutral",
  },
  reported_zero_verified: {
    label: "有上报零验证",
    description: "存在已上报发现，但尚无机器复现验证通过的条目，请优先核实证据",
    tone: "warn",
  },
  achieved_with_gaps: {
    label: "带未验证缺口完成",
    description: "台账保留未验证缺口和原因；项目完成不代表这些风险已验证",
    tone: "warn",
  },
  verified_complete: {
    label: "已验证完成",
    description: "存在机器复现验证通过的发现，且风险覆盖台账无遗留缺口",
    tone: "ok",
  },
  in_progress: {
    label: "进行中",
    description: "项目尚未进入终态，当前统计为实时快照",
    tone: "neutral",
  },
};

export function completionSummaryMeta(
  summary: CompletionSummary,
): CompletionSummaryMeta {
  return (
    COMPLETION_CATEGORY_META[summary.outcome_category] ||
    COMPLETION_CATEGORY_META.in_progress
  );
}

/** Unified label for the canonical completion outcome categories. */
export function completionSummaryLabel(summary: CompletionSummary): string {
  return completionSummaryMeta(summary).label;
}

/** Compact server-sourced counts shared across Home, GraphHeader, and FinalReport. */
export function completionSummaryCounts(summary: CompletionSummary): string {
  const parts = [
    `上报 ${summary.reported_count}`,
    `机器验证 ${summary.machine_reproduced_count}`,
  ];
  if (summary.human_confirmed_count > 0) {
    parts.push(`人工确认 ${summary.human_confirmed_count}`);
  }
  if (summary.coverage_gaps > 0) {
    parts.push(`缺口 ${summary.coverage_gaps}`);
  }
  if (summary.ledger_empty) {
    parts.push("空台账");
  }
  return parts.join(" · ");
}

function retryMarker(run?: Run): string {
  const retry = run ? retryNumber(run) : undefined;
  return retry === undefined ? "" : `重试 ${retry}`;
}

export const stepLabels = {
  ready: "待执行",
  running: "执行中",
  settling: "收口中",
  paused: "待重新规划",
  blocked: "执行受阻",
  gated: "等待前序",
  completed: "已收口",
  abandoned: "已放弃",
};
export type StepState = keyof typeof stepLabels;
export const subgoalLabels = {
  open: "开放中",
  achieved: "已达成",
  abandoned: "已放弃",
};
export function dependencyEdges(step: Intent, steps: Intent[]) {
  const byId = new Map(steps.map((item) => [item.id, item]));
  return (step.depends_on || []).map((predId) => {
    const pred = byId.get(predId);
    const abandoned = Boolean(pred?.execution?.abandoned);
    const satisfied = Boolean(pred?.concluded_at) && !abandoned;
    return {
      id: `depends:${step.id}:${predId}`,
      source: `intent:${predId}`,
      target: `intent:${step.id}`,
      label: abandoned ? "前序放弃" : satisfied ? "已满足" : "等待",
      kind: "depends",
      status: abandoned ? "abandoned" : satisfied ? "satisfied" : "waiting",
      intentId: step.id,
    };
  });
}

export function stepState(
  step: Intent,
  runs: Run[] = [],
  steps: Intent[] = [],
): StepState {
  if (step.execution?.abandoned) return "abandoned";
  if (step.concluded_at) return "completed";
  if (step.execution?.awaiting_replan) return "paused";
  const session = runs.filter((run) => run.work_ref === step.id);
  const active = session.find((run) => !terminal.has(run.status));
  if (active?.status === "queued") return "ready";
  if (active?.status === "create_error") return "blocked";
  if (
    active?.task_kind.endsWith("_conclude") ||
    active?.status === "result_committing"
  )
    return "settling";
  if (active || step.worker || step.claimed_run_id) return "running";
  if (dependencyEdges(step, steps).some((edge) => edge.status !== "satisfied"))
    return "gated";
  const latest = [...session]
    .sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""))
    .at(-1);
  return latest?.status === "failed" ? "blocked" : "ready";
}
export function fgsSteps(data: Detail) {
  const goal =
    data.goals?.find((g) => g.id === data.active_goal_id) || data.goals?.at(-1);
  return (data.intents || [])
    .filter(
      (step) =>
        step.to !== "goal" && (!step.goal_id || step.goal_id === goal?.id),
    )
    .sort(
      (a, b) =>
        (b.priority || 0) - (a.priority || 0) || a.id.localeCompare(b.id),
    );
}

export type SubgoalProgress = {
  steps: number;
  active: number;
  completed: number;
  abandoned: number;
  facts: number;
};

export const activeStates = new Set<StepState>(["running", "settling"]);
export const settledStates = new Set<StepState>(["completed", "abandoned"]);

/** Progress of every SubGoal in one pass over the Steps. */
export function subgoalProgressById(
  data: Detail,
  runs: Run[] = [],
): Map<string, SubgoalProgress> {
  const all = fgsSteps(data);
  const progress = new Map<
    string,
    SubgoalProgress & { factIds: Set<string> }
  >();
  for (const step of all) {
    if (!step.sub_goal_id) continue;
    let line = progress.get(step.sub_goal_id);
    if (!line) {
      line = {
        steps: 0,
        active: 0,
        completed: 0,
        abandoned: 0,
        facts: 0,
        factIds: new Set(),
      };
      progress.set(step.sub_goal_id, line);
    }
    const state = stepState(step, runs, all);
    line.steps += 1;
    if (activeStates.has(state)) line.active += 1;
    if (state === "completed") line.completed += 1;
    if (state === "abandoned") line.abandoned += 1;
    for (const fact of step.produced || []) line.factIds.add(fact);
    if (step.to && step.to !== "goal") line.factIds.add(step.to);
  }
  return new Map(
    [...progress].map(([id, { factIds, ...line }]) => [
      id,
      { ...line, facts: factIds.size },
    ]),
  );
}

export const noProgress: SubgoalProgress = {
  steps: 0,
  active: 0,
  completed: 0,
  abandoned: 0,
  facts: 0,
};

/** The leading part of progressText: in-flight work, else how much has closed. */
export function progressHead(progress: SubgoalProgress) {
  return progress.active
    ? `在途 ${progress.active}`
    : `已收口 ${progress.completed}/${progress.steps}`;
}

export function progressText(progress: SubgoalProgress) {
  return [
    progressHead(progress),
    progress.active ? `已收口 ${progress.completed}/${progress.steps}` : "",
    progress.facts ? `事实 ${progress.facts}` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

// Folding changes the working view only. Facts shared with visible work or
// proving the root Goal retain their identity and source in the full graph.
// Relations of folded work are lifted onto the collapsed SubGoal so the flow
// between lines stays visible.
// The main-line view draws Steps without Fact nodes. A Step cites about five
// Facts and one Fact can back dozens of Steps, so one edge per citation fills
// the canvas with crossing lines. Instead each Step hangs off the Step that
// produced its newest basis Fact (what most likely prompted it), which turns
// the canvas into a tree of directions; the card counts its basis and
// products, and the Inspector lists them. The full graph keeps every Fact.
export function mainlineGraph(
  graph: GraphData,
  data: Detail,
  // Steps (ids without "intent:") whose produced Facts are drawn back in.
  openFacts: ReadonlySet<string> = new Set(),
): GraphData {
  const facts = new Map((data.facts || []).map((fact) => [fact.id, fact]));
  const producer = new Map<string, string>();
  for (const edge of graph.edges)
    if (
      edge.id.startsWith("product:") &&
      facts.has(edge.target) &&
      !producer.has(edge.target)
    )
      producer.set(edge.target, edge.source);
  // A Fact stands for the Step that produced it; material Facts for the origin.
  const home = (id: string) =>
    facts.has(id) ? producer.get(id) || "origin" : id;
  const steps = new Map(
    fgsSteps(data).map((step) => [`intent:${step.id}`, step]),
  );
  // An opened Step's products come back as nodes on its product edges.
  const openProducts = graph.edges.filter(
    (edge) =>
      edge.id.startsWith("product:") &&
      facts.has(edge.target) &&
      openFacts.has(edge.source.slice(7)) &&
      steps.has(edge.source),
  );
  const shown = new Set(openProducts.map((edge) => edge.target));
  const nodes = graph.nodes
    .filter((node) => !facts.has(node.id) || shown.has(node.id))
    .map((node) => {
      const step = steps.get(node.id);
      if (!step) return node;
      const produced = new Set([
        ...(step.produced || []),
        ...(step.to && facts.has(step.to) ? [step.to] : []),
      ]).size;
      return {
        ...node,
        footnote: `依据 ${step.from_facts.filter((fact) => facts.has(fact)).length} · 产出 ${produced}`,
        ...(produced ? { factsOpen: openFacts.has(step.id) } : {}),
      };
    });
  const visible = new Set(nodes.map((node) => node.id));
  const edges: GraphData["edges"] = openProducts.filter((edge) =>
    visible.has(edge.source),
  );
  for (const [id, step] of steps) {
    if (!visible.has(id)) continue;
    const cited = step.from_facts.filter((fact) => facts.has(fact));
    const live = cited.filter((fact) => !facts.get(fact)!.withdrawn_at);
    const newest = (live.length ? live : cited).reduce<string | undefined>(
      (best, fact) =>
        !best ||
        (facts.get(fact)!.created_at || "") >
          (facts.get(best)!.created_at || "")
          ? fact
          : best,
      undefined,
    );
    const source = newest ? home(newest) : "origin";
    if (source === id || !visible.has(source)) continue;
    edges.push({
      id: `basis:${step.id}`,
      source,
      target: id,
      label: "依据",
      kind: "intent",
      intentId: step.id,
      description: newest
        ? `主依据 ${newest}${cited.length > 1 ? `；全部依据 ${cited.join("、")}` : ""}`
        : "起点",
    });
  }
  // Other relations on a Fact (closing evidence, Decide triggers) move to the
  // Fact's producer; repeats between the same pair merge into one counted edge.
  const merged = new Map<string, GraphData["edges"][number] & { count: number }>();
  for (const edge of graph.edges) {
    // The basis edges above replace every citation, origin included.
    if (edge.id.startsWith("intent:")) continue;
    const touchesFact = facts.has(edge.source) || facts.has(edge.target);
    if (!touchesFact) {
      edges.push(edge);
      continue;
    }
    if (edge.id.startsWith("product:")) continue;
    const source = home(edge.source);
    const target = home(edge.target);
    if (source === target || !visible.has(source) || !visible.has(target))
      continue;
    const key = `${source}|${target}|${edge.kind || ""}|${edge.label}`;
    const before = merged.get(key);
    if (before) before.count += 1;
    else
      merged.set(key, {
        ...edge,
        id: `mainline:${key}`,
        source,
        target,
        count: 1,
      });
  }
  for (const { count, ...edge } of merged.values())
    edges.push(count > 1 ? { ...edge, label: `${edge.label} ×${count}` } : edge);
  return { nodes, edges };
}

export function foldSubgoals(
  graph: GraphData,
  data: Detail,
  collapsed: Set<string>,
  runs: Run[] = [],
  progressById: Map<string, SubgoalProgress> = subgoalProgressById(data, runs),
): GraphData {
  const steps = fgsSteps(data);
  const owner = new Map<string, string>();
  for (const step of steps)
    if (step.sub_goal_id && collapsed.has(step.sub_goal_id))
      owner.set(`intent:${step.id}`, subgoalNodeId(step.sub_goal_id));
  const neededFacts = new Set(
    steps
      .filter((step) => !owner.has(`intent:${step.id}`))
      .flatMap((step) => step.from_facts),
  );
  for (const sg of data.subgoals || []) {
    if (!collapsed.has(sg.id))
      sg.evidence_facts.forEach((fact) => neededFacts.add(fact));
  }
  for (const edge of graph.edges) {
    if (
      (edge.target === "goal" && edge.kind === "evidence") ||
      (edge.subgoalId &&
        !collapsed.has(edge.subgoalId) &&
        edge.kind === "evidence")
    ) {
      neededFacts.add(edge.source);
    }
  }
  const producers = new Map<string, Intent[]>();
  for (const step of steps)
    for (const fact of new Set([
      ...(step.produced || []),
      ...(step.to ? [step.to] : []),
    ]))
      producers.set(fact, [...(producers.get(fact) || []), step]);
  for (const fact of data.facts || []) {
    if (neededFacts.has(fact.id)) continue;
    const made = producers.get(fact.id) || [];
    const lines = new Set(made.map((step) => owner.get(`intent:${step.id}`)));
    if (made.length && lines.size === 1 && !lines.has(undefined))
      owner.set(fact.id, [...lines][0]!);
  }
  const nodes = graph.nodes
    .filter((node) => !owner.has(node.id))
    .map((node) => {
      if (node.parent && collapsed.has(node.parent.slice(8)))
        return { ...node, parent: undefined };
      if (node.kind !== "subgoal" || !node.id.startsWith("subgoal:"))
        return node;
      // An expanded line folds back from the graph the way it opened.
      if (!collapsed.has(node.id.slice(8)))
        return { ...node, label: `${node.label} · 双击折叠` };
      const sg = data.subgoals?.find((item) => item.id === node.id.slice(8));
      const progress = progressById.get(node.id.slice(8)) ?? noProgress;
      return {
        ...node,
        collapsed: true,
        label: [
          `${sg?.id} · ${sg ? subgoalLabels[sg.status] : ""} · 双击展开`,
          progressText(progress),
        ].join("\n"),
        description: sg?.description || node.description,
      };
    });
  const visible = new Set(nodes.map((node) => node.id));
  const edges: GraphData["edges"] = [];
  const lifted = new Map<
    string,
    GraphData["edges"][number] & { count: number }
  >();
  for (const edge of graph.edges) {
    const source = owner.get(edge.source) || edge.source;
    const target = owner.get(edge.target) || edge.target;
    if (!visible.has(source) || !visible.has(target) || source === target)
      continue;
    if (source === edge.source && target === edge.target) {
      edges.push(edge);
      continue;
    }
    const key = `lift:${edge.kind || "edge"}:${source}:${target}`;
    const before = lifted.get(key);
    if (before) before.count += 1;
    else
      lifted.set(key, {
        id: key,
        source,
        target,
        label: edge.label,
        kind: edge.kind,
        runId: edge.runId,
        subgoalId: (owner.get(edge.source) || owner.get(edge.target))!.slice(8),
        count: 1,
      });
  }
  for (const { count, ...edge } of lifted.values())
    edges.push(
      count > 1 ? { ...edge, label: `${edge.label} ×${count}` } : edge,
    );
  // One edge per relation onto a folded card: "建立子目标 · 派生 ×3".
  const cards = new Set(
    nodes.filter((node) => node.collapsed).map((node) => node.id),
  );
  const merged = new Map<string, GraphData["edges"][number]>();
  for (const edge of edges) {
    const key = `${edge.source}|${edge.target}|${edge.kind}`;
    const before = merged.get(key);
    if (before && (cards.has(edge.source) || cards.has(edge.target)))
      merged.set(key, { ...before, label: `${before.label} · ${edge.label}` });
    else merged.set(before ? `${key}|${edge.id}` : key, edge);
  }
  return { nodes, edges: [...merged.values()] };
}

// An expanded SubGoal is drawn as a container; an edge ending on it would
// attach to the box border. Such relations stay in the Inspector (creating
// Decide, closing evidence), and selecting the SubGoal highlights its
// evidence. A Decide whose work lies entirely in one container moves inside
// it so its edges stay local.
// Dispatch edges from one outside Decide into one container are bundled from
// this many on.
const BUNDLE_AT = 3;

export function settleContainers(graph: GraphData): GraphData {
  const containers = new Set(
    graph.nodes.flatMap((node) => (node.parent ? [node.parent] : [])),
  );
  if (!containers.size) return graph;
  const parentOf = new Map(graph.nodes.map((node) => [node.id, node.parent]));
  const homes = new Map<string, Set<string | undefined>>();
  for (const edge of graph.edges) {
    if (!edge.source.startsWith("reason:") || edge.kind !== "reason") continue;
    const home = containers.has(edge.target)
      ? edge.target
      : parentOf.get(edge.target);
    const seen = homes.get(edge.source) || new Set();
    seen.add(home);
    homes.set(edge.source, seen);
  }
  const nodes = graph.nodes.map((node) => {
    const home = homes.get(node.id);
    if (node.kind !== "reason" || home?.size !== 1) return node;
    const [parent] = [...home];
    return parent ? { ...node, parent } : node;
  });
  const placed = new Map(nodes.map((node) => [node.id, node.parent]));
  // A Decide outside a container that dispatched several of its Steps gets one
  // bundled edge to the earliest of them; selecting it opens the Decide, whose
  // panel lists every Step it created.
  const bundles = new Map<string, GraphData["edges"]>();
  for (const edge of graph.edges) {
    const box = parentOf.get(edge.target);
    if (
      !edge.id.startsWith("step-author:") ||
      !box ||
      placed.get(edge.source) === box
    )
      continue;
    const key = `${edge.source}|${box}`;
    bundles.set(key, [...(bundles.get(key) || []), edge]);
  }
  const bundled = new Map<string, GraphData["edges"][number] | null>();
  for (const [key, group] of bundles) {
    if (group.length < BUNDLE_AT) continue;
    const [first] = [...group].sort((a, b) => a.target.localeCompare(b.target));
    group.forEach((edge) => bundled.set(edge.id, null));
    bundled.set(first.id, {
      ...first,
      id: `bundle:${key}`,
      label: `派生 ×${group.length}`,
      intentId: undefined,
      description: group
        .map((edge) => edge.target.replace("intent:", ""))
        .sort()
        .join("、"),
    });
  }
  return {
    nodes,
    edges: graph.edges.flatMap((edge) => {
      if (containers.has(edge.source) || containers.has(edge.target)) return [];
      const replaced = bundled.get(edge.id);
      return replaced === undefined ? [edge] : replaced ? [replaced] : [];
    }),
  };
}

export function fgsGraph(
  data: Detail,
  runs: Run[],
  showTrace = false,
): GraphData {
  const goal =
    data.goals?.find((g) => g.id === data.active_goal_id) || data.goals?.at(-1);
  const subgoals = (data.subgoals || []).filter(
    (sg) => sg.goal_id === goal?.id,
  );
  const nodes: GraphData["nodes"] = [
    {
      id: "origin",
      kind: "origin",
      label: "起点",
      description: data.origin?.description || "",
    },
    ...(data.facts || []).map((fact) => ({
      id: fact.id,
      kind: "fact",
      label: fact.id,
      description: fact.claim,
    })),
    {
      id: "goal",
      kind: "goal",
      label: "总目标",
      description: goal?.description || "尚未设置目标",
      status: goal?.status,
    },
  ];
  const edges: GraphData["edges"] = [];
  const decides = showTrace
    ? runs
        .filter((run) => run.task_kind === "decide")
        .sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""))
    : [];
  const decideStates: Record<string, string> = {
    running: "运行中",
    queued: "排队中",
    provisioning: "准备环境中",
    result_committing: "提交结果中",
    create_error: "启动失败",
    succeeded: "已结束",
    failed: "失败",
    cancelled: "已取消",
    yielded: "已让出",
  };
  const triggerLabels: Record<string, string> = {
    fact: "新事实",
    step: "工作交接",
    goal: "目标更新",
    origin: "启动",
  };
  const causeLabels: Record<string, string> = {
    heartbeat: "定时巡检",
    idle: "无工作兜底",
    frontier: "图变化",
  };
  decides.forEach((run, index) => {
    const cause = run.reason_cause
      ? `${causeLabels[run.reason_cause] || run.reason_cause}\n`
      : "";
    nodes.push({
      id: planningNodeId(run),
      kind: "reason",
      label: [
        `Decide ${index + 1}\n${cause}${decideStates[run.status] || "处理中"}`,
        retryMarker(run),
      ]
        .filter(Boolean)
        .join("\n"),
      status: run.status,
      description: run.reason_cause
        ? `触发原因：${causeLabels[run.reason_cause] || run.reason_cause}。图操作与决策详见工具轨迹。`
        : "图操作与决策详见工具轨迹",
    });
    // In-edges come from committed trigger events; runs without recorded
    // sources (historical or heartbeat) simply have none.
    for (const trigger of run.trigger_sources || []) {
      // Step sources resolve after Step nodes below; the trailing known-set
      // filter drops anything not in the graph (e.g. Hint ids).
      const source =
        trigger.kind === "step" ? `intent:${trigger.id}` : trigger.id;
      edges.push({
        id: `decide-trigger:${run.run_id}:${trigger.kind}:${trigger.id}`,
        source,
        target: planningNodeId(run),
        label: triggerLabels[trigger.kind] || "触发",
        kind: "reason",
        runId: run.run_id,
      });
    }
  });
  for (const sg of subgoals) {
    const id = subgoalNodeId(sg.id);
    nodes.push({
      id,
      kind: "subgoal",
      label: `子目标 ${sg.id} · ${subgoalLabels[sg.status]}`,
      description: [sg.description, sg.summary || sg.reason]
        .filter(Boolean)
        .join("\n"),
      status: sg.status,
      evidenceFactIds: sg.evidence_facts,
    });
    const creator = decides.find((run) => run.run_id === sg.created_by_run_id);
    if (creator)
      edges.push({
        id: `subgoal-created:${sg.id}`,
        source: planningNodeId(creator),
        target: id,
        label: "建立子目标",
        kind: "reason",
        runId: creator.run_id,
      });
    for (const fact of showTrace ? sg.evidence_facts : [])
      edges.push({
        id: `subgoal-evidence:${sg.id}:${fact}`,
        subgoalId: sg.id,
        source: fact,
        target: id,
        label: sg.status === "achieved" ? "达成证据" : "阶段证据",
        kind: "evidence",
      });
  }
  for (const step of fgsSteps(data)) {
    const id = `intent:${step.id}`;
    const state = stepState(step, runs, fgsSteps(data));
    const session = runs
      .filter((run) => run.work_ref === step.id)
      .sort((a, b) => (a.created_at || "").localeCompare(b.created_at || ""));
    const current =
      session.find((run) => !terminal.has(run.status)) || session.at(-1);
    nodes.push({
      id,
      kind: "step",
      intentId: step.id,
      title: step.title || undefined,
      parent: subgoals.some((sg) => sg.id === step.sub_goal_id)
        ? subgoalNodeId(step.sub_goal_id!)
        : undefined,
      state,
      status: state,
      label: [
        `${step.id} · P${step.priority || 0} · ${stepLabels[state]}`,
        retryMarker(current),
      ]
        .filter(Boolean)
        .join("\n"),
      description: step.description,
    });
    const author = decides.find((run) => run.run_id === step.created_by_run_id);
    if (author)
      edges.push({
        id: `step-author:${step.id}`,
        source: planningNodeId(author),
        target: id,
        label: "派生",
        kind: "reason",
        runId: author.run_id,
        intentId: step.id,
      });
    for (const source of step.from_facts)
      edges.push({
        id: `intent:${step.id}:${source}`,
        source,
        target: id,
        label: "依据",
        kind: "intent",
        intentId: step.id,
      });
    edges.push(...dependencyEdges(step, fgsSteps(data)));
    for (const fact of new Set([
      ...(step.produced || []),
      ...(step.to ? [step.to] : []),
    ]))
      edges.push({
        id: `product:${step.id}:${fact}`,
        source: id,
        target: fact,
        label: "产出事实",
        kind: "intent",
        status: "concluded",
        intentId: step.id,
      });
  }
  for (const decision of (data.intents || []).filter(
    (step) =>
      step.to === "goal" && (!step.goal_id || step.goal_id === goal?.id),
  )) {
    for (const source of decision.from_facts)
      edges.push({
        id: `completion:${decision.id}:${source}`,
        source,
        target: "goal",
        label: "完成依据",
        kind: "evidence",
        intentId: decision.id,
      });
  }
  const completion = (data.intents || []).find(
    (step) => step.id === goal?.achieved_via_intent_id,
  );
  const completingDecide = decides.find(
    (run) => run.run_id === completion?.created_by_run_id,
  );
  if (completion && completingDecide)
    edges.push({
      id: `goal-completed:${completion.id}`,
      source: planningNodeId(completingDecide),
      target: "goal",
      label: "提交完成",
      kind: "reason",
      runId: completingDecide.run_id,
      intentId: completion.id,
    });
  // Facts keep a single identity; shared evidence can cross group boundaries.
  const nodeById = new Map(nodes.map((node) => [node.id, node]));
  for (const node of nodes.filter((node) => node.kind === "fact")) {
    const parents = new Set(
      edges
        .filter((edge) => edge.target === node.id && edge.kind === "intent")
        .map((edge) => nodeById.get(edge.source)?.parent),
    );
    if (parents.size === 1) node.parent = [...parents][0];
  }
  const known = new Set(nodes.map((node) => node.id));
  return {
    nodes,
    edges: edges.filter(
      (edge) => known.has(edge.source) && known.has(edge.target),
    ),
  };
}

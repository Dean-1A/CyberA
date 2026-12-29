// Read-only synthetic project at the scale a long investigation reaches:
// several SubGoals, each with 10+ Steps and 20+ Facts. Served only in DEV
// through lib/api.ts, never bundled into production views.
import type { Detail, Fact, Intent, Run, SubGoal } from "../../lib/types";

const id = "demo-investigation-scale";
const time = (minute: number) =>
  new Date(Date.UTC(2026, 8, 20, 3, minute)).toISOString();

const lines: {
  id: string;
  status: SubGoal["status"];
  description: string;
  criteria: string;
  summary: string;
  steps: number;
  open: number;
}[] = [
  {
    id: "sg001",
    status: "achieved",
    description: "梳理订单服务对外入口与鉴权方式",
    criteria: "列出全部订单相关接口及其鉴权依赖，并有请求样本支撑",
    summary:
      "已确认 14 个订单接口，均依赖网关下发的会话；管理端接口单独走内网。",
    steps: 6,
    open: 0,
  },
  {
    id: "sg002",
    status: "abandoned",
    description: "验证导出接口的 CSV 注入",
    criteria: "导出文件中出现未转义的公式前缀并能被表格软件执行",
    summary: "导出内容统一加前缀转义，三类字段均未复现；方向关闭。",
    steps: 4,
    open: 0,
  },
  {
    id: "sg003",
    status: "open",
    description: "确认订单详情接口的对象归属校验",
    criteria: "用账号 A 读取账号 B 的订单得到 B 的数据，或得到明确的拒绝证据",
    summary:
      "列表接口按用户过滤；详情接口对订单号只做格式校验，正在用第二个测试账号对照。",
    steps: 12,
    open: 4,
  },
  {
    id: "sg004",
    status: "open",
    description: "评估退款流程的状态机绕过",
    criteria: "在未支付或已退款状态下成功发起退款，并有服务端回执",
    summary:
      "退款申请接口不校验当前状态，审核接口校验；需要确认审核是否可被跳过。",
    steps: 11,
    open: 3,
  },
  {
    id: "sg005",
    status: "open",
    description: "检查优惠券叠加与并发领取",
    criteria: "同一账号获得超过上限的优惠券或叠加使用互斥券",
    summary: "",
    steps: 10,
    open: 5,
  },
];

const subgoals: SubGoal[] = [];
const intents: Intent[] = [];
const facts: Fact[] = [];
const runs: Run[] = [];
let fact = 0;
let step = 0;
let minute = 1;

const decideIds = ["d01", "d02", "d03", "d04", "d05", "d06", "d07"];
lines.forEach((line, lineIndex) => {
  const creator = decideIds[lineIndex];
  subgoals.push({
    id: line.id,
    goal_id: "g001",
    description: line.description,
    success_criteria: line.criteria,
    summary: line.summary || null,
    status: line.status,
    evidence_facts: [],
    created_by_run_id: creator,
    reason:
      line.status === "abandoned" ? "三类字段均已转义，没有可利用路径" : null,
    created_at: time(minute),
    updated_at: time(minute + 30),
  });
  const lineFacts: string[] = [];
  for (let index = 0; index < line.steps; index += 1) {
    step += 1;
    minute += 1;
    const stepId = `i${String(step).padStart(3, "0")}`;
    const done = index < line.steps - line.open;
    const produced: string[] = [];
    if (done) {
      for (let count = 0; count < 2; count += 1) {
        fact += 1;
        const factId = `f${String(fact).padStart(3, "0")}`;
        produced.push(factId);
        lineFacts.push(factId);
        facts.push({
          id: factId,
          claim: `${line.description}：第 ${index + 1} 项检查的观察 ${count + 1}（模拟）`,
          evidence: "合成请求与响应摘要，仅用于界面预览。",
          created_at: time(minute),
        } as Fact);
      }
    }
    const from =
      lineFacts.length > 2 ? [lineFacts[lineFacts.length - 3]] : ["origin"];
    intents.push({
      id: stepId,
      goal_id: "g001",
      sub_goal_id: line.id,
      description: `${line.description}：检查项 ${index + 1}，写清对象、请求和需要的对照证据。`,
      from_facts: from,
      to: produced[0] || null,
      produced,
      priority: done ? 5 : 8 - (index % 3),
      created_by_run_id:
        index < 3 ? creator : decideIds[(lineIndex + 2) % decideIds.length],
      created_at: time(minute),
      concluded_at: done ? time(minute + 1) : undefined,
      ...(done
        ? {}
        : index === line.steps - 1
          ? {}
          : { claimed_run_id: `run-${stepId}`, worker: "mock" }),
    } as Intent);
    if (!done && index !== line.steps - 1)
      runs.push({
        run_id: `run-${stepId}`,
        task_kind: "execute",
        work_ref: stepId,
        status: "running",
        event_count: 0,
        created_at: time(minute),
      });
  }
  if (line.status === "achieved")
    subgoals.at(-1)!.evidence_facts = lineFacts.slice(-2);
});

// Shapes a long investigation produces; each one stresses folding or layout.
const stepById = (stepId: string) =>
  intents.find((item) => item.id === stepId)!;
const subgoalById = (sgId: string) =>
  subgoals.find((item) => item.id === sgId)!;
// Cross-line evidence: refund work builds on an order-detail Fact.
stepById("i031").from_facts = ["f030"];
// Stage evidence on open lines (drawn only with the trace layer).
subgoalById("sg003").evidence_facts = ["f035", "f036"];
subgoalById("sg004").evidence_facts = ["f051"];
// A gated successor and a paused Step.
stepById("i033").depends_on = ["i032"];
Object.assign(stepById("i043"), {
  execution: {
    awaiting_replan: true,
    checkpoint: "需要第二个测试账号的登录态",
  },
});
// Abandoned closed work.
Object.assign(stepById("i036"), {
  execution: { abandoned: true, abandon_reason: "与 i035 重复" },
});
// One Fact proved by two lines.
stepById("i024").produced = [...(stepById("i024").produced || []), "f021"];
// Scope narrowed once.
subgoalById("sg003").revisions = [
  {
    at: time(40),
    run_id: "d03",
    reason: "原范围覆盖全部订单接口，与 Goal 重叠；收窄到详情接口",
    previous: { description: "确认订单相关接口的越权问题" },
  },
];
// A fresh line with no work yet and a long scope.
subgoals.push({
  id: "sg006",
  goal_id: "g001",
  description:
    "核实管理端接口是否可经网关绕过内网限制访问，包括导出、批量退款和用户冻结三类高危操作，并区分认证缺失与授权缺失两种成因",
  success_criteria:
    "从外网会话直接调用任一管理端接口得到业务响应，或得到网关拒绝的明确证据",
  summary: null,
  status: "open",
  evidence_facts: [],
  created_by_run_id: "d07",
  created_at: time(90),
  updated_at: time(90),
});
// Root work whose Fact feeds a line.
intents.push({
  id: "i045",
  goal_id: "g001",
  description: "从网关配置导出接口与鉴权映射表。",
  from_facts: ["origin"],
  to: "f063",
  produced: ["f063"],
  priority: 5,
  created_by_run_id: "d02",
  created_at: time(20),
  concluded_at: time(22),
} as Intent);
facts.push({
  id: "f063",
  claim: "网关映射表列出 14 个订单接口与 6 个管理端接口（模拟）",
  evidence: "合成网关配置摘要。",
  created_at: time(22),
} as Fact);
stepById("i039").from_facts = ["f063"];

decideIds.forEach((runId, index) => {
  runs.push({
    run_id: runId,
    task_kind: "decide",
    status: "succeeded",
    reason_cause: index === 0 ? undefined : "frontier",
    trigger_sources:
      index === 0
        ? [{ kind: "origin", id: "origin" }]
        : [{ kind: "fact", id: `f${String(index * 4).padStart(3, "0")}` }],
    result: {
      tool_name: "finish_decide",
      arguments: {
        summary: [
          "建立入口梳理与导出注入两条线，先摸清鉴权边界。",
          "导出注入三类字段均已转义，关闭该线；转向订单详情的对象归属。",
          "列表接口按用户过滤，详情接口疑似缺少归属校验，派发双账号对照。",
          "退款申请不校验状态，新建退款状态机调查线。",
          "优惠券领取接口存在并发窗口，新建优惠券调查线并行推进。",
          "订单详情对照仍缺第二账号的数据样本，续派并等待登录态。",
          "等待退款审核接口与优惠券并发结果，暂不新增工作。",
        ][index],
      },
    },
    event_count: 0,
    created_at: time(index * 12),
    finished_at: time(index * 12 + 2),
  } as Run);
});

intents.push({
  id: `i${String(step + 1).padStart(3, "0")}`,
  goal_id: "g001",
  description: "汇总已确认的入口清单，补充管理端接口的访问前提。",
  from_facts: ["f001"],
  to: null,
  produced: [],
  priority: 4,
  created_by_run_id: "d06",
  created_at: time(minute + 1),
  concluded_at: undefined,
} as Intent);

const detail: Detail = {
  project: {
    id,
    project_type: "dast",
    title: "MOCK · 订单服务调查（规模预览）",
    status: "paused",
    read_only: true,
    namespace: "模拟数据 · 未执行真实 Agent",
    capabilities: ["fact_graph"],
    created_at: time(0),
  },
  origin: {
    description:
      "模拟项目：用于预览多条调查线并行时的调查图。所有数据均为合成。",
  },
  phase: "solving",
  active_goal_id: "g001",
  goals: [
    {
      id: "g001",
      description:
        "评估订单服务的越权、业务逻辑与优惠滥用风险，给出可复现的结论。",
      status: "active",
      seed_facts: ["origin"],
      created_at: time(0),
    },
  ],
  subgoals,
  facts,
  intents,
  hints: [{ id: "h001", content: "优先看订单详情的越权。", creator: "user" }],
} as Detail;

export function mockScaleResponse(path: string, method = "GET"): unknown {
  if (method !== "GET") throw new Error("模拟项目只读，不会执行真实操作");
  const url = new URL(path, "http://mock.local");
  const base = `/projects/${id}`;
  if (url.pathname === base) return detail;
  if (url.pathname === `${base}/runs`) return { runs };
  if (/\/runs\/[^/]+\/events$/.test(url.pathname)) return { events: [] };
  throw new Error("不存在的模拟数据接口");
}

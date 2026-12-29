import type { Detail, Run } from "../../src/lib/types";

export const data: Detail = {
  project: {
    id: "fgs",
    project_type: "dast",
    title: "FGS",
    status: "active",
    capabilities: [],
    created_at: "2026-09-14",
  },
  active_goal_id: "g001",
  goals: [
    {
      id: "g001",
      description: "确认缺陷可复现",
      status: "active",
      seed_facts: [],
    },
  ],
  facts: [{ id: "f001", claim: "已确认观察" }],
  subgoals: [
    {
      id: "sg001",
      goal_id: "g001",
      description: "解释拒绝原因",
      status: "open",
      evidence_facts: [],
      created_by_run_id: "d1",
      created_at: "2026-09-14",
      updated_at: "2026-09-14",
    },
  ],
  intents: [
    {
      id: "i001",
      goal_id: "g001",
      description: "复核输入",
      sub_goal_id: "sg001",
      priority: 8,
      from_facts: ["origin"],
      to: null,
      produced: ["f001"],
      worker: "worker",
      created_at: "2026-09-14",
    },
    {
      id: "i002",
      goal_id: "g001",
      description: "恢复观察",
      priority: 2,
      from_facts: ["f001"],
      to: null,
      created_at: "2026-09-14",
      execution: { awaiting_replan: true, checkpoint: "等待新的输入" },
    },
    {
      id: "i003",
      goal_id: "g001",
      description: "被替代的方向",
      priority: 0,
      from_facts: ["origin"],
      to: null,
      produced: ["f001"],
      created_at: "2026-09-14",
      concluded_at: "2026-09-14",
      execution: {
        abandoned: true,
        awaiting_replan: true,
        abandon_reason: "已有方向覆盖",
      },
    },
  ],
};
export const runs: Run[] = [
  {
    run_id: "d1",
    task_kind: "decide",
    status: "succeeded",
    event_count: 3,
    result: {
      tool_name: "finish_decide",
      arguments: { summary: "建立两个方向" },
    },
    trigger_sources: [{ kind: "origin", id: "origin" }],
  },
  {
    run_id: "d2",
    task_kind: "decide",
    status: "running",
    event_count: 1,
    trigger_sources: [
      { kind: "fact", id: "f001" },
      { kind: "hint", id: "h001" },
    ],
  },
  {
    run_id: "e1",
    task_kind: "execute",
    work_ref: "i001",
    status: "running",
    event_count: 1,
  },
];

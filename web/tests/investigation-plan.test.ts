import { assert, describe, expect, it } from "vitest";
import {
  fgsGraph,
  fgsSteps,
  foldSubgoals,
  progressText,
  settleContainers,
  stepState,
  subgoalProgressById,
} from "../src/investigation/fgs-presentation";
import {
  cyberGraph,
  goalDecisionRun,
  livePhaseLabels,
  runOutputs,
} from "../src/domain/logic";

import { data, runs } from "./fixtures/fgs";

const withAuthors = {
  ...data,
  intents: data.intents!.map((step, index) => ({
    ...step,
    created_by_run_id: index === 0 ? "d1" : null,
  })),
};

describe("investigation graph entry point", () => {
  it.each([false, true])(
    "uses FGS with empty SubGoals and no Runs (trace=%s)",
    (trace) => {
      const detail = { ...data, subgoals: [] };
      const graph = cyberGraph(detail, [], trace);
      expect(graph).toEqual(fgsGraph(detail, [], trace));
      expect(graph.nodes.find((node) => node.id === "intent:i001")?.kind).toBe(
        "step",
      );
      expect(graph.nodes.some((node) => node.kind === "reason")).toBe(false);
    },
  );
  it.each([false, true])(
    "preserves FGS SubGoals and the trace switch (trace=%s)",
    (trace) => {
      const graph = cyberGraph(withAuthors, runs, trace);
      expect(graph).toEqual(fgsGraph(withAuthors, runs, trace));
      expect(graph.nodes.find((node) => node.id === "intent:i001")?.parent).toBe(
        "subgoal:sg001",
      );
      expect(graph.nodes.filter((node) => node.kind === "reason")).toHaveLength(
        trace ? 2 : 0,
      );
    },
  );
  it("hides the Decide trace by default", () => {
    expect(cyberGraph(withAuthors, runs)).toEqual(
      fgsGraph(withAuthors, runs, false),
    );
  });
});

describe("FGS work view", () => {
  it.each([false, true])(
    "uses containers rather than ownership arrows (trace=%s)",
    (trace) => {
      const graph = fgsGraph(data, runs, trace);
      expect(
        graph.nodes.find((node) => node.id === "intent:i001")?.parent,
      ).toBe("subgoal:sg001");
      expect(graph.edges.some((edge) => edge.kind === "scope")).toBe(false);
      expect(
        graph.edges.some((edge) => edge.id.startsWith("step-subgoal:")),
      ).toBe(false);
      expect(
        graph.edges.some(
          (edge) =>
            edge.source.startsWith("subgoal:") && edge.target === "goal",
        ),
      ).toBe(false);
      expect(graph.edges.some((edge) => edge.subgoalId)).toBe(false);
      expect(
        graph.nodes.find((node) => node.id === "subgoal:sg001")
          ?.evidenceFactIds,
      ).toEqual(data.subgoals![0].evidence_facts);
    },
  );
  it("carries a Step's title to its card and leaves older Steps without one", () => {
    const titled = {
      ...data,
      intents: data.intents!.map((intent, index) =>
        index === 0 ? { ...intent, title: "核对登录接口的越权" } : intent,
      ),
    };
    const steps = fgsGraph(titled, runs, false).nodes.filter(
      (node) => node.kind === "step",
    );
    expect(steps[0].title).toBe("核对登录接口的越权");
    expect(steps.slice(1).every((node) => node.title === undefined)).toBe(true);
  });
  it("does not label open SubGoal evidence as completion evidence in trace view", () => {
    const open = {
      ...data,
      subgoals: data.subgoals!.map((sg) => ({
        ...sg,
        status: "open" as const,
        evidence_facts: ["f001"],
      })),
    };
    const graph = fgsGraph(open, runs, true);
    expect(
      graph.edges.find((edge) => edge.id === "subgoal-evidence:sg001:f001")
        ?.label,
    ).toBe("阶段证据");
  });
  it("folds archived work without hiding evidence shared by a root Step", () => {
    const full = fgsGraph(data, runs);
    const folded = foldSubgoals(full, data, new Set(["sg001"]));
    expect(folded.nodes.some((node) => node.id === "intent:i001")).toBe(false);
    expect(folded.nodes.some((node) => node.id === "f001")).toBe(true);
    expect(folded.nodes.some((node) => node.id === "intent:i002")).toBe(true);
    const card = folded.nodes.find((node) => node.id === "subgoal:sg001");
    expect(card?.collapsed).toBe(true);
    expect(card?.label).toContain("双击展开");
    const visible = new Set(folded.nodes.map((node) => node.id));
    expect(
      folded.edges.every(
        (edge) => visible.has(edge.source) && visible.has(edge.target),
      ),
    ).toBe(true);
    expect(full.nodes.some((node) => node.id === "intent:i001")).toBe(true);
  });
  it("titles an expanded line so the graph can fold it back", () => {
    const expanded = foldSubgoals(fgsGraph(data, runs), data, new Set());
    const line = expanded.nodes.find((node) => node.id === "subgoal:sg001");
    expect(line?.collapsed).toBeUndefined();
    expect(line?.label).toMatch(/双击折叠$/);
  });
  it("hides exclusive facts with their branch and restores them on expand", () => {
    const isolated = { ...data, intents: [data.intents![0]] };
    const full = fgsGraph(isolated, runs);
    expect(
      foldSubgoals(full, isolated, new Set(["sg001"])).nodes.some(
        (node) => node.id === "f001",
      ),
    ).toBe(false);
    expect(
      foldSubgoals(full, isolated, new Set()).nodes.some(
        (node) => node.id === "f001",
      ),
    ).toBe(true);
  });
  it("shows Decide nodes in the graph with persisted authorship edges", () => {
    const graph = fgsGraph(withAuthors, runs, true);
    const reason = graph.nodes.filter((node) => node.kind === "reason");
    expect(reason.map((node) => node.id)).toEqual(["reason:d1", "reason:d2"]);
    expect(graph.edges).toContainEqual(
      expect.objectContaining({
        source: "reason:d1",
        target: "intent:i001",
        label: "派生",
      }),
    );
    expect(graph.edges).toContainEqual(
      expect.objectContaining({
        source: "reason:d1",
        target: "subgoal:sg001",
        label: "建立子目标",
      }),
    );
    // Steps without persisted authorship never get an inferred edge.
    expect(graph.edges.some((edge) => edge.id === "step-author:i002")).toBe(
      false,
    );
  });
  it("links an achieved Goal to the Decide that submitted completion", () => {
    const completed = {
      ...data,
      goals: [
        {
          ...data.goals![0],
          status: "achieved",
          achieved_via_intent_id: "i004",
        },
      ],
      intents: [
        ...data.intents!,
        {
          id: "i004",
          goal_id: "g001",
          description: "完成目标",
          from_facts: ["f001"],
          to: "goal",
          created_by_run_id: "d1",
          created_at: "2026-09-14",
        },
      ],
    };
    const completion = completed.intents.at(-1)!;
    for (const trace of [false, true]) {
      const graph = cyberGraph(completed, runs, trace);
      expect(
        graph.nodes.some((node) =>
          ["goal_decision", "intent_open"].includes(node.kind),
        ),
      ).toBe(false);
      expect(graph.nodes.find((node) => node.id === "intent:i001")?.kind).toBe(
        "step",
      );
      expect(graph.edges).toContainEqual(
        expect.objectContaining({
          source: "f001",
          target: "goal",
          label: "完成依据",
        }),
      );
    }
    expect(goalDecisionRun(completion, runs)?.run_id).toBe("d1");
    expect(fgsGraph(completed, runs, true).edges).toContainEqual(
      expect.objectContaining({
        source: "reason:d1",
        target: "goal",
        label: "提交完成",
        intentId: "i004",
      }),
    );
    expect(
      fgsGraph(completed, runs).edges.some(
        (edge) => edge.id === "goal-completed:i004",
      ),
    ).toBe(false);
    const manual = {
      ...completed,
      intents: completed.intents.map((i) =>
        i.id === "i004" ? { ...i, created_by_run_id: null } : i,
      ),
    };
    expect(
      fgsGraph(manual, runs, true).edges.some(
        (edge) => edge.id === "goal-completed:i004",
      ),
    ).toBe(false);
  });
  it("draws Decide in-edges only from committed trigger sources", () => {
    const graph = fgsGraph(withAuthors, runs, true);
    expect(graph.edges).toContainEqual(
      expect.objectContaining({
        source: "origin",
        target: "reason:d1",
        label: "启动",
      }),
    );
    expect(graph.edges).toContainEqual(
      expect.objectContaining({
        source: "f001",
        target: "reason:d2",
        label: "新事实",
      }),
    );
    // Hint ids are not graph nodes: the known-set filter drops them.
    expect(graph.edges.some((edge) => edge.source === "h001")).toBe(false);
  });
  it("numbers Decide nodes in run order so labels stay stable across polling", () => {
    const graph = fgsGraph(withAuthors, runs, true);
    const labels = graph.nodes
      .filter((node) => node.kind === "reason")
      .map((node) => node.label);
    expect(labels[0].startsWith("Decide 1")).toBe(true);
    expect(labels[1].startsWith("Decide 2")).toBe(true);
  });
  it("keeps abandoned Steps separate from completed Steps and preserves their evidence", () => {
    const graph = fgsGraph(data, runs);
    expect(stepState(data.intents![2], runs)).toBe("abandoned");
    expect(graph.nodes.find((node) => node.id === "intent:i003")?.state).toBe(
      "abandoned",
    );
    expect(graph.edges).toContainEqual(
      expect.objectContaining({ source: "intent:i003", target: "f001" }),
    );
    expect(graph.nodes.find((node) => node.id === "intent:i002")?.state).toBe(
      "paused",
    );
  });
  it("does not color queued or failed-to-start work as running", () => {
    expect(
      stepState(data.intents![0], [{ ...runs[2], status: "queued" }]),
    ).toBe("ready");
    expect(
      stepState(data.intents![0], [{ ...runs[2], status: "create_error" }]),
    ).toBe("blocked");
    expect(
      stepState(data.intents![0], [
        { ...runs[2], status: "result_committing" },
      ]),
    ).toBe("settling");
  });
  it("shows an in-flight conclusion as settling rather than exploration or completion", () => {
    expect(
      stepState(data.intents![0], [
        { ...runs[2], task_kind: "execute_conclude" },
      ]),
    ).toBe("settling");
  });
  it("filters other Goals and orders the queue by actual priority", () => {
    const value = {
      ...data,
      intents: [
        data.intents![1],
        data.intents![0],
        { ...data.intents![0], id: "old", goal_id: "old-goal", priority: 99 },
      ],
    };
    expect(fgsSteps(value).map((step) => step.id)).toEqual(["i001", "i002"]);
  });
  it("draws a waiting edge until the predecessor Step is concluded", () => {
    const waiting = {
      ...data,
      intents: [
        { ...data.intents![0], concluded_at: undefined, claimed_run_id: "run" },
        {
          ...data.intents![1],
          depends_on: ["i001"],
          concluded_at: undefined,
          claimed_run_id: null,
          worker: undefined,
          execution: undefined,
        },
      ],
    };
    const blocked = fgsGraph(waiting, []);
    expect(blocked.edges).toContainEqual(
      expect.objectContaining({
        id: "depends:i002:i001",
        source: "intent:i001",
        target: "intent:i002",
        label: "等待",
        status: "waiting",
      }),
    );
    expect(blocked.nodes.find((node) => node.id === "intent:i002")?.state).toBe(
      "gated",
    );
    const released = fgsGraph(
      {
        ...waiting,
        intents: [
          { ...waiting.intents[0], concluded_at: "done", claimed_run_id: null },
          waiting.intents[1],
        ],
      },
      [],
    );
    expect(
      released.edges.find((edge) => edge.id === "depends:i002:i001"),
    ).toMatchObject({ label: "已满足", status: "satisfied" });
    expect(released.nodes.find((node) => node.id === "intent:i002")?.state).toBe(
      "ready",
    );
  });
  it("shows the actual Decide summary and does not invent a Conclude for yielded Decide", () => {
    expect(runOutputs(runs[0], data)).toEqual([
      { kind: "summary", id: "Decide", text: "建立两个方向" },
    ]);
    expect(livePhaseLabels([{ ...runs[1], status: "yielded" }])).toEqual([]);
    expect(livePhaseLabels([runs[1]])).toEqual([
      { kind: "reason", text: "Decide 规划中" },
    ]);
  });
});


describe("folded SubGoal cards", () => {
  it("summarise the line's progress on the card", () => {
    const progress = subgoalProgressById(data, runs).get("sg001");
    assert.isDefined(progress);
    expect(progress).toEqual({
      steps: 1,
      active: 1,
      completed: 0,
      abandoned: 0,
      facts: 1,
    });
    expect(progressText(progress)).toBe("在途 1 · 已收口 0/1 · 事实 1");
    const folded = foldSubgoals(fgsGraph(data, runs), data, new Set(["sg001"]), runs);
    expect(
      folded.nodes.find((node) => node.id === "subgoal:sg001")?.label,
    ).toBe("sg001 · 开放中 · 双击展开\n在途 1 · 已收口 0/1 · 事实 1");
  });
  it("lift relations of hidden work onto the card", () => {
    const folded = foldSubgoals(
      fgsGraph(withAuthors, runs, true),
      withAuthors,
      new Set(["sg001"]),
      runs,
    );
    expect(folded.edges).toContainEqual(
      expect.objectContaining({
        source: "origin",
        target: "subgoal:sg001",
        label: "依据",
        subgoalId: "sg001",
      }),
    );
    expect(folded.edges).toContainEqual(
      expect.objectContaining({
        source: "reason:d1",
        target: "subgoal:sg001",
        label: "建立子目标 · 派生",
      }),
    );
    // f001 stays visible for the root Step, produced by the folded line.
    expect(folded.edges).toContainEqual(
      expect.objectContaining({ source: "subgoal:sg001", target: "f001" }),
    );
  });
  it("merge repeated relations into one counted edge", () => {
    const twin = {
      ...data,
      intents: [
        ...data.intents!,
        { ...data.intents![0], id: "i004", produced: [] },
      ],
    };
    const folded = foldSubgoals(fgsGraph(twin, runs), twin, new Set(["sg001"]), runs);
    const lifted = folded.edges.filter(
      (edge) => edge.source === "origin" && edge.target === "subgoal:sg001",
    );
    expect(lifted).toHaveLength(1);
    expect(lifted[0].label).toBe("依据 ×2");
  });
});


describe("expanded SubGoal containers", () => {
  it("never attach an edge to the container border", () => {
    const graph = settleContainers(fgsGraph(withAuthors, runs, true));
    expect(
      graph.edges.some(
        (edge) =>
          edge.source === "subgoal:sg001" || edge.target === "subgoal:sg001",
      ),
    ).toBe(false);
    // The Step authorship stays visible.
    expect(graph.edges).toContainEqual(
      expect.objectContaining({ source: "reason:d1", target: "intent:i001" }),
    );
  });
  it("move a Decide whose work is inside one line into that container", () => {
    const graph = settleContainers(fgsGraph(withAuthors, runs, true));
    expect(graph.nodes.find((node) => node.id === "reason:d1")?.parent).toBe(
      "subgoal:sg001",
    );
    const spread = {
      ...withAuthors,
      intents: withAuthors.intents!.map((step) =>
        step.id === "i002" ? { ...step, created_by_run_id: "d1" } : step,
      ),
    };
    const across = settleContainers(fgsGraph(spread, runs, true));
    expect(
      across.nodes.find((node) => node.id === "reason:d1")?.parent,
    ).toBeUndefined();
  });
  it("leave folded cards connected and merge parallel relations", () => {
    const folded = settleContainers(
      foldSubgoals(fgsGraph(withAuthors, runs, true), withAuthors, new Set(["sg001"]), runs),
    );
    const decideToCard = folded.edges.filter(
      (edge) => edge.source === "reason:d1" && edge.target === "subgoal:sg001",
    );
    expect(decideToCard).toHaveLength(1);
    expect(decideToCard[0].label).toBe("建立子目标 · 派生");
  });
});


describe("Decide dispatch into an expanded line", () => {
  const busy = {
    ...withAuthors,
    intents: [
      ...withAuthors.intents!.map((step) =>
        step.id === "i002" ? { ...step, created_by_run_id: "d1" } : step,
      ),
      ...["i004", "i005"].map((id) => ({
        ...data.intents![0],
        id,
        produced: [],
        worker: undefined,
        created_by_run_id: "d1",
      })),
    ],
  };
  it("bundles several dispatch edges from an outside Decide", () => {
    const graph = settleContainers(fgsGraph(busy, runs, true));
    expect(
      graph.nodes.find((node) => node.id === "reason:d1")?.parent,
    ).toBeUndefined();
    const into = graph.edges.filter(
      (edge) =>
        edge.source === "reason:d1" &&
        graph.nodes.find((node) => node.id === edge.target)?.parent ===
          "subgoal:sg001",
    );
    expect(into).toHaveLength(1);
    expect(into[0]).toMatchObject({
      target: "intent:i001",
      label: "派生 ×3",
      runId: "d1",
      description: "i001、i004、i005",
    });
    expect(into[0].intentId).toBeUndefined();
    // Work outside the container keeps its own edge.
    expect(graph.edges).toContainEqual(
      expect.objectContaining({ source: "reason:d1", target: "intent:i002" }),
    );
  });
  it("keeps individual edges below the bundling threshold", () => {
    const light = {
      ...busy,
      intents: busy.intents.filter((step) => step.id !== "i005"),
    };
    const graph = settleContainers(fgsGraph(light, runs, true));
    expect(
      graph.edges.filter(
        (edge) => edge.source === "reason:d1" && edge.label === "派生",
      ),
    ).toHaveLength(3);
  });
});

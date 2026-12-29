import { describe, expect, it } from "vitest";
import {
  cyberNodePresentation,
  lifecyclePalette,
} from "../src/graph/cyber-node-presentation";

const visual = (kind: string, status: string) =>
  cyberNodePresentation({ id: "n", label: "n", kind, status });

describe("Cyber graph node presentation", () => {
  it("uses the same blue for active Decide and Step, never yellow", () => {
    const decide = visual("reason", "running");
    const step = visual("step", "running");
    expect(decide.stateFill).toBe(lifecyclePalette.running.fill);
    expect(decide.stateFill).toBe(step.stateFill);
    expect(decide.stateLine).toBe(step.stateLine);
    expect(decide.nodeShape).toBe("diamond");
    expect(step.nodeShape).toBe("round-rectangle");
    expect(visual("step", "settling").lifecycle).toBe("running");
  });
  it("distinguishes success, failure, waiting, queued and stopped without overstating results", () => {
    expect(visual("reason", "succeeded").stateFill).toBe(
      visual("step", "completed").stateFill,
    );
    expect(visual("reason", "failed").stateFill).toBe(
      visual("step", "blocked").stateFill,
    );
    expect(visual("reason", "queued").lifecycle).toBe("idle");
    expect(visual("reason", "cancelled").lifecycle).toBe("stopped");
    expect(visual("reason", "yielded").lifecycle).toBe("waiting");
    expect(visual("step", "paused").lifecycle).toBe("replanning");
    expect(visual("step", "abandoned").stateBorderStyle).toBe("dashed");
    expect(visual("reason", "create_error").lifecycle).toBe("failed");
  });
  it("distinguishes replanning from waiting for predecessors", () => {
    const paused = cyberNodePresentation({
      id: "paused", label: "待重新规划", kind: "step", state: "paused",
    });
    const gated = cyberNodePresentation({
      id: "gated", label: "等待前序", kind: "step", state: "gated",
    });
    expect(paused.stateFill).toBe(lifecyclePalette.replanning.fill);
    expect(gated.stateFill).toBe(lifecyclePalette.waiting.fill);
    expect(paused.stateFill).not.toBe(gated.stateFill);
    expect(paused.stateLine).not.toBe(gated.stateLine);
    expect(paused.stateText).not.toBe(gated.stateText);
    expect(paused.nodeShape).toBe(gated.nodeShape);
  });
  it("does not assign a runtime status to evidence or open objectives", () => {
    expect(visual("fact", "running").lifecycle).toBe("idle");
    expect(visual("fact", "running").nodeShape).toBe("cut-rectangle");
    expect(visual("subgoal", "open").lifecycle).toBe("idle");
    expect(visual("goal", "active").lifecycle).toBe("idle");
    expect(visual("subgoal", "achieved").lifecycle).toBe("completed");
  });
  it("keeps the start and main goal distinct from subgoals at every status", () => {
    const origin = visual("origin", "");
    const goal = visual("goal", "achieved");
    const subgoal = visual("subgoal", "achieved");
    expect([origin.nodeShape, goal.nodeShape, subgoal.nodeShape]).toEqual([
      "ellipse",
      "round-tag",
      "round-hexagon",
    ]);
    expect(origin.stateFill).toBe("#0f766e");
    expect(goal.stateFill).toBe("#9f1239");
    expect(subgoal.stateFill).toBe(lifecyclePalette.completed.fill);
  });
});

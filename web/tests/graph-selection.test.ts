import { describe, expect, it } from "vitest";
import { selectionContext } from "../src/graph/graph-selection";
import type { GraphData } from "../src/lib/types";

const graph: GraphData = {
  nodes: [
    {
      id: "sg",
      kind: "subgoal",
      label: "branch",
      evidenceFactIds: ["evidence"],
    },
    { id: "a", kind: "step", label: "a", parent: "sg" },
    { id: "f", kind: "fact", label: "f", parent: "sg" },
    { id: "b", kind: "step", label: "b" },
    { id: "other", kind: "fact", label: "other" },
    { id: "evidence", kind: "fact", label: "evidence" },
  ],
  edges: [
    { id: "af", source: "a", target: "f", label: "产出" },
    { id: "fb", source: "f", target: "b", label: "依据" },
    { id: "bo", source: "b", target: "other", label: "产出" },
  ],
};

describe("Cyber graph selection", () => {
  it("highlights only a Step's direct evidence context and its group", () => {
    expect(selectionContext(graph, { type: "node", id: "a" })).toEqual(
      new Set(["a", "af", "f", "sg"]),
    );
  });
  it("highlights a Fact's producer and consumers, not downstream facts", () => {
    expect(selectionContext(graph, { type: "node", id: "f" })).toEqual(
      new Set(["f", "af", "a", "fb", "b", "sg"]),
    );
  });
  it("highlights a SubGoal's work and stage evidence without traversing other work", () => {
    expect(selectionContext(graph, { type: "node", id: "sg" })).toEqual(
      new Set(["sg", "a", "f", "af", "evidence"]),
    );
  });
  it("highlights an edge and both ends", () => {
    expect(selectionContext(graph, { type: "edge", id: "fb" })).toEqual(
      new Set(["fb", "f", "b", "sg"]),
    );
  });
  it("clears context when deselected or selection disappears on refresh", () => {
    expect(selectionContext(graph).size).toBe(0);
    expect(selectionContext(graph, { type: "node", id: "missing" }).size).toBe(
      0,
    );
  });
});

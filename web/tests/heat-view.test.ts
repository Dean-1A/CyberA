import { describe, expect, it } from "vitest";
import { coldCardOf, markColdSteps } from "../src/investigation/heat-presentation";
import type { GraphData, HeatProjection } from "../src/lib/types";

const projection: HeatProjection = {
  view_version: "v1",
  hot_steps: ["i002"],
  hot_facts: ["f001"],
  heat_reasons: { f001: ["新步骤 i002 引用"] },
  cold_cards: [
    {
      branch_key: "step:i001",
      member_step_ids: ["i001"],
      member_fact_ids: ["f001"],
      title: "87/87 匿名对照",
      summary: "87/87 软401",
      conditions: ["匿名"],
      gaps: ["登录对象授权未测"],
      source_refs: [{ kind: "fact", id: "f001" }],
      status: "valid",
      invalid_reasons: [],
    },
  ],
};
const graph: GraphData = {
  nodes: [
    { id: "intent:i001", kind: "step", label: "i001" },
    { id: "intent:i002", kind: "step", label: "i002" },
    { id: "f001", kind: "fact", label: "f001" },
  ],
  edges: [
    {
      id: "source",
      source: "f001",
      target: "intent:i002",
      label: "依据",
      kind: "source",
    },
    {
      id: "product",
      source: "intent:i001",
      target: "f001",
      label: "产出",
      kind: "product",
    },
  ],
};
describe("cold Step marks", () => {
  it("keeps every node and edge and marks only cold Steps", () => {
    const before = JSON.stringify(graph);
    const marked = markColdSteps(graph, projection);
    expect(marked.nodes.map((node) => node.id)).toEqual(
      graph.nodes.map((node) => node.id),
    );
    expect(marked.edges).toEqual(graph.edges);
    expect(marked.nodes.map((node) => [node.label, node.cold])).toEqual([
      ["i001 · 冷", true],
      ["i002", undefined],
      ["f001", undefined],
    ]);
    expect(JSON.stringify(graph)).toBe(before);
  });
  it("marks a stale summary the same way, on the first label line only", () => {
    const stale: HeatProjection = {
      ...projection,
      cold_cards: [{ ...projection.cold_cards[0], status: "stale" }],
    };
    const lined = {
      ...graph,
      nodes: [{ ...graph.nodes[0], label: "i001 · P1 · 已完成\n重试 2" }],
    };
    expect(markColdSteps(lined, stale).nodes[0]).toMatchObject({
      cold: true,
      label: "i001 · P1 · 已完成 · 冷\n重试 2",
    });
  });
  it("finds the card a Step is summarised by", () => {
    expect(coldCardOf(projection, "i001")?.branch_key).toBe("step:i001");
    expect(coldCardOf(projection, "i002")).toBeUndefined();
    expect(coldCardOf(undefined, "i001")).toBeUndefined();
  });
});

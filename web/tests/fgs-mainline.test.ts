import { describe, expect, it } from "vitest";
import { fgsGraph, mainlineGraph } from "../src/investigation/fgs-presentation";
import type { Detail, Intent } from "../src/lib/types";

import { data as base } from "./fixtures/fgs";

const step = (id: string, from_facts: string[], extra: Partial<Intent> = {}): Intent => ({
  id,
  goal_id: "g001",
  description: `${id} 方向`,
  priority: 1,
  from_facts,
  to: null,
  created_at: "2026-09-14",
  ...extra,
});

// m001 is seed material; i002 produces both f002 and the withdrawn f003.
const data: Detail = {
  ...base,
  subgoals: [],
  facts: [
    { id: "m001", claim: "材料", created_at: "2026-09-14T00:00:00Z" },
    { id: "f001", claim: "一", created_at: "2026-09-14T01:00:00Z" },
    { id: "f002", claim: "二", created_at: "2026-09-14T02:00:00Z" },
    {
      id: "f003",
      claim: "三",
      created_at: "2026-09-14T03:00:00Z",
      withdrawn_at: "2026-09-14T04:00:00Z",
    },
  ],
  intents: [
    step("i001", ["origin"], { produced: ["f001"], title: "复核输入" }),
    step("i002", ["f001"], { produced: ["f002", "f003"] }),
    step("i003", ["f001", "f002", "f003"]),
    step("i004", ["m001"]),
    step("c001", ["f002", "f003"], { to: "goal" }),
  ],
};

describe("FGS main line", () => {
  const graph = mainlineGraph(fgsGraph(data, []), data);
  const basisOf = (id: string) =>
    graph.edges.filter((edge) => edge.target === `intent:${id}`);

  it("draws Steps without Fact nodes", () => {
    expect(graph.nodes.some((node) => node.kind === "fact")).toBe(false);
    const ids = new Set(graph.nodes.map((node) => node.id));
    expect(
      graph.edges.every((edge) => ids.has(edge.source) && ids.has(edge.target)),
    ).toBe(true);
  });

  it("hangs each Step off the producer of its newest live basis", () => {
    expect(basisOf("i001").map((edge) => edge.source)).toEqual(["origin"]);
    expect(basisOf("i002").map((edge) => edge.source)).toEqual(["intent:i001"]);
    // f003 is newer but withdrawn, so f002's producer carries the line.
    expect(basisOf("i003").map((edge) => edge.source)).toEqual(["intent:i002"]);
    expect(basisOf("i003")[0].description).toBe(
      "主依据 f002；全部依据 f001、f002、f003",
    );
    // Seed material has no producer and stays on the origin.
    expect(basisOf("i004").map((edge) => edge.source)).toEqual(["origin"]);
  });

  it("puts the title and Fact counts on the Step card", () => {
    const card = (id: string) =>
      graph.nodes.find((node) => node.id === `intent:${id}`);
    expect(card("i001")?.title).toBe("复核输入");
    expect(card("i001")?.footnote).toBe("依据 0 · 产出 1");
    expect(card("i002")?.footnote).toBe("依据 1 · 产出 2");
    expect(card("i003")?.footnote).toBe("依据 3 · 产出 0");
  });

  it("moves closing evidence to the producer and counts repeats", () => {
    const closing = graph.edges.filter((edge) => edge.target === "goal");
    expect(closing).toHaveLength(1);
    expect(closing[0]).toMatchObject({
      source: "intent:i002",
      label: "完成依据 ×2",
    });
  });
});

describe("Facts opened on the main line", () => {
  const all = fgsGraph(data, []);
  const graph = mainlineGraph(all, data, new Set(["i002"]));
  const facts = graph.nodes.filter((node) => node.kind === "fact");

  it("draws only the opened Step's products, as they look in the full graph", () => {
    expect(facts.map((node) => node.id)).toEqual(["f002", "f003"]);
    expect(facts[1]).toEqual(all.nodes.find((node) => node.id === "f003"));
    expect(
      graph.edges
        .filter((edge) => edge.id.startsWith("product:"))
        .map((edge) => [edge.source, edge.target]),
    ).toEqual([
      ["intent:i002", "f002"],
      ["intent:i002", "f003"],
    ]);
  });

  it("marks which producing Steps are open", () => {
    const card = (id: string) =>
      graph.nodes.find((node) => node.id === `intent:${id}`);
    expect(card("i002")?.factsOpen).toBe(true);
    expect(card("i001")?.factsOpen).toBe(false);
    // A Step that produced nothing has no Facts to show.
    expect(card("i003")?.factsOpen).toBeUndefined();
  });
});

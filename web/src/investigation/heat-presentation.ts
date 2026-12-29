import type { ColdCard, GraphData, HeatProjection } from "../lib/types";

/** The cold card the Agent sees in place of this Step, if any. */
export const coldCardOf = (
  projection: HeatProjection | null | undefined,
  stepId: string,
): ColdCard | undefined =>
  projection?.cold_cards.find((card) => card.member_step_ids.includes(stepId));

// A cold Step stays on the graph as itself; its card only says that the Agent
// now reads a summary of it. Whether that summary still holds is in its details.
export function markColdSteps(
  graph: GraphData,
  projection: HeatProjection,
): GraphData {
  const cold = new Set(
    projection.cold_cards.flatMap((card) =>
      card.member_step_ids.map((id) => `intent:${id}`),
    ),
  );
  if (!cold.size) return graph;
  return {
    ...graph,
    nodes: graph.nodes.map((node) =>
      cold.has(node.id)
        ? {
            ...node,
            cold: true,
            label: node.label.replace(/^[^\n]*/, (line) => `${line} · 冷`),
          }
        : node,
    ),
  };
}

import type { GraphData, Selection } from "../lib/types";

/** One-hop evidence context, not transitive reachability through the whole graph. */
export function selectionContext(
  graph: GraphData,
  selected?: Selection,
): Set<string> {
  const active = new Set<string>();
  if (!selected) return active;
  const node = graph.nodes.find((item) => item.id === selected.id);
  const edge = graph.edges.find((item) => item.id === selected.id);
  if (selected.type === "edge") {
    if (!edge) return active;
    [edge.id, edge.source, edge.target].forEach((id) => active.add(id));
  } else {
    if (!node) return active;
    active.add(node.id);
    const seeds = new Set([node.id]);
    if (node.kind === "subgoal") {
      graph.nodes
        .filter((item) => item.parent === node.id)
        .forEach((item) => {
          active.add(item.id);
          if (item.kind === "step") seeds.add(item.id);
        });
      node.evidenceFactIds?.forEach((id) => active.add(id));
    }
    graph.edges.forEach((item) => {
      if (seeds.has(item.source) || seeds.has(item.target))
        [item.id, item.source, item.target].forEach((id) => active.add(id));
    });
  }
  // Keep containing groups readable without expanding to their other children.
  graph.nodes.forEach((item) => {
    if (!active.has(item.id)) return;
    if (item.parent) active.add(item.parent);
  });
  return active;
}

import type { GraphNode } from "../lib/types";

// Lifecycle owns color; node kind owns shape. Evidence is not a running task.
export const lifecyclePalette = {
  idle: { fill: "#f8fafc", line: "#94a3b8", text: "#475569" },
  running: { fill: "#dbeafe", line: "#3b82f6", text: "#1e40af" },
  completed: { fill: "#e4f4e9", line: "#16a34a", text: "#166534" },
  waiting: { fill: "#ede9fe", line: "#8b5cf6", text: "#6d28d9" },
  replanning: { fill: "#ffedd5", line: "#f97316", text: "#9a3412" },
  failed: { fill: "#fee2e2", line: "#dc2626", text: "#991b1b" },
  stopped: { fill: "#f1f5f9", line: "#94a3b8", text: "#64748b" },
};
type Lifecycle = keyof typeof lifecyclePalette;
const states: Record<string, Lifecycle> = {
  running: "running",
  provisioning: "running",
  result_committing: "running",
  settling: "running",
  succeeded: "completed",
  completed: "completed",
  achieved: "completed",
  paused: "replanning",
  gated: "waiting",
  yielded: "waiting",
  failed: "failed",
  blocked: "failed",
  create_error: "failed",
  cancelled: "stopped",
  abandoned: "stopped",
};
const shapes: Record<string, string> = {
  origin: "ellipse",
  fact: "cut-rectangle",
  goal: "round-tag",
  reason: "diamond",
  step: "round-rectangle",
  subgoal: "round-hexagon",
};

export function cyberNodePresentation(node: GraphNode) {
  const lifecycle: Lifecycle = ["origin", "fact"].includes(node.kind)
    ? "idle"
    : states[node.state || node.status || ""] || "idle";
  // Open objectives are blue even when no worker is currently running.
  const palette =
    node.kind === "subgoal" && node.status === "open"
      ? lifecyclePalette.running
      : lifecyclePalette[lifecycle];
  const anchor =
    node.kind === "origin"
      ? { fill: "#0f766e", line: "#115e59", text: "#ffffff" }
      : node.kind === "goal"
        ? { fill: "#9f1239", line: "#881337", text: "#ffffff" }
        : undefined;
  return {
    lifecycle,
    stateFill:
      anchor?.fill ||
      (node.kind === "fact" ? "#e8eef6" : palette.fill),
    stateLine: anchor?.line || palette.line,
    stateText: anchor?.text || palette.text,
    stateBorderStyle:
      lifecycle === "stopped" ||
      (["reason", "step"].includes(node.kind) && lifecycle === "idle")
        ? "dashed"
        : "solid",
    stateBorderWidth: anchor ? 2.5 : lifecycle === "running" ? 2.5 : 1.5,
    nodeShape: shapes[node.kind] || "round-rectangle",
  };
}

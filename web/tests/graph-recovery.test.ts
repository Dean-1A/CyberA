import { describe, expect, it } from "vitest";
import { fgsGraph } from "../src/investigation/fgs-presentation";
import type { Run } from "../src/lib/types";
import { data } from "./fixtures/fgs";

const detail = { ...data, intents: [{ ...data.intents![0], worker: undefined }] };
const run = (partial: Partial<Run> = {}): Run => ({
  run_id: "project/g001/execute/i001",
  task_kind: "execute", work_ref: "i001", status: "failed", event_count: 0,
  created_at: "2026-11-03T10:00:00Z", ...partial,
});
const step = (runs: Run[]) => fgsGraph(detail, runs).nodes.find(n => n.id === "intent:i001")!;

describe("FGS retry and session markers", () => {
  it("keeps the latest retry marker short without hiding failure", () => {
    const current = run({ run_id: "project/g001/execute/i001/retry-7", resumed_from_session: true, created_at: "2026-11-03T11:00:00Z" });
    const node = step([current, run()]);
    expect(node.label).toContain("\n重试 7");
    expect(node.label).not.toContain("续接");
    expect(node.label).not.toContain("已恢复");
    expect(node.status).toBe("blocked");
  });
  it("marks queued retry without claiming that its session has already resumed", () => {
    const node = step([run(), run({ run_id: "project/g001/execute/i001/retry-1", status: "queued", created_at: "2026-11-03T11:00:00Z" })]);
    expect(node.label).toContain("\n重试 1");
    expect(node.label).not.toContain("已恢复原会话");
    expect(node.status).toBe("ready");
  });
  it("does not inherit the historical retry marker when newer work has a new session", () => {
    const node = step([run({ run_id: "project/g001/execute/i001/retry-2", resumed_from_session: true }), run({ run_id: "project/g001/execute/i001/segment-1", status: "running", created_at: "2026-11-03T11:00:00Z" })]);
    expect(node.label).not.toContain("重试");
    expect(node.label).not.toContain("已恢复原会话");
    expect(node.status).toBe("running");
  });
  it("does not mistake parent lineage or a segment for retry", () => {
    const node = step([run({ run_id: "project/g001/execute_conclude/i001/segment-1", task_kind: "execute_conclude", status: "running", parent_run_ids: ["project/g001/execute/i001"] })]);
    expect(node.label).not.toContain("重试");
    expect(node.label).not.toContain("已恢复原会话");
  });
  it("leaves non-retry session details to the inspector", () => {
    const label = step([run({ resumed_from_session: true })]).label;
    expect(label).not.toContain("已恢复原会话");
    expect(label).not.toContain("重试");
  });
  it("marks retried Decide nodes in trace view", () => {
    const planning = run({ run_id: "project/g001/decide/42/retry-3", work_ref: "decide", task_kind: "decide", resumed_from_session: true });
    const node = fgsGraph(detail, [planning], true).nodes.find(n => n.kind === "reason")!;
    expect(node.label).toContain("\n重试 3");
    expect(node.label).not.toContain("已恢复原会话");
    expect(node.status).toBe("failed");
  });
});

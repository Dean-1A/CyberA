import { beforeEach, expect, it, vi } from "vitest";

// Hook-level polling, creation and unmount behaviour runs in tests/browser/durable-report.spec.ts.
const apiMock = vi.hoisted(() => vi.fn());
vi.mock("../src/lib/api", () => ({ api: apiMock, projectPath: (id: string, suffix = "") => `/projects/${id}${suffix ? "/" + suffix : ""}` }));
import { fetchReportEvents, reportProgress, type ReportRun } from "../src/investigation/products/useReportRun";
import { reportSteps } from "../src/investigation/products/report-state";
import type { RunEvent } from "../src/lib/types";

const run: ReportRun = { id: "a".repeat(32), run_id: `p/report/${"a".repeat(32)}`, status: "running", model_id: "background-model", elapsed: 72, markdown: "" };
const event = (id: number, extra: Partial<RunEvent> = {}): RunEvent => ({ id, seq: id, attempt: 1, kind: "status", content: "", recorded_at: "", ...extra });
beforeEach(() => apiMock.mockReset());

it("reads the generic Run events and resumes from the durable cursor, not the event count", async () => {
  const full = Array.from({ length: 200 }, (_, index) => event(9001 + index));
  apiMock.mockImplementation(async (path: string) => path.includes("since=0") ? { events: full } : { events: [event(9300)] });
  const events = await fetchReportEvents("p", run.run_id, []);
  expect(apiMock.mock.calls.map(([path]) => path)).toEqual([
    `/projects/p/runs/${encodeURIComponent(run.run_id)}/events?since=0&limit=200`,
    `/projects/p/runs/${encodeURIComponent(run.run_id)}/events?since=9200&limit=200`,
  ]);
  expect(events).toHaveLength(201);
  apiMock.mockClear();
  apiMock.mockResolvedValue({ events: [] });
  expect(await fetchReportEvents("p", run.run_id, events)).toEqual(events);
  expect(apiMock.mock.calls[0][0]).toContain("since=9300");
});

it("keeps seq, attempt and call identity, and merges a replayed page", async () => {
  const use = event(5, { seq: 2, attempt: 2, kind: "tool_use", call_id: "real-call", tool_name: "read" });
  apiMock.mockResolvedValue({ events: [use] });
  expect(await fetchReportEvents("p", run.run_id, [use])).toEqual([use]);
});

it("does not loop forever when a full page does not advance its cursor", async () => {
  const stuck = Array.from({ length: 200 }, () => event(7));
  apiMock.mockResolvedValue({ events: stuck });
  await fetchReportEvents("p", run.run_id, [event(7)]);
  expect(apiMock).toHaveBeenCalledTimes(1);
});

it("publishes the Run body and status independently of its event history", () => {
  expect(reportProgress({ ...run, status: "succeeded", markdown: "# Complete report" }, {})).toMatchObject({
    phase: "done", text: "# Complete report", modelId: "background-model", elapsed: 72, error: undefined,
  });
  expect(reportProgress(run, {})).toMatchObject({ phase: "waiting" });
  expect(reportProgress({ ...run, status: "succeeded", profile_id: "example-src" }, {})).toMatchObject({ profileId: "example-src" });
  expect(reportProgress({ ...run, markdown: "draft" }, {})).toMatchObject({ phase: "writing" });
  expect(reportProgress({ ...run, status: "failed" }, {}).error).toContain("报告任务未完成");
});

it("keeps a creation error above an older terminal Run until the next creation", () => {
  const older = { ...run, status: "cancelled" };
  expect(reportProgress(older, { createError: "原运行配置已移除。" })).toMatchObject({ phase: "error", error: "原运行配置已移除。" });
  expect(reportProgress(older, { creating: { projectId: "p", modelId: "m", profileId: "example-src", allowReproduction: false } }))
    .toMatchObject({ phase: "collecting", text: "", events: [], profileId: "example-src", allowReproduction: false });
  expect(reportProgress(null, { failure: "offline" })).toMatchObject({ phase: "idle", error: "offline" });
});

it("shows reasoning and tool calls only, with streamed reasoning of one turn as one block", () => {
  const steps = reportSteps([
    event(1, { kind: "status", content: "running" }),
    event(2, { kind: "think", turn_index: 1, content: "核对材料中的" }),
    event(3, { kind: "think", turn_index: 1, content: "证据" }),
    event(4, { kind: "think", turn_index: 2, content: "" }),
    event(5, { kind: "tool_use", call_id: "c1", tool_name: "read" }),
    event(6, { kind: "tool_result", call_id: "c1" }),
    event(7, { kind: "approval_request", content: "{}" }),
  ]);
  expect(steps.map(step => [step.kind, step.content, step.turn_index])).toEqual([
    ["think", "核对材料中的证据", 1],
    ["tool_use", "调用参数未记录", 1],
    ["tool_result", "工具输出未记录", 1],
  ]);
  expect(steps[2]).toMatchObject({ seq: 6, attempt: 1, call_id: "c1", tool_name: "tool" });
});

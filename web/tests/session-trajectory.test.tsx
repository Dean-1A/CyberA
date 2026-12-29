import { expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SessionTrajectory } from "../src/runs/Trajectory";
import RunDetails from "../src/runs/RunDetails";
import type { Run } from "../src/lib/types";

function sessionRuns(statuses: string[]): Run[] {
  return statuses.map((status, index) => ({
    run_id: `run-${index}`,
    task_kind: "execute",
    status,
    event_count: 0,
    resumed_from_session: index > 0,
    error_detail: status === "failed" ? "historical model terminated" : null,
  }));
}

function renderSession(runs: Run[]) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: Infinity } },
  });
  for (const run of runs)
    client.setQueryData(["events", "project", run.run_id], {
      events: [], hasMore: false, expectedCount: 0,
    });
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <SessionTrajectory projectId="project" runs={runs} />
      </QueryClientProvider>,
    );
  } finally {
    client.clear();
  }
}

it.each([
  [["failed", "running"], "busy", "执行中"],
  [["failed", "queued"], "idle", "排队中"],
  [["failed", "succeeded"], "ok", "执行完成"],
  [["failed", "succeeded", "failed"], "bad", "执行失败"],
  [["running", "failed"], "busy", "执行中"],
] as const)("shows the current session state for %j", (statuses, tone, label) => {
  const runs = sessionRuns([...statuses]);
  const before = structuredClone(runs);
  runs.forEach(Object.freeze);
  Object.freeze(runs);
  const fetch = vi.fn(() => { throw new Error("unexpected event request"); });
  vi.stubGlobal("fetch", fetch);
  try {
    const html = renderSession(runs);
    expect(html).toContain(`<article class="context-run is-${tone}">`);
    const current = runs.find((run) => !["failed", "succeeded", "cancelled", "yielded"].includes(run.status)) || runs.at(-1)!;
    if (current.resumed_from_session === true)
      expect(html).toContain(`class="run-recovery-state is-${tone}"`);
    else
      expect(html).toContain(`<span class="ctx-chip is-${tone}">${label}</span>`);
    expect(html.includes("原会话已续接")).toBe(current.resumed_from_session === true);
    expect(runs).toEqual(before);
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});

it("retains failed Run metadata and errors after a successful continuation", () => {
  const runs = sessionRuns(["failed", "succeeded"]);
  expect(renderSession(runs)).toContain('<article class="context-run is-ok">');
  const details = renderToStaticMarkup(<RunDetails runs={runs} />);
  expect(details).toContain("run-0");
  expect(details).toContain("run-1");
  expect(details).toContain('class="ctx-chip is-bad">执行失败</span>');
  expect(details).toContain('class="ctx-chip is-ok">执行完成</span>');
  expect(details).toContain("historical model terminated");
  expect(runs.map(run => run.status)).toEqual(["failed", "succeeded"]);
});

it("marks a resumed retry and shows its actual session and source Run", () => {
  const run: Run = {
    run_id: "proj/g001/execute/i065/retry-5", task_kind: "execute", status: "failed",
    event_count: 0, resumed_from_session: true,
    parent_run_ids: ["proj/g001/execute/i065/retry-4"],
    attempts: [{ attempt: 1, status: "failed", session_id: "original-session-id" }],
  };
  const html = renderSession([run]);
  expect(html).toContain("第 5 次重试");
  expect(html).toContain("原会话已续接");
  expect(html).toContain("接续自第 4 次重试");
  expect(html).toContain("original-session-id");
  expect(html).toContain("proj/g001/execute/i065/retry-4");
  expect(html).toContain('<details class="run-recovery-identifiers">');
  expect(html).toContain('<article class="context-run is-bad">');
});

it("does not infer successful resumption from a parent Run or session ID", () => {
  const html = renderSession([{
    run_id: "proj/g001/execute/i065/retry-6", task_kind: "execute", status: "queued",
    event_count: 0, parent_run_ids: ["source-run"],
    attempts: [{ attempt: 1, status: "queued", session_id: "known-but-not-confirmed" }],
  }]);
  expect(html).toContain("第 6 次重试");
  expect(html).toContain('class="run-recovery-connection is-unconfirmed"');
  expect(html).toContain("尚未确认会话续接");
  expect(html).not.toContain("原会话已续接");
});

it("does not mark an initial Run as a retry just because it has multiple attempts", () => {
  const html = renderSession([{
    run_id: "proj/g001/execute/i065", task_kind: "execute", status: "running", event_count: 0,
    attempts: [{attempt: 1, status: "failed"}, {attempt: 2, status: "running"}],
  }]);
  expect(html).not.toContain("次重试");
  expect(html).not.toContain("原会话已续接");
});

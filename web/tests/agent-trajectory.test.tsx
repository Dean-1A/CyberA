import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { AgentTrajectory } from "../src/runs/Trajectory";
import type { RunEvent } from "../src/lib/types";

const event: RunEvent = { seq: 1, kind: "think", content: "<unsafe>", recorded_at: "2026-10-19T10:00:00Z", turn_index: 2, run_id: "r", attempt: 3 };

it("shares grouping, escaped steps, follow scrolling and custom session turn labels", () => {
  const html = renderToStaticMarkup(<AgentTrajectory events={[event]} revision={1}
    renderTurnLabel={group => `第 ${group.turn} 轮 · investigate · 第 ${group.attempt} 次执行`} />);
  expect(html).toContain('class="context-trajectory" open=""');
  expect(html).toContain('class="trajectory-scroll"');
  expect(html).toContain("第 2 轮 · investigate · 第 3 次执行");
  expect(html).toContain("Reasoning");
  expect(html).toContain("&lt;unsafe&gt;");
  expect(html).toContain("18:00:00");
});

it("preserves collapsed and loading/empty states", () => {
  const loading = renderToStaticMarkup(<AgentTrajectory events={[]} revision={0} defaultOpen={false} loading fetching />);
  expect(loading).toContain("加载中…");
  expect(loading).not.toContain('class="context-trajectory" open');
  expect(loading).not.toContain("尚未记录执行事件");
  expect(renderToStaticMarkup(<AgentTrajectory events={[]} revision={0} />)).toContain("尚未记录执行事件");
});

it("shows proxy warnings without error styling and preserves real errors", () => {
  const warning = { ...event, kind: "warning", is_error: false, content: "[UNDICI-EHPA] Warning: EnvHttpProxyAgent is experimental" };
  const html = renderToStaticMarkup(<AgentTrajectory events={[warning]} revision={1} />);
  expect(html).toContain("<strong>warning</strong>");
  expect(html).toContain("dot-warning");
  expect(html).not.toContain("dot-error");
  expect(html).toContain(warning.content);
  const error = renderToStaticMarkup(<AgentTrajectory events={[{ ...event, kind: "error", is_error: true, content: "Error: fetch failed" }]} revision={1} />);
  expect(error).toContain("dot-error");
  expect(error).toContain("Error: fetch failed");
});

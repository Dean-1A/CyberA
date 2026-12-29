import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import RunRecoverySummary from "../src/runs/RunRecoverySummary";
import type { Run } from "../src/lib/types";

const source = "project/g001/execute/i065/retry-4";
const session = "eaf88977-e67a-4ccd-a87c-8567842c3b9a";
const run: Run = {
  run_id: "project/g001/execute/i065/retry-5",
  task_kind: "execute",
  status: "failed",
  event_count: 0,
  resumed_from_session: true,
  parent_run_ids: [source],
  model: "glm-5.3-flash",
  attempts: [{ attempt: 1, status: "failed", session_id: session }],
};
const render = (value: Run) =>
  renderToStaticMarkup(
    <RunRecoverySummary
      run={value}
      usage={{ input_tokens: 1234, cache_read_tokens: 200, output_tokens: 300 }}
      cacheRate={null}
    />,
  );

describe("recovery execution summary", () => {
  it("separates retry identity, session provenance and actual failed outcome", () => {
    const html = render(run);
    expect(html).toContain("第 5 次重试");
    expect(html).toContain("执行失败");
    expect(html).toContain("原会话已续接");
    expect(html).toContain("接续自第 4 次重试");
    expect(html).not.toContain("ctx-chip");
    expect(html).not.toContain("恢复成功");
  });
  it("keeps complete identifiers in a closed disclosure with a readable short ID", () => {
    const html = render(run);
    expect(html).toContain('class="run-recovery-identifiers"');
    expect(html).not.toContain(
      '<details class="run-recovery-identifiers" open',
    );
    expect(html).toContain("eaf88977…3b9a");
    expect(html).toContain(session);
    expect(html).toContain(source);
    expect(html).toContain(run.run_id);
  });
  it.each([false, undefined])(
    "does not confirm resumption from session ID or parent when flag=%s",
    (resumed_from_session) => {
      const html = render({ ...run, resumed_from_session, status: "queued" });
      expect(html).toContain("尚未确认会话续接");
      expect(html).toContain("请求接续自第 4 次重试");
      expect(html).toContain("排队中");
      expect(html).not.toContain("原会话已续接");
    },
  );
  it("does not invent a source retry for an unrelated or missing parent", () => {
    const html = render({ ...run, parent_run_ids: [] });
    expect(html).toContain("保留已有上下文");
    expect(html).not.toContain("接续自第");
    expect(html).toContain("未记录");
  });
  it("supports actual session reuse within a non-retry Run", () => {
    const html = render({
      ...run,
      run_id: "project/g001/execute/i065",
      parent_run_ids: [],
    });
    expect(html).toContain("继续执行");
    expect(html).toContain("原会话已续接");
    expect(html).not.toContain("次重试");
  });
});

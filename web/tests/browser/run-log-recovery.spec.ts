import { test, expect } from "./fixtures/fgs";

for (const scenario of [
  { name: "已确认的重试", suffix: "/retry-5", resumed: true, retry: "第 5 次重试", continuation: "原会话已续接" },
  { name: "未确认的重试", suffix: "/retry-2", resumed: false, retry: "第 2 次重试", continuation: "待确认续接" },
  { name: "尚无续接字段的重试", suffix: "/retry-3", resumed: undefined, retry: "第 3 次重试", continuation: "待确认续接" },
  { name: "非重试但原会话已续接", suffix: "", resumed: true, retry: "", continuation: "原会话已续接" },
  { name: "首次运行", suffix: "", resumed: false, retry: "", continuation: "" },
]) {
  test(`Log用平实文字显示${scenario.name}，不增加彩色pill`, async ({ page, fgs }) => {
    fgs.runs = [{
      run_id: `fgs/g001/execute/i001${scenario.suffix}`,
      task_kind: "execute", work_ref: "i001", status: "failed", event_count: 0,
      resumed_from_session: scenario.resumed,
    }];
    const writes: string[] = [];
    page.on("request", request => {
      if (request.method() !== "GET" && new URL(request.url()).pathname.startsWith("/api/")) writes.push(request.url());
    });
    await page.goto("/projects/fgs/investigation");
    await page.getByRole("tab", { name: "轨迹", exact: true }).click();
    const row = page.locator(".run-log-item");
    await expect(row).toHaveCount(1);
    await expect(row.locator(".run-log-badges .ctx-chip")).toHaveText(["执行", "执行失败"]);
    const recovery = row.locator(".run-log-recovery");
    if (scenario.continuation) {
      await expect(recovery).toBeVisible();
      await expect(recovery.locator(".ctx-chip")).toHaveCount(0);
      await expect(recovery.locator("span")).toHaveText([
        ...(scenario.retry ? [scenario.retry] : []), scenario.continuation,
      ]);
      await expect(recovery).toHaveAttribute("title", scenario.resumed
        ? "已复用原会话继续执行，执行结果以运行状态为准"
        : "重试已创建，尚未确认恢复原会话");
      await expect(recovery).not.toContainText("重试 #");
    } else {
      await expect(recovery).toHaveCount(0);
    }
    expect(writes).toEqual([]);
  });
}

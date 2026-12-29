import { test, expect } from "./fixtures/fgs";

test("历史审批持久展示、筛选与分页，不能再次批准", async ({
  page,
  fgs,
}, testInfo) => {
  fgs.detail.project.capabilities.push("approvals");
  fgs.detail.project.status = "completed";
  const statuses = ["consumed", "denied", "expired", "cancelled", "approved"];
  const rows = Array.from({ length: 21 }, (_, i) => ({
    id: `history-${i}`,
    run_id: "run-1",
    attempt: 1,
    tool: "bash",
    command: `curl https://example.invalid/${i}`,
    status: statuses[i % statuses.length],
    created_at: "2026-09-15T08:00:00Z",
    expires_at: "2026-09-15T08:10:00Z",
    decided_at: "2026-09-15T08:01:00Z",
    consumed_at: i === 0 ? "2026-09-15T08:01:01Z" : null,
    decided_by: "未填写",
    note: "仅授权测试目标",
    rationale: "验证报告",
    audit_reason: "外连操作",
  }));
  await page.route("**/api/projects/fgs/approvals**", async (route) => {
    expect(route.request().method()).toBe("GET");
    const url = new URL(route.request().url());
    if (!url.pathname.endsWith("/history")) return route.fulfill({ json: [] });
    const status = url.searchParams.get("status");
    const offset = Number(url.searchParams.get("offset"));
    const filtered = rows.filter(
      (row) =>
        status === "all" ||
        (status === "approved"
          ? ["approved", "consumed"].includes(row.status)
          : row.status === status),
    );
    return route.fulfill({
      json: {
        items: filtered.slice(offset, offset + 20),
        has_more: filtered.length > offset + 20,
      },
    });
  });
  await page.goto("/projects/fgs/approvals");
  await page.getByText("审批历史", { exact: true }).click();
  await expect(page.getByRole("article")).toHaveCount(20);
  await expect(page.getByRole("button", { name: "批准一次" })).toHaveCount(0);
  await expect(
    page.getByText("已使用授权", { exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByText("审批人：未填写").first()).toBeVisible();
  await page.screenshot({
    path: testInfo.outputPath("approval-history.png"),
    fullPage: true,
  });
  await page.getByRole("button", { name: "下一页" }).click();
  await expect(page.getByRole("article")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "下一页" })).toBeDisabled();
  await page.locator(".approval-history-filter .ant-select-selector").click();
  await page.getByRole("option", { name: "已拒绝", exact: true }).click();
  await expect(page.getByRole("article")).toHaveCount(4);
  await expect(page.getByText("第 1 页")).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "审批历史" })).toBeVisible();
  await expect(page.getByRole("article")).toHaveCount(20);
});

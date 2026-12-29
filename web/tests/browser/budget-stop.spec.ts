import { expect, test } from "./fixtures/fgs";

test("刷新后按服务器返回的预算状态显示暂停原因", async ({ page, fgs }) => {
  fgs.runs = [];
  fgs.detail.project.status = "paused";
  fgs.detail.budget_stop = {
    reason: "usage_unavailable",
    total_tokens: 0,
    token_budget_limit: 20_000,
  };
  await page.goto("/projects/fgs/investigation");
  const notices = page.locator(".workspace-notices");
  const header = page.locator(".graph-header");
  const resume = header.getByRole("button", { name: /^恢\s*复$/ });
  const refresh = header.getByRole("button", { name: /刷新/ });
  await expect(notices).toContainText("Token 用量尚未核实");
  await expect(resume).toHaveCount(0);

  fgs.detail.budget_stop = {
    reason: "token_limit",
    total_tokens: 20_018,
    token_budget_limit: 20_000,
  };
  await refresh.click();
  await expect(notices).toContainText("已用 20,018，限额 20,000");
  await expect(resume).toHaveCount(0);

  delete fgs.detail.budget_stop;
  await refresh.click();
  await expect(resume).toBeVisible();
  await expect(notices).not.toContainText("项目已自动暂停");
});

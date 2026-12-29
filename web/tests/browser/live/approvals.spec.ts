import { test, expect } from "../fixtures/test";

test("隔离 Server/Dispatcher 的批准、拒绝与刷新持久化", async ({
  page,
  request,
  baseURL,
}, testInfo) => {
  const projectId = process.env.PW_LIVE_PROJECT_ID;
  if (!projectId)
    throw new Error(
      "PW_LIVE_PROJECT_ID is required by the backend integration fixture",
    );
  const response = await request.get(
    `${baseURL}/api/projects/${projectId}/approvals`,
  );
  expect(response.ok()).toBeTruthy();
  expect(await response.json()).toHaveLength(2);
  await page.goto(`/projects/${projectId}/approvals`);
  await expect(page.getByRole("article")).toHaveCount(2);
  await page.getByLabel("审批人", { exact: true }).fill("browser-reviewer");
  for (const [action, remaining] of [
    ["批准一次", 1],
    ["拒绝命令", 0],
  ] as const) {
    const card = page.getByRole("article").first();
    await card.getByText("添加审批备注", { exact: false }).click();
    await card
      .getByLabel("审批备注", { exact: true })
      .fill("仅针对隔离测试数据");
    await card.getByRole("button", { name: action, exact: true }).click();
    if (action === "批准一次")
      await card.getByRole("button", { name: "确认批准" }).click();
    await expect(page.getByRole("article")).toHaveCount(remaining);
  }
  await page.reload();
  await expect(page.getByText("暂无待审批命令", { exact: true })).toBeVisible();
  await page.screenshot({
    path:
      process.env.PW_LIVE_SCREENSHOT || testInfo.outputPath("approvals.png"),
    fullPage: true,
  });
});

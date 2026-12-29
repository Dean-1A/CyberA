import { test, expect } from "./fixtures/fgs";

test("waiting projects show queue details and can pause then rejoin the queue", async ({ page, fgs }) => {
  fgs.detail.project.status = "waiting";
  fgs.runs = [];
  const updates: string[] = [];
  await page.route("**/api/projects/fgs/status", async (route) => {
    const status = route.request().postDataJSON().status as string;
    updates.push(status);
    fgs.detail.project.status = status === "active" ? "waiting" : status;
    await route.fulfill({ json: fgs.detail.project });
  });
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByText("项目排队中", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /^暂\s*停$/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: /^暂\s*停$/ }).click();
  await expect(page.getByRole("button", { name: /^恢\s*复$/ })).toBeVisible();
  await page.getByRole("button", { name: /^恢\s*复$/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: /^恢\s*复$/ }).click();
  await expect(page.getByText("项目排队中", { exact: true })).toBeVisible();
  expect(updates).toEqual(["paused", "active"]);
});

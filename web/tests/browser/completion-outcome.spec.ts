import { test, expect } from "./fixtures/fgs";

const completion = (outcome: string) => ({ outcome });

test("零发现收敛的已完成项目在页头显示明确终态", async ({ page, fgs }) => {
  fgs.detail.project.status = "completed";
  fgs.detail.intents = [
    ...fgs.detail.intents!,
    {
      ...fgs.detail.intents![0],
      id: "i-done",
      to: "goal",
      concluded_at: "2026-11-16",
      execution: { completion: completion("converged_no_findings") },
    },
  ];
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByText("零发现收敛", { exact: true })).toBeVisible();
});

test("有发现的收敛完成不显示零发现终态", async ({ page, fgs }) => {
  fgs.detail.project.status = "completed";
  fgs.detail.intents = [
    ...fgs.detail.intents!,
    {
      ...fgs.detail.intents![0],
      id: "i-done",
      to: "goal",
      concluded_at: "2026-11-16",
      execution: { completion: completion("converged") },
    },
  ];
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByText("零发现收敛", { exact: true })).toHaveCount(0);
});

test("带缺口完成在页头提示未验证缺口", async ({ page, fgs }) => {
  fgs.detail.project.status = "completed";
  fgs.detail.intents = [
    ...fgs.detail.intents!,
    {
      ...fgs.detail.intents![0],
      id: "i-done",
      to: "goal",
      concluded_at: "2026-11-16",
      execution: { completion: completion("completed_with_gaps") },
    },
  ];
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByText("带未验证缺口完成", { exact: true })).toBeVisible();
});

test("总目标链接到提交完成的 Decide", async ({ page, fgs }) => {
  fgs.detail.goals![0].status = "achieved";
  fgs.detail.goals![0].achieved_via_intent_id = "i004";
  fgs.detail.intents!.push({
    id: "i004",
    goal_id: "g001",
    description: "提交完成",
    from_facts: ["f001"],
    to: "goal",
    created_by_run_id: "d2",
    created_at: "2026-09-14T00:00:00Z",
  });
  await page.goto("/projects/fgs/investigation");
  await page.getByRole("button", { name: "查看完成 Decide" }).click();
  await expect(
    page.getByRole("heading", { name: "Decide 决策轨迹" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "隐藏运行轨迹" }),
  ).toBeVisible();
  const goal = page.getByRole("button", { name: /总目标/ }).first();
  await goal.focus();
  await goal.press("Enter");
  await expect(page.getByText("Completed By")).toBeVisible();
  await page.getByRole("button", { name: "查看完成 Decide" }).click();
  await expect(
    page.getByRole("heading", { name: "Decide 决策轨迹" }),
  ).toBeVisible();
});

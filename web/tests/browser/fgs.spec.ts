import { test, expect } from "./fixtures/fgs";
import type { Core } from "cytoscape";

test.beforeEach(async ({ page, fgs }) => {
  await page.goto(`/projects/${fgs.detail.project.id}/investigation`);
});

test("关闭子目标默认折叠，条件结论与历史可展开", async ({
  page,
  fgs,
}, testInfo) => {
  fgs.detail.subgoals![0].status = "abandoned";
  fgs.detail.subgoals![0].success_criteria = "同一输入只使脆弱构建崩溃";
  fgs.detail.subgoals![0].summary = "已有候选均无法区分两构建";
  fgs.detail.intents = [fgs.detail.intents![0]];
  fgs.detail.intents[0].concluded_at = "2026-09-14T01:00:00Z";
  fgs.runs = [];
  await page.reload();
  await expect(page.getByRole("button", { name: /i001 ·/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /f001 ·/ })).toHaveCount(0);
  const subgoal = page.getByRole("button", { name: /^sg001 ·/ }).first();
  await subgoal.focus();
  await subgoal.press("Enter");
  await expect(
    page.getByText("同一输入只使脆弱构建崩溃", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("已有候选均无法区分两构建", { exact: true }),
  ).toBeVisible();
  // Selecting the SubGoal shows its details without opening the branch.
  await expect(page.getByRole("button", { name: /i001 ·/ })).toHaveCount(0);
  await page
    .getByRole("button", { name: "展开子目标 sg001", exact: true })
    .click();
  await expect(page.getByRole("button", { name: /i001 ·/ })).toBeVisible();
  // The main line keeps Facts on the Step card; only the full graph draws them.
  await expect(page.getByRole("button", { name: /f001 ·/ })).toHaveCount(0);
  await page
    .getByRole("button", { name: "折叠子目标 sg001", exact: true })
    .click();
  await expect(page.getByRole("button", { name: /i001 ·/ })).toHaveCount(0);
  await page.getByRole("button", { name: "全部", exact: true }).click();
  await expect(page.getByRole("button", { name: /i001 ·/ })).toBeVisible();
  await expect(page.getByRole("button", { name: /f001 ·/ })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("subgoal-expanded.png") });
});

test("图上单击子目标只看详情，双击才展开或折叠", async ({ page, fgs }) => {
  fgs.runs = [];
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.reload();
  const canvas = page.locator(".cytoscape");
  const state = () =>
    canvas.evaluate((host) => {
      const cy = (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy;
      const node = cy.getElementById("subgoal:sg001");
      const box = host.getBoundingClientRect();
      const bb = node.renderedBoundingBox({
        includeLabels: false,
        includeOverlays: false,
      });
      return {
        ready:
          Number(node.style("opacity")) > 0 &&
          bb.x2 > bb.x1 &&
          bb.x1 > 0 &&
          bb.y1 > 0,
        collapsed: !!node.data("collapsed"),
        selected: node.hasClass("focused"),
        // Folded: the card's centre. Expanded: container padding that no Step
        // covers; the basis edge from the origin enters at the top-left.
        x: box.left + (node.isParent() ? bb.x2 - 6 : (bb.x1 + bb.x2) / 2),
        y: box.top + (node.isParent() ? bb.y2 - 6 : (bb.y1 + bb.y2) / 2),
      };
    });
  await expect
    .poll(async () => {
      const s = await state();
      return s.ready && s.collapsed;
    })
    .toBe(true);
  let at = await state();
  await page.mouse.click(at.x, at.y);
  await expect.poll(async () => (await state()).selected).toBe(true);
  await expect(
    page.getByRole("button", { name: "展开子目标 sg001", exact: true }),
  ).toBeVisible();
  await page.waitForTimeout(500);
  expect((await state()).collapsed).toBe(true);
  await expect(page.getByRole("button", { name: /i001 ·/ })).toHaveCount(0);

  await page.mouse.dblclick(at.x, at.y);
  await expect
    .poll(async () => {
      const s = await state();
      return s.ready && !s.collapsed;
    })
    .toBe(true);
  await expect(page.getByRole("button", { name: /i001 ·/ })).toBeVisible();

  await page.waitForTimeout(400);
  at = await state();
  await page.mouse.dblclick(at.x, at.y);
  await expect
    .poll(async () => {
      const s = await state();
      return s.ready && s.collapsed;
    })
    .toBe(true);
  await expect(page.getByRole("button", { name: /i001 ·/ })).toHaveCount(0);
});

test("业务图工具栏不挤压范围和布局控件", async ({ page }, testInfo) => {
  for (const width of [1440, 900]) {
    await page.setViewportSize({ width, height: 1000 });
    const scope = page.getByRole("group", { name: "Graph scope", exact: true });
    await expect(scope.getByRole("button")).toHaveText(["主线", "全部"]);
    await expect(
      page.getByRole("group", { name: "Now graph depth" }),
    ).toHaveCount(0);
    const toggle = page.getByRole("button", {
      name: "显示运行轨迹",
      exact: true,
    });
    await expect(toggle).toHaveAttribute("aria-pressed", "false");
    const layoutGroup = page.getByRole("group", { name: "布局方向" });
    await expect(
      layoutGroup.getByRole("button", { name: "横向布局" }),
    ).toHaveAttribute("aria-pressed", "true");
    await layoutGroup.getByRole("button", { name: "纵向布局" }).click();
    await expect(
      layoutGroup.getByRole("button", { name: "纵向布局" }),
    ).toHaveAttribute("aria-pressed", "true");
    await layoutGroup.getByRole("button", { name: "横向布局" }).click();
    const controls = [
      scope,
      toggle,
      page.getByRole("button", { name: "适配图形", exact: true }),
      layoutGroup,
      page.getByRole("button", { name: "目标", exact: true }),
      page.getByRole("button", { name: "提示", exact: true }),
      page.getByRole("button", { name: /^导\s*出$/ }),
    ];
    const boxes = await Promise.all(
      controls.map((control) => control.boundingBox()),
    );
    for (let i = 0; i < boxes.length; i++) {
      for (let j = i + 1; j < boxes.length; j++) {
        const a = boxes[i]!;
        const b = boxes[j]!;
        expect(
          a.x + a.width <= b.x ||
            b.x + b.width <= a.x ||
            a.y + a.height <= b.y ||
            b.y + b.height <= a.y,
        ).toBe(true);
      }
    }
    await page.screenshot({
      path: testInfo.outputPath(`toolbar-${width}.png`),
    });
  }
});

test("轨迹开关显示 Decide 节点与触发入边，并可打开决策轨迹", async ({
  page,
  fgs,
}, testInfo) => {
  fgs.detail.intents![0].created_by_run_id = "d1";
  await page.reload();
  // Default view: business graph only.
  await expect(page.getByRole("button", { name: /Decide 1/ })).toHaveCount(0);
  await page.getByRole("button", { name: "显示运行轨迹", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "隐藏运行轨迹", exact: true }),
  ).toHaveAttribute("aria-pressed", "true");
  // Canvas intercepts pointer events; the nav layer is keyboard-driven.
  const decideNode = page.getByRole("button", { name: /Decide 1/ }).first();
  await expect(decideNode).toBeVisible();
  await decideNode.focus();
  await decideNode.press("Enter");
  await expect(
    page.getByRole("heading", { name: "Decide 决策轨迹" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "创建 Step i001", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("add_steps", { exact: true }).first(),
  ).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("decide-node.png") });
});

test("点击 Decide 日志切到检视，而非停留在日志", async ({
  page,
  fgs,
}, testInfo) => {
  fgs.detail.intents![0].created_by_run_id = "d1";
  await page.reload();
  await page.getByRole("tab", { name: "轨迹", exact: true }).click();
  await page.getByRole("button", { name: /建立两个方向/ }).click();
  await expect(
    page.getByRole("tab", { name: "节点", exact: true }),
  ).toHaveAttribute("aria-selected", "true");
  await expect(
    page.getByRole("button", { name: "创建 Step i001", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "决策摘要", exact: true }),
  ).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("decide-output.png") });
  await expect(
    page.getByRole("heading", { name: "Decide 决策轨迹" }),
  ).toBeVisible();
});

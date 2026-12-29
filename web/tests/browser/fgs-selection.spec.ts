import { test, expect } from "./fixtures/fgs";
import type { Core } from "cytoscape";

test("Decide 与 Step 按状态同色，选中不覆盖状态色", async ({
  page,
  fgs,
}, testInfo) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(`/projects/${fgs.detail.project.id}/investigation`);
  await page.getByRole("button", { name: "显示运行轨迹", exact: true }).click();
  // Fact nodes are drawn on the full graph; the main line keeps them on cards.
  await page.getByRole("button", { name: "全部", exact: true }).click();
  const canvas = page.locator(".cytoscape");
  const readColors = () =>
    canvas.evaluate((host) => {
      const cy = (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy;
      return [
        "reason:d1",
        "reason:d2",
        "intent:i001",
        "intent:i002",
        "intent:i003",
        "f001",
      ].map((id) => {
        const node = cy.getElementById(id);
        return {
          id,
          fill: node.style("background-color"),
          line: node.style("border-color"),
          shape: node.style("shape"),
          width: node.data("width"),
          text: node.data("text"),
        };
      });
    });
  await expect
    .poll(async () => (await readColors())[1].fill)
    .toBe("rgb(219,234,254)");
  await page.getByRole("button", { name: "适配图形", exact: true }).click();
  await page.screenshot({
    path: testInfo.outputPath("all-lifecycle-colors.png"),
  });
  const before = await readColors();
  expect(before[1].fill).toBe(before[2].fill);
  expect(before[1].line).toBe(before[2].line);
  expect(before[1].shape).toBe("diamond");
  expect(before[0].width).toBe(90);
  expect(before[0].text).toContain("Decide 1");
  expect(before[2].shape).toBe("round-rectangle");
  expect(before[2].width).toBe(204);
  expect(before[5].shape).toBe("cut-rectangle");
  expect(new Set(before.map((node) => node.fill)).size).toBe(5);
  const decide = page.getByRole("button", { name: /Decide 1/ }).first();
  await decide.focus();
  await decide.press("Enter");
  await expect
    .poll(async () => (await readColors())[0].line)
    .toBe(before[0].line);
  await page.getByRole("button", { name: "适配图形", exact: true }).click();
  await page.screenshot({ path: testInfo.outputPath("lifecycle-colors.png") });
});

test("多分支按 SubGoal 分组，选中上下文高亮且刷新后保留", async ({
  page,
  fgs,
}, testInfo) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1800, height: 1100 });
  const sg = fgs.detail.subgoals![0];
  fgs.detail.subgoals = [
    {
      ...sg,
      id: "sg001",
      status: "open",
      description: "核验第一条路线",
      evidence_facts: ["f004", "f005", "f006", "f007", "f008"],
    },
    {
      ...sg,
      id: "sg002",
      status: "open",
      description: "探索第二条路线",
      evidence_facts: [],
    },
  ];
  fgs.detail.facts = Array.from({ length: 9 }, (_, i) => ({
    id: `f00${i + 1}`,
    claim: `证据 ${i + 1}：记录已验证的现象与结果`,
  }));
  const template = fgs.detail.intents![0];
  const inputs = [
    ["origin"],
    ["f001"],
    ["f001"],
    ["f001"],
    ["f008", "f009"],
    ["f007", "f004", "f006"],
  ];
  const products = [
    ["f001"],
    ["f002", "f003", "f004", "f005", "f006"],
    ["f007"],
    ["f008", "f009"],
    [],
    [],
  ];
  fgs.detail.intents = inputs.map((from_facts, i) => ({
    ...template,
    id: `i00${i + 1}`,
    description: `核验步骤 ${i + 1}`,
    from_facts,
    produced: products[i],
    to: null,
    sub_goal_id: i === 0 ? null : i < 4 ? "sg001" : "sg002",
  }));
  fgs.runs = [];
  await page.goto(`/projects/${fgs.detail.project.id}/investigation`);
  await page.getByRole("button", { name: "全部", exact: true }).click();
  const canvas = page.locator(".cytoscape");
  const state = () =>
    canvas.evaluate((host) => {
      const cy = (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy;
      return {
        parents: cy
          .nodes()
          .filter((node) => node.isParent())
          .map((node) => node.id()),
        scopes: cy.edges().filter((edge) => edge.data("kind") === "scope")
          .length,
        selected: cy.elements(".focused").map((item) => item.id()),
        active: cy.elements(".incident").map((item) => item.id()),
        dim: cy.elements(".selection-dim").map((item) => item.id()),
        visible: cy.nodes().every((node) => Number(node.style("opacity")) > 0),
      };
    });
  await expect
    .poll(async () => (await state()).parents.sort())
    .toEqual(["subgoal:sg001", "subgoal:sg002"]);
  await expect.poll(async () => (await state()).visible).toBe(true);
  expect((await state()).scopes).toBe(0);
  const spacing = await canvas.evaluate((host) => {
    const cy = (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy;
    const source = cy.getElementById("intent:i002");
    const fact = cy.getElementById("f002");
    const group = cy.getElementById("subgoal:sg001");
    return {
      gap:
        fact.position("x") -
        fact.outerWidth() / 2 -
        source.position("x") -
        source.outerWidth() / 2,
      groupFill: group.style("background-color"),
      groupOpacity: group.style("background-opacity"),
      factFill: fact.style("background-color"),
    };
  });
  expect(spacing.gap).toBeGreaterThanOrEqual(140);
  expect(spacing.groupFill).toBe("rgb(219,234,254)");
  expect(Number(spacing.groupOpacity)).toBe(1);
  expect(spacing.factFill).toBe("rgb(232,238,246)");
  await expect(page.getByText(/图布局失败/)).toHaveCount(0);
  await page.getByRole("button", { name: "适配图形", exact: true }).click();
  await page.screenshot({ path: testInfo.outputPath("branches.png") });

  const step = page.getByRole("button", { name: /i005 ·/ }).first();
  await step.focus();
  await step.press("Enter");
  await expect
    .poll(async () => (await state()).selected)
    .toEqual(["intent:i005"]);
  expect((await state()).active).toEqual(
    expect.arrayContaining(["f008", "f009", "intent:i005", "subgoal:sg002"]),
  );
  expect((await state()).dim).toContain("intent:i006");
  await page.screenshot({ path: testInfo.outputPath("selected-step.png") });
  fgs.detail.facts![0].claim = "轮询后的事实";
  await page.getByRole("button", { name: /刷\s*新/ }).click();
  await expect
    .poll(async () => (await state()).selected)
    .toEqual(["intent:i005"]);
  expect((await state()).dim).toContain("intent:i006");
  await canvas.evaluate((host) => {
    (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy.emit("tap");
  });
  await expect.poll(async () => (await state()).dim).toEqual([]);
});

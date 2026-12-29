import { test, expect } from "./fixtures/fgs";
import type { Core } from "cytoscape";

test("Step 面板列出产出与依据 Fact，可往返查看并打开模型输入", async ({
  page,
  fgs,
}) => {
  fgs.detail.facts!.push({
    id: "f002",
    claim: "旧计数有误",
    withdrawn_at: "2026-11-15",
    withdrawn_reason: "由 f001 更正",
  });
  fgs.detail.intents![0].produced = ["f001", "f002"];
  await page.route("**/api/projects/fgs/runs/e1/input", (route) =>
    route.fulfill({
      json: {
        run_id: "e1",
        spec_sha256: "frozen-e1",
        history_available: true,
        prompt: { text: "i001 启动时的输入" },
      },
    }),
  );
  await page.goto("/projects/fgs/investigation?node=intent%3Ai001");

  const produced = page.getByRole("region", { name: /产出/ });
  await expect(produced.getByRole("button", { name: /f001 已确认观察/ })).toBeVisible();
  await expect(produced.getByText("被 f001 更正")).toBeVisible();
  const basis = page.getByRole("region", { name: /依据/ });
  await expect(basis.getByRole("button", { name: /起点 项目原始任务/ })).toBeVisible();

  // A produced Fact opens its own details, and leads back to its Step.
  await produced.getByRole("button", { name: /f001 已确认观察/ }).click();
  await page.getByRole("button", { name: "查看产出它的 Step i001" }).click();
  await expect(page.getByRole("region", { name: /运行记录/ })).toBeVisible();

  await page.getByRole("button", { name: "查看执行的模型输入" }).click();
  await expect(page.getByRole("dialog")).toContainText("i001 启动时的输入");
});

test("主线上可从面板或双击 Step 展开它产出的 Fact", async ({ page, fgs }) => {
  fgs.runs = [];
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/projects/fgs/investigation");
  const factOnGraph = page.getByRole("button", { name: /f001 ·/ });
  await page.getByRole("button", { name: "展开全部子目标" }).click();
  const step = page.getByRole("button", { name: /i001 ·/ });
  await step.focus();
  await step.press("Enter");
  await expect(factOnGraph).toHaveCount(0);

  // A Step whose line is folded opens the line along with its Facts.
  await page.getByRole("button", { name: "折叠全部子目标" }).click();
  await expect(step).toHaveCount(0);
  await page.getByRole("button", { name: "在图上展开" }).click();
  await expect(step).toBeVisible();
  await expect(factOnGraph).toBeVisible();

  // Clicking the drawn Fact opens its details.
  await factOnGraph.focus();
  await factOnGraph.press("Enter");
  await expect(page.getByRole("button", { name: "查看产出它的 Step i001" })).toBeVisible();

  // A double click on the Step puts the Facts away again.
  const canvas = page.locator(".cytoscape");
  // The layout moves when Facts come and go, so find the Step each time.
  const doubleClickStep = async () => {
    const readStep = () =>
      canvas.evaluate((host) => {
        const cy = (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy;
        const box = host.getBoundingClientRect();
        const node = cy.getElementById("intent:i001");
        const p = node.renderedPosition();
        return {
          ready:
            node.length > 0 &&
            Number(node.style("opacity")) > 0 &&
            p.x > 0 &&
            p.y > 0,
          x: box.left + p.x,
          y: box.top + p.y,
        };
      });
    await expect.poll(async () => (await readStep()).ready).toBe(true);
    await page.waitForTimeout(250);
    const at = await readStep();
    await page.mouse.dblclick(at.x, at.y);
  };
  await doubleClickStep();
  await expect(factOnGraph).toHaveCount(0);
  await expect(page.getByRole("button", { name: "在图上展开" })).toBeVisible();

  await doubleClickStep();
  await expect(factOnGraph).toBeVisible();
  // Folding every line also clears what was opened inside them.
  await page.getByRole("button", { name: "折叠全部子目标" }).click();
  await page.getByRole("button", { name: "展开全部子目标" }).click();
  await expect(step).toBeVisible();
  await expect(factOnGraph).toHaveCount(0);
});

test("无产品能力的项目只保留调查链路，选中 Step 可看 Agent 轨迹", async ({
  page,
  fgs,
}) => {
  expect(fgs.detail.project.capabilities).toEqual(["fact_graph"]);
  await page.goto(`/projects/${fgs.detail.project.id}/findings`);
  await expect(page).toHaveURL(/\/investigation$/);
  await expect(page.locator(".cytoscape")).toBeVisible();
  for (const name of [/^节点$/, /^轨迹$/, /^Hint\s*0$/])
    await expect(page.getByRole("tab", { name })).toBeVisible();
  await expect(
    page.locator(".investigation-product-tabs").getByRole("tab"),
  ).toHaveText([/调查图/, /报告/]);
  await expect(
    page.getByRole("button", { name: /人工协同/ }),
  ).toBeVisible();
  await page.getByRole("button", { name: "展开全部子目标", exact: true }).click();
  const step = page.getByRole("button", { name: /i001 ·/ }).first();
  await step.focus();
  await step.press("Enter");
  await expect(page.getByRole("heading", { name: "Agent trajectory" })).toBeVisible();
  await expect(page.getByText("add_steps", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /关联资产/ })).toHaveCount(0);
});

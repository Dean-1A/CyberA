import type { Core } from "cytoscape";
import { test, expect } from "./fixtures/fgs";

test("FGS Decide and Step shapes remain independent of lifecycle colors", async ({
  page,
  fgs,
}) => {
  fgs.runs = [
    ...["running", "failed", "cancelled", "succeeded"].map((status) => ({
      run_id: `decide-${status}`,
      task_kind: "decide",
      status,
      event_count: 0,
    })),
    {
      run_id: "e1",
      task_kind: "execute",
      work_ref: "i001",
      status: "running",
      event_count: 0,
    },
  ];
  await page.goto("/projects/fgs/investigation");
  await page.getByRole("button", { name: "显示运行轨迹", exact: true }).click();
  await page.getByRole("button", { name: "展开全部子目标", exact: true }).click();
  const styles = () =>
    page.locator(".cytoscape").evaluate((host) => {
      const cy = (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy;
      return Object.fromEntries(
        cy
          .nodes()
          .map((node) => [
            `${node.data("kind")}-${node.data("status")}`,
            {
              shape: node.style("shape"),
              fill: node.style("background-color"),
              borderStyle: node.style("border-style"),
            },
          ]),
      );
    });
  await expect
    .poll(async () => (await styles())["step-running"]?.fill)
    .toBe("rgb(219,234,254)");
  const rendered = await styles();
  expect(rendered["reason-running"].shape).toBe("diamond");
  expect(rendered["step-running"].shape).toBe("round-rectangle");
  expect(rendered["reason-running"].fill).toBe(rendered["step-running"].fill);
  expect(rendered["reason-failed"].fill).toBe("rgb(254,226,226)");
  expect(rendered["reason-cancelled"].fill).toBe("rgb(241,245,249)");
  expect(rendered["reason-succeeded"].fill).toBe("rgb(228,244,233)");
  expect(rendered["reason-cancelled"].borderStyle).toBe("dashed");
});

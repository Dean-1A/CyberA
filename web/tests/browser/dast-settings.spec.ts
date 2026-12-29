import { test, expect, mockApi } from "./fixtures/test";
import { data } from "../fixtures/fgs";

test("DAST project settings change every setting in one modal", async ({ page }) => {
  const detail = structuredClone(data);
  detail.project = {
    ...detail.project,
    project_type: "dast",
    capabilities: ["fact_graph"],
  };
  detail.settings = {
    operator_attended: false,
    decide_quiet_mode: true,
    egress_pacing: "off",
  };
  await mockApi(page, {
    "GET /api/config": {},
    "GET /api/projects/fgs": detail,
    "GET /api/projects/fgs/runs": { runs: [] },
    "GET /api/projects/fgs/heat": null,
    "GET /api/projects/fgs/operator-requests": { requests: [] },
  });
  let saved: Record<string, unknown> | undefined;
  await page.route("**/api/projects/fgs/settings", async (route) => {
    saved = route.request().postDataJSON();
    await route.fulfill({ json: saved });
  });
  await page.goto("/projects/fgs/investigation");
  // The header tag only shows the attended state; 项目设置 changes it.
  await page.getByText("无人值守", { exact: true }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("button", { name: "项目设置" }).click();
  const modal = page.getByRole("dialog");
  const quiet = modal.getByRole("switch", { name: "Decide 静默模式" });
  await expect(quiet).toBeChecked();
  await quiet.click();
  await modal.getByRole("switch", { name: "有人值守" }).click();
  await modal.getByRole("button", { name: /^保\s*存$/ }).click();
  await expect(modal).toBeHidden();
  expect(saved).toEqual({
    operator_attended: true,
    decide_quiet_mode: false,
    egress_pacing: "off",
  });
});

test("DAST creation leaves Decide Quiet Mode off unless turned on", async ({
  page,
}) => {
  await mockApi(page, {
    "GET /api/config": {},
    "GET /api/projects": [],
    "GET /api/projects/runtime-profiles": { profiles: [], default: null },
    "GET /api/account-defaults": {
      A: { configured: false, phone_masked: "", email_masked: "" },
      B: { configured: false, phone_masked: "", email_masked: "" },
    },
  });
  await page.goto("/");
  await page
    .getByRole("button", { name: /新建 DAST/ })
    .click();
  const modal = page.getByRole("dialog");
  await expect(
    modal.getByRole("switch", { name: "Decide 静默模式" }),
  ).not.toBeChecked();
});

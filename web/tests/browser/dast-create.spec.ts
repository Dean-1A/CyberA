import { test, expect, mockApi } from "./fixtures/test";
import { data } from "../fixtures/fgs";

test("DAST creation lists the dispatcher runtime profiles", async ({
  page,
}) => {
  await mockApi(page, {
    "GET /api/config": {},
    "GET /api/projects": [],
    "GET /api/projects/runtime-profiles": {
      profiles: ["poc-local", "dast-android-v1"],
      default: "poc-local",
    },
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
  await modal.getByText("高级选项", { exact: true }).click();
  await modal.getByLabel("Runtime profile").click();
  await expect(page.getByTitle("poc-local（默认）")).toBeVisible();
  await expect(page.getByTitle("dast-android-v1")).toBeVisible();
});

test("DAST creation asks for an account mode before showing default contacts", async ({
  page,
}) => {
  const detail = structuredClone(data);
  detail.project = {
    ...detail.project,
    id: "p1",
    project_type: "dast",
    status: "waiting",
  };
  const created: unknown[] = [];
  await mockApi(page, {
    "GET /api/config": {},
    "GET /api/projects": [],
    "GET /api/projects/runtime-profiles": { profiles: [], default: null },
    "GET /api/projects/p1": detail,
    "GET /api/projects/p1/runs": { runs: [] },
    "GET /api/projects/p1/heat": null,
    "GET /api/account-defaults": {
      A: { configured: true, phone_masked: "138****34", email_masked: "" },
      B: { configured: false, phone_masked: "", email_masked: "" },
    },
  });
  await page.route("**/api/projects", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    created.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: detail });
  });
  await page.goto("/");
  await page
    .getByRole("button", { name: /新建 DAST/ })
    .click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("项目名称").fill("login first");
  await modal.getByLabel("入口 URL").fill("https://target.example");
  // The default is anonymous: no contacts row, no registration switch.
  await expect(modal.getByText("138****34")).toHaveCount(0);
  await modal.getByText("高级选项", { exact: true }).click();
  await expect(modal.getByLabel("禁止自助注册")).toHaveCount(0);
  await modal.getByRole("button", { name: /^创\s*建$/ }).click();
  await expect(page).toHaveURL(/\/projects\/p1\/investigation$/);
  expect(created[0]).toMatchObject({
    project_type: "dast",
    entry_url: "https://target.example",
    account_mode: "none",
  });
  // Choosing dual reveals the contacts and registration switch.
  await page.goto("/");
  await page
    .getByRole("button", { name: /新建 DAST/ })
    .click();
  const again = page.getByRole("dialog");
  await again.getByLabel("项目名称").fill("dual account");
  await again.getByLabel("入口 URL").fill("https://target.example");
  await again.getByText("双账号", { exact: true }).click();
  await expect(again.getByText("138****34")).toBeVisible();
  await expect(
    again.getByRole("button", { name: "设置默认账号", exact: true }),
  ).toBeVisible();
  await again.getByText("高级选项", { exact: true }).click();
  await expect(again.getByLabel("禁止自助注册")).toHaveCount(0);
  await again.getByRole("button", { name: /^创\s*建$/ }).click();
  await expect(page).toHaveURL(/\/projects\/p1\/investigation$/);
  expect(created[1]).toMatchObject({
    project_type: "dast",
    entry_url: "https://target.example",
    account_mode: "dual",
  });
  expect(created[1]).not.toHaveProperty("allow_registration");
});

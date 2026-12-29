import { test, expect } from "./fixtures/fgs";

const record = {
  site: "https://app.test",
  source: "generated",
  historical: false,
  phone: "",
  email: "fixture@example.test",
  password: "Aa9!fixture-secret",
};

test.beforeEach(async ({ page, fgs }) => {
  await page.route("**/api/projects/fgs/login", (route) =>
    route.fulfill({
      json: {
        available: true,
        can_prepare: true,
        accounts: ["A"],
        sessions: [],
        requests: [],
      },
    }),
  );
});

test("configures an existing target password without reading stored plaintext", async ({
  page,
}) => {
  const writes: unknown[] = [];
  await page.route("**/api/projects/fgs/accounts/A", async (route) => {
    if (route.request().method() === "PUT")
      writes.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        configured: true,
        automatic_login: true,
        phone_masked: "",
        email_masked: "f***@example.test",
        password_sites: ["https://app.test"],
        allowed_sites: ["https://app.test"],
      },
    });
  });
  await page.goto("/projects/fgs/approvals?tab=login");
  await page.getByRole("button", { name: "自动登录 A", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("允许自动注册")).toHaveCount(0);
  await expect(dialog.getByLabel("站点密码")).toHaveValue("");
  await dialog.getByLabel("站点密码").fill("existing-fixture-password");
  await dialog.getByLabel("密码适用站点").fill("https://app.test");
  await dialog.getByRole("button", { name: /保\s*存$/ }).click();
  await expect.poll(() => writes.length).toBe(1);
  await expect(dialog).toHaveCount(0);
  expect(writes).toEqual([
    {
      password: "existing-fixture-password",
      password_site: "https://app.test",
      automatic_login: true,
      allowed_sites: ["https://app.test"],
    },
  ]);
});

test("reveals and exports only after explicit authenticated action, then clears secrets", async ({
  page,
}) => {
  const reads: unknown[] = [];
  await page.route(
    "**/api/projects/fgs/accounts/A/passwords",
    async (route) => {
      expect(route.request().method()).toBe("POST");
      expect(route.request().headers().authorization).toBe(
        "Bearer fixture-admin",
      );
      reads.push(route.request().postDataJSON());
      await route.fulfill({
        json: { account: "A", passwords: [record] },
        headers: { "Cache-Control": "no-store" },
      });
    },
  );
  await page.goto("/projects/fgs/approvals?tab=login");
  await page.getByRole("button", { name: "查看/导出密码 A" }).click();
  const dialog = page.getByRole("dialog");
  expect(reads).toEqual([]);
  await dialog.getByLabel("管理员令牌").fill("fixture-admin");
  await dialog.getByRole("button", { name: "查看密码", exact: true }).click();
  await expect(dialog.getByLabel("站点密码 https://app.test")).toHaveValue(
    record.password,
  );
  const download = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "导出 JSON" }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe("fgs-A-passwords.json");
  const stream = await file.createReadStream();
  let content = "";
  for await (const chunk of stream!) content += chunk.toString();
  expect(JSON.parse(content).passwords).toEqual([record]);
  await expect(dialog.getByLabel("管理员令牌")).toHaveValue("");
  await expect(dialog.getByLabel("站点密码 https://app.test")).toHaveCount(0);
  expect(reads).toEqual([
    { confirmed: true, export: false, include_history: false },
    { confirmed: true, export: true, include_history: false },
  ]);
  expect(
    await page.evaluate(() =>
      JSON.stringify({ ...localStorage, ...sessionStorage }),
    ),
  ).not.toContain("fixture-admin");
});

test("hides displayed plaintext after 60 seconds and clears the token on close", async ({
  page,
}) => {
  await page.route("**/api/projects/fgs/accounts/A/passwords", (route) =>
    route.fulfill({ json: { passwords: [record] } }),
  );
  await page.goto("/projects/fgs/approvals?tab=login");
  await page.getByRole("button", { name: "查看/导出密码 A" }).click();
  const dialog = page.getByRole("dialog");
  await page.clock.install();
  await dialog.getByLabel("管理员令牌").fill("fixture-admin");
  await dialog.getByRole("button", { name: "查看密码", exact: true }).click();
  await expect(dialog.getByLabel("站点密码 https://app.test")).toHaveValue(
    record.password,
  );
  await page.clock.fastForward(61000);
  await expect(dialog.getByLabel("站点密码 https://app.test")).toHaveCount(0);
  await expect(dialog.getByLabel("管理员令牌")).toHaveValue("");
  await dialog.getByLabel("管理员令牌").fill("fixture-admin");
  await page.clock.resume();
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole("button", { name: "查看/导出密码 A" }).click();
  await expect(dialog.getByLabel("管理员令牌")).toHaveValue("");
});

test("password export remains accessible after choosing to skip login", async ({
  page,
}) => {
  await page.route("**/api/projects/fgs/login", (route) =>
    route.fulfill({
      json: {
        available: false,
        can_prepare: true,
        accounts: ["A"],
        sessions: [],
        requests: [],
      },
    }),
  );
  await page.goto("/projects/fgs/approvals?tab=login");
  await expect(
    page.getByRole("button", { name: "查看/导出密码 A" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "登录 A", exact: true }),
  ).toHaveCount(0);
});

test("closing the dialog cancels a pending plaintext response", async ({
  page,
}) => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let requested = false;
  await page.route(
    "**/api/projects/fgs/accounts/A/passwords",
    async (route) => {
      requested = true;
      await gate;
      await route
        .fulfill({ json: { passwords: [record] } })
        .catch(() => undefined);
    },
  );
  await page.goto("/projects/fgs/approvals?tab=login");
  await page.getByRole("button", { name: "查看/导出密码 A" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("管理员令牌").fill("fixture-admin");
  await dialog.getByRole("button", { name: "查看密码", exact: true }).click();
  await expect.poll(() => requested).toBe(true);
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  release();
  await page.getByRole("button", { name: "查看/导出密码 A" }).click();
  await expect(dialog.getByLabel("管理员令牌")).toHaveValue("");
  await expect(dialog.getByLabel("站点密码 https://app.test")).toHaveCount(0);
});

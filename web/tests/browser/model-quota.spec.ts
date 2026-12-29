import { test, expect } from "@playwright/test";

const keys = [
  {
    key_id: "key-one",
    display_name: "Shared gateway",
    base_url: "https://gateway.test/v1",
    enabled: true,
    concurrency_limit: 6,
    in_use: 1,
    credential_version: 1,
  },
];
const models = ["grok", "gpt"].map((id) => ({
  model_id: id,
  display_name: id,
  enabled: true,
  api: "openai-responses",
  context_window: 200000,
  max_tokens: 32768,
  thinking: "high",
  model_revision: 1,
}));
const bindings = models.map((m) => ({
  key_id: "key-one",
  model_id: m.model_id,
  upstream_model: m.model_id,
  binding_revision: 1,
  enabled: true,
}));

test("额度状态按绑定展示，手动清标记不修改Key配置", async ({ page }, info) => {
  let cleared = false;
  const writes: { path: string; body: unknown }[] = [];
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST")
      writes.push({ path, body: request.postDataJSON() });
    if (path.endsWith("/binding-faults/clear")) cleared = true;
    const fault = {
      key_id: "key-one",
      model_id: "grok",
      binding_revision: 1,
      credential_version: 1,
      state_revision: cleared ? 2 : 1,
      state: cleared ? "available" : "quota_exhausted",
      updated_at: "2026-09-15T02:30:29",
      cleared_at: cleared ? "2026-09-15T03:00:00" : null,
      fault: {
        message: "Grok Build usage balance exhausted (reset after 2m)",
        http_status: 402,
        retry_after: "120",
      },
    };
    let data: unknown = {};
    if (path.endsWith("/llm/config"))
      data = { version: 1, keys, models, bindings };
    else if (path.includes("binding-faults")) data = { bindings: [fault] };
    else if (path.endsWith("/llm/status"))
      data = {
        version: 1,
        loaded_version: 1,
        ready: true,
        admission_paused: false,
        reason: null,
      };
    else if (path.endsWith("/models"))
      data = { models: models.map((m) => ({ llm_model_id: m.model_id })) };
    else if (path.endsWith("/model-settings"))
      data = {
        version: 1,
        stage_routes: {},
        admission: {
          max_active_runs: "auto",
          max_running_projects: 5,
        },
      };
    await route.fulfill({ json: data });
  });
  await page.goto("/settings/models");
  await page.getByLabel("管理员令牌").fill("local-test-admin");
  await page.getByRole("button", { name: "进入配置" }).click();
  await page.getByRole("tab", { name: "模型与绑定" }).click();
  await expect(page.getByText("quota_exhausted", { exact: true })).toBeVisible();
  await expect(page.getByText("正常", { exact: true })).toHaveCount(1);
  await expect(page.getByText("Retry-After: 120", { exact: true })).toBeVisible();
  for (const width of [1440, 900]) {
    await page.setViewportSize({ width, height: 1100 });
    await page.screenshot({
      path: info.outputPath(`quota-${width}.png`),
      fullPage: true,
    });
  }
  await page.getByRole("button", { name: "清除故障", exact: true }).click();
  await expect(page.getByText("清除故障标记？", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "确定" }).click();
  await expect(page.getByText("已清除故障标记", { exact: true })).toBeVisible();
  await expect(page.getByText("已清除", { exact: true })).toBeVisible();
  expect(writes).toEqual([
    {
      path: "/api/admin/llm/binding-faults/clear",
      body: { key_id: "key-one", model_id: "grok", expected_revision: 1 },
    },
  ]);
});

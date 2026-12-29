import { test, expect } from "@playwright/test";

for (const blocked of [false, true]) {
  test(`删除已禁用模型时确认并清理全部阶段引用${blocked ? "，占用阻塞时报告部分成功" : ""}`, async ({
    page,
  }) => {
    let deleted = false;
    let version = 18;
    let routes = {
      dast: {
        reason: ["old", "other"],
        explore: ["old", "other"],
        bootstrap: ["old", "other"],
      },
    };
    const writes: { path: string; body: any }[] = [];
    const models = [
      {
        model_id: "old",
        display_name: "deepseek-v4-flash-0731",
        enabled: false,
      },
      { model_id: "other", display_name: "Other model", enabled: true },
    ].map((model) => ({
      ...model,
      api: "openai-completions",
      context_window: 128000,
      max_tokens: 8192,
      thinking: "none",
      model_revision: 1,
    }));
    await page.route("**/api/**", async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      let json: unknown = {};
      if (request.method() === "POST") {
        const body = request.postDataJSON();
        writes.push({ path, body });
        if (path.endsWith("/model-settings/apply")) {
          routes = body.stage_routes;
          version++;
        }
        if (path.endsWith("/llm/apply")) {
          if (blocked) {
            await route.fulfill({
              status: 409,
              json: { detail: "model_must_be_drained" },
            });
            return;
          }
          deleted = true;
        }
      }
      if (path.endsWith("/llm/config"))
        json = {
          version: deleted ? 36 : 35,
          keys: [],
          models: models.filter(
            (model) => !deleted || model.model_id !== "old",
          ),
          bindings: [],
        };
      else if (path.endsWith("/llm/status"))
        json = {
          version: 35,
          loaded_version: 35,
          ready: true,
          admission_paused: false,
          reason: null,
        };
      else if (path.endsWith("/models"))
        json = { models: [{ llm_model_id: "other" }] };
      else if (path.endsWith("/model-settings"))
        json = {
          version,
          stage_routes: routes,
          scenarios: Object.fromEntries(
            Object.entries(routes).map(([name, stages]) => [
              name,
              { stages: Object.keys(stages) },
            ]),
          ),
          admission: {
            max_active_runs: "auto",
            max_running_projects: 6,
          },
        };
      else if (path.endsWith("/binding-faults")) json = { bindings: [] };
      await route.fulfill({ json });
    });
    await page.goto("/settings/models");
    await page.getByLabel("管理员令牌").fill("test-admin");
    await page.getByRole("button", { name: "进入配置" }).click();
    await page.getByRole("tab", { name: "阶段与并发" }).click();
    const legacy = page
      .locator(".ant-form-item")
      .filter({
        has: page.getByText("Decide（规划）", { exact: true }),
      });
    await expect(legacy).toBeVisible();
    await expect(
      legacy.getByText("deepseek-v4-flash-0731（已禁用）"),
    ).toBeVisible();
    const tag = legacy
      .locator(".ant-tag")
      .filter({ hasText: "deepseek-v4-flash-0731" });
    await tag.locator(".ant-tag-close-icon").click();
    await expect(tag).toHaveCount(0);
    expect(writes).toEqual([]); // Removing a tag is only an unsaved edit.
    await page.getByRole("tab", { name: "模型与绑定" }).click();
    const row = page
      .getByRole("row")
      .filter({ hasText: "deepseek-v4-flash-0731" })
      .first();
    await row.getByRole("button", { name: /^删\s*除$/ }).click();
    const confirm = page.locator(".ant-popconfirm");
    for (const ref of [
      "dast/reason",
      "dast/explore",
      "dast/bootstrap",
    ]) {
      await expect(confirm).toContainText(ref);
    }
    await confirm.getByRole("button", { name: /^取\s*消$/ }).click();
    expect(writes).toEqual([]);
    await row.getByRole("button", { name: /^删\s*除$/ }).click();
    await confirm.getByRole("button", { name: "解除引用并删除" }).click();
    if (blocked)
      await expect(
        page.getByText(/阶段引用已解除，但模型尚未删除/),
      ).toBeVisible();
    else
      await expect(
        page.getByText("已解除 3 处阶段引用，模型及其绑定已删除"),
      ).toBeVisible();
    expect(writes.map((write) => write.path)).toEqual([
      "/api/admin/model-settings/apply",
      "/api/admin/llm/apply",
    ]);
    expect(writes[0].body.expected_version).toBe(18);
    expect(writes[0].body.stage_routes.dast.bootstrap).toEqual(["other"]);
    expect(writes[0].body.stage_routes.dast.reason).toEqual(["other"]);
    expect(writes[0].body.stage_routes.dast.explore).toEqual(["other"]);
    expect(writes[1].body).toEqual({
      expected_version: 35,
      delete_models: ["old"],
    });
  });
}

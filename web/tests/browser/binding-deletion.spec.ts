import { test, expect } from "@playwright/test";

for (const blocked of [false, true]) {
  test(`删除绑定先禁用并确认${blocked ? "，占用未释放时显示原因" : "，保留模型与其他绑定"}`, async ({
    page,
  }) => {
    let enabled = true;
    let deleted = false;
    let version = 10;
    const writes: unknown[] = [];
    await page.route("**/api/**", async (route) => {
      const path = new URL(route.request().url()).pathname;
      let json: unknown = {};
      if (route.request().method() === "POST") {
        expect(path).toBe("/api/admin/llm/apply");
        const body = route.request().postDataJSON();
        writes.push(body);
        if (body.bindings) {
          enabled = body.bindings[0].enabled;
          version++;
        } else if (blocked) {
          await route.fulfill({
            status: 409,
            json: {
              error: {
                code: "binding_must_be_drained",
                message: "binding_must_be_drained",
              },
            },
          });
          return;
        } else {
          deleted = true;
          version++;
        }
      }
      if (path.endsWith("/llm/config"))
        json = {
          version,
          keys: ["a", "b"].map((id) => ({
            key_id: id,
            display_name: `Key ${id}`,
            enabled: true,
            in_use: 0,
            concurrency_limit: 2,
            credential_version: 1,
            base_url: "https://gateway.test/v1",
          })),
          models: [
            {
              model_id: "model",
              display_name: "Test model",
              enabled: true,
              api: "openai-responses",
              context_window: 10000,
              max_tokens: 1000,
              thinking: "off",
              model_revision: 1,
            },
          ],
          bindings: [
            ...(!deleted
              ? [
                  {
                    key_id: "a",
                    model_id: "model",
                    upstream_model: "upstream-a",
                    enabled,
                    binding_revision: 1,
                  },
                ]
              : []),
            {
              key_id: "b",
              model_id: "model",
              upstream_model: "upstream-b",
              enabled: true,
              binding_revision: 1,
            },
          ],
        };
      else if (path.endsWith("/llm/status"))
        json = {
          version,
          loaded_version: version,
          ready: true,
          admission_paused: false,
          reason: null,
        };
      else if (path.endsWith("/models"))
        json = { models: [{ llm_model_id: "model" }] };
      else if (path.endsWith("/model-settings"))
        json = {
          version: 1,
          stage_routes: { dast: { reason: ["model"] } },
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
    await page.getByRole("tab", { name: "模型与绑定" }).click();
    const binding = page.getByRole("row").filter({ hasText: "upstream-a" });
    const remove = binding.getByRole("button", { name: /^删\s*除$/ });
    await expect(remove).toBeDisabled();
    await binding.getByRole("button", { name: /^禁\s*用$/ }).click();
    await expect(remove).toBeEnabled();
    await remove.click();
    const confirm = page.locator(".ant-popconfirm");
    await confirm.getByRole("button", { name: /^取\s*消$/ }).click();
    expect(writes).toHaveLength(1);
    await remove.click();
    await confirm.getByRole("button", { name: /^确\s*定$/ }).click();
    if (blocked) {
      await expect(
        page.getByText("该绑定仍有任务占用，请等待占用释放后再删除"),
      ).toBeVisible();
      await expect(binding).toHaveCount(1);
    } else {
      await expect(page.getByText("绑定已删除", { exact: true })).toBeVisible();
      await expect(binding).toHaveCount(0);
    }
    await expect(
      page.getByRole("row").filter({ hasText: "upstream-b" }),
    ).toHaveCount(1);
    expect(writes).toEqual([
      {
        expected_version: 10,
        bindings: [
          {
            key_id: "a",
            model_id: "model",
            upstream_model: "upstream-a",
            enabled: false,
          },
        ],
      },
      {
        expected_version: 11,
        delete_bindings: [{ key_id: "a", model_id: "model" }],
      },
    ]);
  });
}

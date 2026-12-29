import { expect, test, type Page } from "@playwright/test";

// AntD animations need animation-end events when opening modal/select content.
test.use({ reducedMotion: "no-preference" });

async function settingsPage(page: Page) {
  const writes: any[] = [];
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() === "POST") writes.push(request.postDataJSON());
    let json: unknown = {};
    if (path.endsWith("/llm/config"))
      json = {
        version: 7,
        keys: [],
        bindings: [
          {
            key_id: "key",
            model_id: "glm",
            upstream_model: "glm-5.3",
            enabled: true,
          },
        ],
        models: [
          {
            model_id: "glm",
            display_name: "glm-5.3",
            api: "openai-completions",
            context_window: 160000,
            max_tokens: 8192,
            thinking: "high",
            enabled: true,
            model_revision: 2,
          },
        ],
      };
    else if (path.endsWith("/llm/status"))
      json = {
        version: 7,
        loaded_version: 7,
        ready: true,
        admission_paused: false,
        reason: null,
      };
    else if (path.endsWith("/models"))
      json = { models: [{ llm_model_id: "glm" }] };
    else if (path.endsWith("/model-settings"))
      json = {
        version: 0,
        stage_routes: {},
        admission: {
          max_active_runs: "auto",
          max_running_projects: 5,
        },
      };
    else if (path.endsWith("/binding-faults")) json = { bindings: [] };
    await route.fulfill({ json });
  });
  await page.goto("/settings/models");
  await page.getByLabel("管理员令牌").fill("test-admin");
  await page.getByRole("button", { name: "进入配置" }).click();
  await page.getByRole("tab", { name: "模型与绑定" }).click();
  return writes;
}

async function choosePreset(page: Page, name: string) {
  await page
    .getByRole("dialog")
    .getByRole("combobox", { name: "模型预设" })
    .press("Enter");
  await page.getByRole("option", { name, exact: true }).click();
}

const allThinking = [
  "off（关闭思考 / none）",
  "minimal",
  "low",
  "medium",
  "high",
  "xhigh",
  "max",
];

test("预设只填入参数，不填写名称，允许选择模板之外的档位", async ({ page }) => {
  const writes = await settingsPage(page);
  await page.getByRole("button", { name: "新增模型", exact: true }).click();
  const modal = page.getByRole("dialog");
  await choosePreset(page, "智谱 GLM · glm-5.3");
  await expect(modal.getByLabel("模型名称")).toHaveValue("");
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("1000.000");
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("131072");
  await modal.getByLabel("模型名称").fill("我的网关模型");
  await modal.getByLabel("推理档位").press("Enter");
  await expect(page.getByRole("option")).toHaveText(allThinking);
  await page.getByRole("option", { name: "xhigh", exact: true }).click();
  await modal.getByRole("button", { name: /^保\s*存$/ }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0].models[0]).toMatchObject({
    display_name: "我的网关模型",
    api: "openai-completions",
    context_window: 1000000,
    max_tokens: 131072,
    thinking: "xhigh",
  });
  expect(writes[0].models[0]).not.toHaveProperty("preset");
  expect(writes[0]).not.toHaveProperty("bindings");
});

test("切换预设替换参数，但保留自定义名称", async ({ page }) => {
  await settingsPage(page);
  await page.getByRole("button", { name: "新增模型", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("模型名称").fill("生产网关");
  for (const name of ["智谱 GLM · glm-5.3", "OpenAI · gpt-5.4"]) {
    await choosePreset(page, name);
    await expect(modal.getByLabel("模型名称")).toHaveValue("生产网关");
  }
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("1050.000");
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("128000");
  await modal.getByLabel("推理档位").press("Enter");
  await expect(page.getByRole("option")).toHaveText(allThinking);
});

test("编辑不从名称或上游 ID 推断预设，改名保留参数", async ({ page }) => {
  const writes = await settingsPage(page);
  await page
    .getByRole("row")
    .filter({ hasText: "glm-5.3" })
    .getByRole("button", { name: /^编\s*辑$/ })
    .first()
    .click();
  const modal = page.getByRole("dialog");
  await expect(modal.getByText("自定义", { exact: true })).toBeVisible();
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("160.000");
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("8192");
  await modal.getByLabel("模型名称").fill("gpt-5.4");
  await expect(modal.getByText("自定义", { exact: true })).toBeVisible();
  await modal.getByRole("button", { name: /^保\s*存$/ }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0].models[0]).toMatchObject({
    model_id: "glm",
    display_name: "gpt-5.4",
    api: "openai-completions",
    context_window: 160000,
    max_tokens: 8192,
    thinking: "high",
  });
  expect(writes[0]).not.toHaveProperty("bindings");
});

test("编辑时只在手动选择模板后覆盖参数，保留名称", async ({ page }) => {
  await settingsPage(page);
  await page
    .getByRole("row")
    .filter({ hasText: "glm-5.3" })
    .getByRole("button", { name: /^编\s*辑$/ })
    .first()
    .click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("模型名称").fill("备用模型");
  await choosePreset(page, "智谱 GLM · glm-5.3");
  await expect(modal.getByLabel("模型名称")).toHaveValue("备用模型");
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("1000.000");
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("131072");
});

test("输入已知名称不自动套模板，选模板后改名也不重置自定义参数", async ({
  page,
}) => {
  await settingsPage(page);
  await page.getByRole("button", { name: "新增模型", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("上下文窗口").fill("128");
  await modal.getByLabel("最大输出 Token").fill("4096");
  await modal.getByLabel("模型名称").fill("glm-5.2");
  await expect(modal.getByText("自定义", { exact: true })).toBeVisible();
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("128.000");
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("4096");
  await choosePreset(page, "智谱 GLM · glm-5.3");
  await modal.getByLabel("最大输出 Token").fill("4096");
  await modal.getByLabel("模型名称").fill("gpt-5.4");
  await expect(
    modal.getByTitle("智谱 GLM · glm-5.3", { exact: true }),
  ).toBeVisible();
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("4096");
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("1000.000");
  await choosePreset(page, "自定义");
  await expect(modal.getByLabel("模型名称")).toHaveValue("gpt-5.4");
  await expect(modal.getByLabel("最大输出 Token")).toHaveValue("4096");
  await expect(modal.getByLabel("上下文窗口")).toHaveValue("1000.000");
});

test("模型配置保存返回 409 时保持弹窗打开并保留已编辑的模型名称", async ({
  page,
}) => {
  await settingsPage(page);
  await page.route("**/api/admin/llm/apply", (route) =>
    route.fulfill({
      status: 409,
      json: { error: { message: "config_version_conflict" } },
    }),
  );
  await page
    .getByRole("row")
    .filter({ hasText: "glm-5.3" })
    .getByRole("button", { name: /^编\s*辑$/ })
    .first()
    .click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("模型名称").fill("glm-5.3-edited");
  await modal.getByRole("button", { name: /^保\s*存$/ }).click();
  await expect(modal).toBeVisible();
  await expect(
    modal.getByText("配置已被其他页面修改，请刷新后重试", { exact: true }),
  ).toBeVisible();
  await expect(modal.getByLabel("模型名称")).toHaveValue("glm-5.3-edited");
});

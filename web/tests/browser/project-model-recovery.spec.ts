import { test, expect } from "./fixtures/fgs";

// Exercise the existing Ant Modal confirmation with its normal close animation.
test.use({ reducedMotion: "no-preference" });

const recoveryPath = "/api/projects/fgs/recover-model-failure";

test.beforeEach(async ({ fgs }) => {
  fgs.detail.project.capabilities = [...fgs.detail.project.capabilities, "model_recovery"];
  fgs.detail.project.status = "failed";
  fgs.detail.project.read_only = false;
});

test("失败 DAST 在项目工具栏确认恢复，成功后重新读取项目和运行记录", async ({ page, fgs }) => {
  let posts = 0;
  let refreshedProject = false;
  let refreshedRuns = false;
  page.on("request", (request) => {
    if (!posts) return;
    const url = new URL(request.url());
    if (request.method() === "GET" && url.pathname === "/api/projects/fgs") refreshedProject = true;
    if (request.method() === "GET" && url.pathname === "/api/projects/fgs/runs") refreshedRuns = true;
  });
  await page.route(`**${recoveryPath}`, async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    posts += 1;
    fgs.detail.project.status = "waiting";
    await route.fulfill({ json: fgs.detail.project });
  });
  await page.goto("/projects/fgs/investigation");
  const header = page.locator(".graph-header");
  await header.getByRole("button", { name: /^恢\s*复$/ }).click();
  const dialog = page.getByRole("dialog", { name: "恢复" });
  await expect(dialog).toBeVisible();
  expect(posts).toBe(0);
  await dialog.getByRole("button", { name: /^恢\s*复$/ }).click();
  await expect(dialog).not.toBeVisible();
  await expect(page.getByText("项目排队中", { exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: /^恢\s*复$/ })).toHaveCount(0);
  await expect.poll(() => posts).toBe(1);
  await expect.poll(() => refreshedProject && refreshedRuns).toBe(true);
});

test("恢复校验失败保留确认框并显示服务端原因，可取消而不重复提交", async ({ page }) => {
  let posts = 0;
  await page.route(`**${recoveryPath}`, async (route) => {
    posts += 1;
    await route.fulfill({ status: 409, json: { error: { code: "run_conflict", message: "原会话容器身份不一致，不能恢复" } } });
  });
  await page.goto("/projects/fgs/investigation");
  await page.locator(".graph-header").getByRole("button", { name: /^恢\s*复$/ }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: /^恢\s*复$/ }).click();
  await expect(dialog.getByRole("alert")).toContainText("原会话容器身份不一致，不能恢复");
  await expect(dialog).toBeVisible();
  expect(posts).toBe(1);
  await dialog.getByRole("button", { name: /^取\s*消$/ }).click();
  await expect(dialog).not.toBeVisible();
  expect(posts).toBe(1);
});

test("确认前取消不发起恢复请求", async ({ page }) => {
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() !== "GET" && new URL(request.url()).pathname.startsWith("/api/")) writes.push(request.url());
  });
  await page.goto("/projects/fgs/investigation");
  await page.locator(".graph-header").getByRole("button", { name: /^恢\s*复$/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: /^取\s*消$/ }).click();
  await expect(page.getByRole("dialog")).not.toBeVisible();
  expect(writes).toEqual([]);
});

for (const state of [
  { status: "active", read_only: false },
  { status: "waiting", read_only: false },
  { status: "completed", read_only: false },
  { status: "failed", read_only: true },
  { status: "failed", read_only: false, capabilities: ["fact_graph"] },
]) {
  test(`不为 ${state.status}/readOnly=${state.read_only}${state.capabilities ? "/无 model_recovery" : ""} 提供失败会话恢复`, async ({ page, fgs }) => {
    Object.assign(fgs.detail.project, state);
    await page.goto("/projects/fgs/investigation");
    await expect(page.locator(".graph-header-title h2")).toBeVisible();
    await expect(page.locator(".graph-header").getByRole("button", { name: /^恢\s*复$/ })).toHaveCount(0);
  });
}

test("配置尚不可用时禁用失败会话恢复", async ({ page }) => {
  await page.route("**/api/config", (route) => route.fulfill({ status: 503, json: { detail: "configuration unavailable" } }));
  await page.goto("/projects/fgs/investigation");
  await expect(page.locator(".graph-header").getByRole("button", { name: /^恢\s*复$/ })).toBeDisabled();
});

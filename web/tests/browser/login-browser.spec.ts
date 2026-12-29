import { test, expect } from "./fixtures/fgs";
import { mockApi } from "./fixtures/test";
import { data } from "../fixtures/fgs";

const png =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aGoUAAAAASUVORK5CYII=";
const session = {
  session_id: "login-1",
  scope: "example",
  run_id: "fgs/g001/execute/i006",
  human: true,
  reason: "请完成验证码",
};

test("项目与全局入口使用同一接管页，列表不读取截图", async ({ page, fgs }) => {
  let screenshots = 0;
  await page.route("**/api/login-browser", (route) =>
    route.fulfill({ json: [session] }),
  );
  await page.route("**/api/projects/fgs/login**", (route) => {
    if (new URL(route.request().url()).pathname.endsWith("/screenshot")) {
      screenshots++;
      return route.fulfill({ json: { image: png } });
    }
    return route.fulfill({
      json: {
        available: null,
        reason: null,
        decision_hint_id: null,
        sessions: [
          session,
          {
            ...session,
            session_id: "other",
            run_id: "other-project/g001/execute/i001",
            reason: "其他项目原因不可见",
          },
        ],
      },
    });
  });
  await page.goto("/projects/fgs/approvals?tab=login");
  await expect(page.getByText("请完成验证码", { exact: true })).toBeVisible();
  await expect(
    page.getByText("其他项目原因不可见", { exact: true }),
  ).toHaveCount(0);
  const links = page.getByRole("link", { name: "打开接管画面", exact: true });
  await expect(links).toHaveCount(1);
  for (const link of await links.all()) {
    await expect(link).toHaveAttribute("href", "/login-browser/login-1");
    await expect(link).toHaveAttribute("target", "_blank");
  }
  expect(screenshots).toBe(0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("无账号决定留在项目，允许重试不会启动运行", async ({ page, fgs }) => {
  let available: boolean | null = null,
    screenshots = 0;
  const writes: unknown[] = [];
  await page.route("**/api/login-browser", (route) =>
    route.fulfill({ json: available === false ? [] : [session] }),
  );
  await page.route("**/api/projects/fgs/login**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/screenshot")) {
      screenshots++;
      return route.fulfill({ json: { image: png } });
    }
    if (path.endsWith("/availability")) {
      const body = route.request().postDataJSON();
      writes.push(body);
      available = body.available;
      return route.fulfill({
        json: {
          available,
          reason: available ? null : "operator_no_account",
          decision_hint_id: "h001",
        },
      });
    }
    return route.fulfill({
      json: {
        available,
        reason: available === false ? "operator_no_account" : null,
        decision_hint_id: "h001",
        sessions: available === null ? [session] : [],
        requests: [],
      },
    });
  });
  await page.goto("/projects/fgs/approvals?tab=login");
  await page
    .getByRole("button", { name: "此站点无账号，跳过登录", exact: true })
    .click();
  await page
    .getByRole("button", { name: "跳过登录", exact: true })
    .click();
  await expect(
    page.getByText("本项目无账号", { exact: true }),
  ).toBeVisible();
  expect(writes).toEqual([{ available: false, session_id: "login-1" }]);
  await page.reload();
  await expect(
    page.getByRole("button", { name: "已有账号，允许重试", exact: true }),
  ).toBeVisible();
  const afterSkip = screenshots;
  await page
    .getByRole("button", { name: "已有账号，允许重试", exact: true })
    .click();
  await expect(
    page.getByText("已允许重试登录", { exact: true }),
  ).toBeVisible();
  expect(writes).toEqual([
    { available: false, session_id: "login-1" },
    { available: true },
  ]);
  expect(screenshots).toBe(afterSkip);
});

test("首页登录提示进入对应项目，不再进入系统设置", async ({ page }) => {
  const detail = structuredClone(data);
  detail.project.id = "proj_one";
  detail.project.capabilities = ["fact_graph"];
  await mockApi(page, {
    "GET /api/config": {},
    "GET /api/projects": [],
    "GET /api/projects/summary": { scenarios: {} },
    "GET /api/projects/proj_one": detail,
    "GET /api/projects/proj_one/runs": { runs: [] },
    "GET /api/projects/proj_one/operator-requests": { requests: [] },
    "GET /api/projects/proj_one/login": {
      available: null,
      reason: null,
      decision_hint_id: null,
      sessions: [{ ...session, run_id: "proj_one/g001/execute/i006" }],
      requests: [],
    },
  });
  await page.route("**/api/login-browser", (route) =>
    route.fulfill({
      json: [{ ...session, run_id: "proj_one/g001/execute/i006" }],
    }),
  );
  await page.goto("/");
  await page
    .getByRole("button", { name: "待人工登录（1）", exact: true })
    .click();
  await expect(page).toHaveURL(
    /\/projects\/proj_one\/approvals\?tab=login$/,
  );
  await expect(page.getByText("请完成验证码", { exact: true })).toBeVisible();
  await expect(page.getByLabel("管理员令牌", { exact: true })).toHaveCount(0);
});

test("旧 #project-login 链接自动打开人工协同抽屉并定位登录接管", async ({
  page,
  fgs: _fgs,
}) => {
  await page.route("**/api/projects/fgs/login", (route) =>
    route.fulfill({
      json: {
        available: null,
        reason: null,
        decision_hint_id: null,
        sessions: [session],
      },
    }),
  );
  await page.goto("/projects/fgs/investigation#project-login");
  const drawer = page.getByRole("dialog", { name: "人工协同" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("请完成验证码", { exact: true })).toBeVisible();
});

test("已结束与只读项目只读取一次登录状态，不再持续轮询 /login", async ({
  page,
  fgs,
}) => {
  fgs.detail.project.status = "completed";
  fgs.detail.project.read_only = true;
  let loginReads = 0;
  page.on("response", (response) => {
    if (!response.ok()) return;
    if (new URL(response.url()).pathname === "/api/projects/fgs/login")
      loginReads += 1;
  });
  await page.route("**/api/projects/fgs/login", (route) =>
    route.fulfill({
      json: {
        available: null,
        reason: null,
        decision_hint_id: null,
        sessions: [],
      },
    }),
  );
  await page.clock.install();
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByRole("button", { name: /刷新$/ })).toBeVisible();
  await expect.poll(() => loginReads).toBe(1);
  await page.clock.fastForward(6500);
  await page.waitForTimeout(300);
  expect(loginReads).toBe(1);
  await page.getByRole("button", { name: /刷新$/ }).click();
  await expect.poll(() => loginReads).toBe(2);
});

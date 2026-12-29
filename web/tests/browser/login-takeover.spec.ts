import { test, expect } from "./fixtures/fgs";
import type { Page } from "@playwright/test";
import type { BrowserSession } from "../../src/credentials/login-browser";

const png =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aGoUAAAAASUVORK5CYII=";
const session = {
  session_id: "takeover-1",
  scope: "example",
  run_id: "fgs/g001/execute/i006",
  human: true,
  reason: "请在当前页面完成登录或验证。",
};

async function mockSessions(
  page: Page,
  readSessions: () => BrowserSession[],
  readSession = () =>
    readSessions().find((item) => item.session_id === "takeover-1"),
) {
  await page.route("**/api/login-browser", (route) =>
    route.fulfill({ json: readSessions() }),
  );
  await page.route("**/api/login-browser/takeover-1", (route) => {
    const item = readSession();
    return item
      ? route.fulfill({ json: item })
      : route.fulfill({ status: 410, json: { detail: "登录会话已失效" } });
  });
}

test("登录卡在验证码、滑块等人机关卡时只提供接管画面，不再快捷填码", async ({
  page,
}) => {
  const current: BrowserSession = {
    ...session,
    site: "https://app.test",
    takeover_status: "pending",
  };
  const actions: unknown[] = [];
  await mockSessions(page, () => [current]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({
      json: { status: "handed_back", handed_back: true },
    });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(page.getByText("待完成登录")).toBeVisible();
  await expect(page.getByLabel("验证码", { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "确认站点已发码" }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "登录完成，交还 AI" }).click();
  await expect(page.getByRole("heading", { name: "已交还 AI" })).toBeVisible();
  expect(actions.at(-1)).toEqual({ action: "done" });
});

test("画面未加载也能只取消本次登录，且不修改项目无账号决定", async ({
  page,
}) => {
  const actions: unknown[] = [];
  const availability: string[] = [];
  page.on("request", (request) => {
    if (request.url().includes("/login/availability"))
      availability.push(request.url());
  });
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ status: 503, json: { detail: "画面暂不可用" } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({
      json: { status: "cancelled", reason: "operator_cancelled" },
    });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("button", { name: "取消本次登录", exact: true }),
  ).toBeEnabled();
  await page.getByRole("button", { name: "取消本次登录", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "已取消本次登录", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("img", { name: "远端登录页面截图" })).toHaveCount(
    0,
  );
  await expect(
    page.getByRole("link", { name: "返回项目", exact: true }),
  ).toHaveAttribute("href", "/projects/fgs/approvals?tab=login");
  expect(actions).toEqual([{ action: "dismiss" }]);
  expect(availability).toEqual([]);
});

test("结果不确定的409显示恢复状态，并保留取消和返回入口", async ({ page }) => {
  let screenshots = 0;
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) => {
    screenshots++;
    return route.fulfill({
      status: 409,
      json: {
        error: { code: "browser_result_unknown", message: "结果不确定" },
      },
    });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("heading", { name: "浏览器需要恢复", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "取消本次登录", exact: true }),
  ).toBeEnabled();
  await expect(
    page.getByRole("link", { name: "返回项目", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toHaveCount(0);
  const stopped = screenshots;
  await page.clock.fastForward(5000);
  expect(screenshots).toBe(stopped);
});

test("只读连接短暂故障后继续轮询并恢复画面", async ({ page }) => {
  let healthy = false;
  await mockSessions(page, () => [
    {
      ...session,
      takeover_status: "pending",
      failure_code: healthy ? undefined : "browser_transport_error",
      recovery_required: false,
    },
  ]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) => {
    return route.fulfill(
      !healthy
        ? {
            status: 503,
            json: {
              error: {
                code: "browser_transport_error",
                message: "连接暂不可用",
              },
            },
          }
        : { json: { image: png } },
    );
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(page.getByText("连接暂不可用", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "浏览器需要恢复", exact: true }),
  ).toHaveCount(0);
  healthy = true;
  await page.clock.fastForward(2000);
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await expect(page.getByText("连接暂不可用", { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "登录完成，交还 AI", exact: true }),
  ).toBeEnabled();
});

for (const code of [
  "browser_handback_pending",
  "browser_transport_error",
  "browser_timeout",
]) {
  test(`交还待确认不会标记成功，可明确确认同一次交还 ${code}`, async ({
    page,
  }) => {
    const actions: unknown[] = [];
    await mockSessions(page, () => [session]);
    await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
      route.fulfill({ json: { image: png } }),
    );
    await page.route("**/api/login-browser/takeover-1/human", (route) => {
      actions.push(route.request().postDataJSON());
      return route.fulfill(
        actions.length === 1
          ? {
              status: 409,
              json: {
                error: {
                  code,
                  message: "交还待确认",
                },
              },
            }
          : { json: { status: "handed_back", handed_back: true } },
      );
    });
    await page.clock.install();
    await page.goto("/login-browser/takeover-1");
    await expect(
      page.getByRole("img", { name: "远端登录页面截图" }),
    ).toBeVisible();
    await page
      .getByRole("button", { name: "登录完成，交还 AI", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "交还结果待确认", exact: true }),
    ).toBeVisible();
    await page.clock.fastForward(5000);
    expect(actions).toEqual([{ action: "done" }]);
    await page
      .getByRole("button", { name: "确认交还状态", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "已交还 AI", exact: true }),
    ).toBeVisible();
    expect(actions).toEqual([{ action: "done" }, { action: "done" }]);
  });
}

test("交还响应丢失只核对会话状态，不自动重放交还或输入", async ({ page }) => {
  let handedBack = false;
  const actions: unknown[] = [];
  await mockSessions(page, () => [
    { ...session, takeover_status: handedBack ? "handed_back" : "pending" },
  ]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.abort("failed");
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "登录完成，交还 AI", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "交还结果待确认", exact: true }),
  ).toBeVisible();
  await page.clock.fastForward(5000);
  expect(actions).toEqual([{ action: "done" }]);
  handedBack = true;
  await page.clock.fastForward(2500);
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  expect(actions).toEqual([{ action: "done" }]);
});

test("会话列表发现浏览器失败时终止画面，并且取消不掩盖恢复要求", async ({
  page,
}) => {
  let failed = false;
  await mockSessions(page, () => [
    {
      ...session,
      takeover_status: failed ? "cancelled" : "pending",
      ...(failed
        ? {
            failure_code: "browser_result_unknown",
            recovery_required: true,
            takeover_reason: "browser_unavailable",
          }
        : {}),
    },
  ]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) =>
    route.fulfill({
      json: {
        status: "cancelled",
        reason: "browser_unavailable",
        failure_code: "browser_result_unknown",
        recovery_required: true,
      },
    }),
  );
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  failed = true;
  await page.clock.fastForward(2500);
  await expect(
    page.getByRole("heading", { name: "浏览器需要恢复", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("img", { name: "远端登录页面截图" })).toHaveCount(
    0,
  );
  await page.getByRole("button", { name: "取消本次登录", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "浏览器需要恢复", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toHaveCount(0);
});

test("独立接管路由支持远端按键、文字并在交还后停止截图", async ({ page }) => {
  let human = true;
  let screenshots = 0;
  const actions: unknown[] = [];
  await mockSessions(page, () => [{ ...session, human }]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) => {
    screenshots++;
    return route.fulfill({ json: { image: png } });
  });
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    const action = route.request().postDataJSON();
    actions.push(action);
    if (action.action === "done") human = false;
    return route.fulfill({
      json:
        action.action === "done"
          ? { status: "handed_back", handed_back: true }
          : {},
    });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("textbox", { name: "远端浏览器键盘输入", exact: true })
    .focus();
  await page.keyboard.press("Tab");
  await expect.poll(() => actions.length).toBe(1);
  await page.getByRole("button", { name: "辅助输入" }).click();
  await page
    .getByRole("menuitem", { name: "打开文字输入框", exact: true })
    .click();
  const input = page.getByPlaceholder(
    "中文、密码或验证码，先点击画面中的输入框",
  );
  await input.fill("synthetic input");
  await page.getByRole("button", { name: /发送文字$/ }).click();
  await expect(input).toHaveValue("");
  await page.getByRole("button", { name: /登录完成，交还 AI$/ }).click();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  const afterDone = screenshots;
  await page.clock.fastForward(5000);
  expect(screenshots).toBe(afterDone);
  expect(actions).toEqual([
    { action: "press", text: "Tab" },
    { action: "type", text: "synthetic input" },
    { action: "done" },
  ]);
});

test("结束响应即使携带中文详情也停止截图轮询", async ({ page }) => {
  let screenshots = 0;
  await mockSessions(
    page,
    () => [],
    () => session,
  );
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) => {
    screenshots++;
    return route.fulfill({
      status: 404,
      json: { detail: "登录会话不存在或已失效" },
    });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("heading", { name: "本次接管已失效", exact: true }),
  ).toBeVisible();
  const afterEnded = screenshots;
  expect(afterEnded).toBeGreaterThan(0);
  await page.clock.fastForward(5000);
  expect(screenshots).toBe(afterEnded);
  await expect(page.getByRole("button", { name: /发送文字$/ })).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "返回项目", exact: true }),
  ).toHaveAttribute("href", "/projects/fgs/approvals?tab=login");
});

for (const viewport of [
  { width: 1366, height: 768 },
  { width: 1920, height: 1080 },
  { width: 390, height: 844 },
]) {
  test(`完整适配画面并保持点击、拖动坐标 ${viewport.width}×${viewport.height}`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport);
    const image = Buffer.from(
      `<svg xmlns="http://www.w3.org/2000/svg" width="1440" height="900">
      <rect width="1440" height="900" fill="#f8fafc"/>
      <path d="M0 0H1440V900H0Z" stroke="#4f46e5" stroke-width="16" fill="none"/>
      <rect x="510" y="240" width="420" height="420" rx="8" fill="white" stroke="#e2e8f0"/>
      <text x="550" y="300" font-size="24">Login preview · 1440 × 900</text>
      <rect x="550" y="350" width="340" height="48" fill="#eef2ff"/>
      <rect x="550" y="430" width="340" height="48" fill="#eef2ff"/>
      <rect x="550" y="530" width="340" height="48" rx="8" fill="#4f46e5"/>
      <text x="675" y="561" font-size="20" fill="white">Sign in</text>
      </svg>`,
    ).toString("base64");
    const actions: Array<Record<string, number | string>> = [];
    await mockSessions(page, () => [session]);
    await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
      route.fulfill({ json: { image, mimeType: "image/svg+xml" } }),
    );
    await page.route("**/api/login-browser/takeover-1/human", (route) => {
      actions.push(route.request().postDataJSON());
      return route.fulfill({ json: {} });
    });
    await page.goto("/login-browser/takeover-1");
    const frame = page.getByRole("img", { name: "远端登录页面截图" });
    await expect(frame).toBeVisible();
    await expect(page.getByRole("link", { name: "打开接管画面" })).toHaveCount(
      0,
    );
    const view = page.locator(".login-takeover-view");
    await expect
      .poll(async () => {
        const box = await frame.boundingBox();
        const container = await view.boundingBox();
        return (
          !!box &&
          !!container &&
          box.x >= container.x &&
          box.y >= container.y &&
          box.x + box.width <= container.x + container.width + 1 &&
          box.y + box.height <= container.y + container.height + 1
        );
      })
      .toBe(true);
    const box = (await frame.boundingBox())!;
    expect(box.width / box.height).toBeCloseTo(1.6, 2);
    await frame.click({ position: { x: box.width / 2, y: box.height / 2 } });
    await expect.poll(() => actions.length).toBe(1);
    expect(actions[0].x).toBeCloseTo(720, 0);
    expect(actions[0].y).toBeCloseTo(450, 0);
    await page.mouse.move(box.x + box.width * 0.25, box.y + box.height * 0.5);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width * 0.75, box.y + box.height * 0.5, {
      steps: 8,
    });
    await page.mouse.up();
    await expect.poll(() => actions.length).toBe(2);
    expect(actions[1].action).toBe("drag");
    expect(Math.abs(Number(actions[1].x) - 360)).toBeLessThan(3);
    expect(Math.abs(Number(actions[1].end_x) - 1080)).toBeLessThan(3);
    await page.screenshot({
      path: test.info().outputPath("takeover-fit.png"),
      fullPage: true,
    });
    await page.getByText("原始尺寸", { exact: true }).click();
    await expect
      .poll(async () => (await frame.boundingBox())?.width)
      .toBe(1440);
    await expect
      .poll(async () => (await frame.boundingBox())?.height)
      .toBe(900);
    // Native size must start at the top-left, with overflow reachable by scrolling.
    const actual = (await frame.boundingBox())!;
    const container = (await view.boundingBox())!;
    expect(actual.x).toBeCloseTo(container.x + 1, 0);
    expect(actual.y).toBeCloseTo(container.y + 1, 0);
    await page.getByText("适应窗口", { exact: true }).click();
    await expect
      .poll(async () => (await frame.boundingBox())?.width)
      .toBeCloseTo(box.width, 0);
  });
}

test("接管页无账号决定使用明确语义并移除画面", async ({ page }) => {
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({ json: {} });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "更多操作", exact: true }).click();
  await page
    .getByRole("menuitem", { name: "此站点无账号，跳过登录", exact: true })
    .click();
  await page.getByRole("button", { name: "跳过登录", exact: true }).click();
  await expect(page.getByRole("img", { name: "远端登录页面截图" })).toHaveCount(
    0,
  );
  expect(actions).toEqual([{ action: "no_account" }]);
});

test("点击后快速键入按顺序送达，键盘焦点可退出", async ({ page }) => {
  const actions: Array<Record<string, unknown>> = [];
  let releaseClick: () => void = () => {};
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", async (route) => {
    const action = route.request().postDataJSON();
    actions.push(action);
    if (action.action === "click")
      await new Promise<void>((resolve) => {
        releaseClick = resolve;
      });
    await route.fulfill({ json: {} });
  });
  await page.goto("/login-browser/takeover-1");
  await page.getByRole("img", { name: "远端登录页面截图" }).click();
  await expect.poll(() => actions.length).toBe(1);
  await page.keyboard.type("abc");
  await page.keyboard.press("Tab");
  await page.keyboard.press("ControlOrMeta+a");
  expect(actions).toHaveLength(1);
  releaseClick();
  await expect.poll(() => actions.length).toBe(6);
  expect(actions.slice(1)).toEqual([
    { action: "type", text: "a" },
    { action: "type", text: "b" },
    { action: "type", text: "c" },
    { action: "press", text: "Tab" },
    { action: "press", text: "ControlOrMeta+A" },
  ]);
  const area = page.getByRole("textbox", { name: "远端浏览器键盘输入" });
  await expect(area).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(area).not.toBeFocused();
  expect(actions).toHaveLength(6);
});

test("直接输入接收中文 IME 确认与无 keydown 文本，取消选字不发送", async ({
  page,
}) => {
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({ json: {} });
  });
  await page.goto("/login-browser/takeover-1");
  await page.getByRole("img", { name: "远端登录页面截图" }).click();
  const input = page.getByRole("textbox", {
    name: "远端浏览器键盘输入",
    exact: true,
  });
  await expect(input).toBeFocused();
  await expect(page.getByRole("button", { name: "远端 Tab" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "发送文字" })).toHaveCount(0);
  await expect.poll(() => actions.length).toBe(1);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Input.imeSetComposition", {
    text: "ni",
    selectionStart: 2,
    selectionEnd: 2,
  });
  await cdp.send("Input.imeSetComposition", {
    text: "你好",
    selectionStart: 2,
    selectionEnd: 2,
  });
  expect(actions).toHaveLength(1);
  await cdp.send("Input.insertText", { text: "你好" });
  await expect.poll(() => actions.length).toBe(2);
  expect(actions[1]).toEqual({ action: "type", text: "你好" });
  await expect(input).toHaveValue("");
  await cdp.send("Input.imeSetComposition", {
    text: "quxiao",
    selectionStart: 6,
    selectionEnd: 6,
  });
  await cdp.send("Input.imeSetComposition", {
    text: "",
    selectionStart: 0,
    selectionEnd: 0,
  });
  await expect(input).toHaveValue("");
  expect(actions).toHaveLength(2);
  // insertText uses the same native text-input path as paste/mobile input,
  // without changing the user's system clipboard.
  await page.keyboard.insertText("粘贴文字🙂");
  await page.keyboard.press("Backspace");
  await page.keyboard.press("Enter");
  await expect.poll(() => actions.length).toBe(5);
  expect(actions.slice(2)).toEqual([
    { action: "type", text: "粘贴文字🙂" },
    { action: "press", text: "Backspace" },
    { action: "press", text: "Enter" },
  ]);
  await cdp.detach();
});

test("未支持的 Shift 组合键不会变成远端普通回车", async ({ page }) => {
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({ json: {} });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page.getByRole("textbox", { name: "远端浏览器键盘输入" }).focus();
  await page.keyboard.press("Shift+Enter");
  await expect(page.getByText(/这个 Shift 组合键暂未映射/)).toBeVisible();
  expect(actions).toEqual([]);
  await page.keyboard.press("Enter");
  await expect.poll(() => actions.length).toBe(1);
  expect(actions).toEqual([{ action: "press", text: "Enter" }]);
});

test("不确定的输入冻结后续队列，仍可取消本次请求", async ({ page }) => {
  const actions: unknown[] = [];
  let releaseFailure: () => void = () => {};
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", async (route) => {
    actions.push(route.request().postDataJSON());
    if (actions.length === 1)
      await new Promise<void>((resolve) => {
        releaseFailure = resolve;
      });
    await route.fulfill({ status: 503, json: { detail: "操作结果不明" } });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page.getByRole("textbox", { name: "远端浏览器键盘输入" }).focus();
  await page.keyboard.type("abc");
  await expect.poll(() => actions.length).toBe(1);
  releaseFailure();
  await expect(
    page.getByText(/输入结果尚未确认，已停止继续输入/),
  ).toBeVisible();
  expect(actions).toEqual([{ action: "type", text: "a" }]);
  await expect(
    page.getByRole("textbox", { name: "远端浏览器键盘输入" }),
  ).toBeDisabled();
  await expect(page.getByRole("button", { name: "辅助输入" })).toBeDisabled();
  await expect(
    page.getByRole("button", { name: "取消本次登录", exact: true }),
  ).toBeEnabled();
  expect(actions).toHaveLength(1);
});

test("全屏中仍可使用辅助菜单，关闭确认不跳过登录", async ({ page }) => {
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({ json: {} });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "全屏操作", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "退出全屏", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "辅助输入" }).click();
  await page.getByRole("menuitem", { name: "全选", exact: true }).click();
  await expect.poll(() => actions.length).toBe(1);
  expect(actions).toEqual([{ action: "press", text: "ControlOrMeta+A" }]);
  await page.getByRole("button", { name: "更多操作", exact: true }).click();
  await page
    .getByRole("menuitem", { name: "此站点无账号，跳过登录", exact: true })
    .click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: /^取\s*消$/ }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(actions).toHaveLength(1);
  await page.getByRole("button", { name: "退出全屏", exact: true }).click();
});

test("先保存 Hint 再交还，交还待确认时再次确认不重复添加 Hint", async ({
  page,
}) => {
  const writes: Array<{ path: string; body: unknown }> = [];
  let releaseSave: () => void = () => {};
  let handbacks = 0;
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/projects/fgs/hints", async (route) => {
    writes.push({ path: "hints", body: route.request().postDataJSON() });
    await new Promise<void>((resolve) => {
      releaseSave = resolve;
    });
    await route.fulfill({ status: 201, json: { id: "h001" } });
  });
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    writes.push({ path: "human", body: route.request().postDataJSON() });
    handbacks++;
    return route.fulfill(
      handbacks === 1
        ? { status: 503, json: { detail: "暂未交还" } }
        : { json: { status: "handed_back", handed_back: true } },
    );
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "附带提示交还 AI", exact: true })
    .click();
  const input = page.getByLabel("Hint（可选）", { exact: true });
  await input.fill("已登录普通账号，请从当前页面继续。");
  await page.screenshot({
    path: test.info().outputPath("handoff-hint.png"),
    fullPage: true,
  });
  await page
    .getByRole("button", { name: "发送提示并交还 AI", exact: true })
    .click();
  await expect.poll(() => writes.length).toBe(1);
  expect(handbacks).toBe(0);
  releaseSave();
  await expect(
    page.getByRole("heading", { name: "交还结果待确认", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "确认交还状态", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("补充提示已保存到当前项目「提示」。", { exact: true }),
  ).toBeVisible();
  expect(writes).toEqual([
    {
      path: "hints",
      body: {
        content: "协同登录补充说明：\n已登录普通账号，请从当前页面继续。",
        creator: "user",
      },
    },
    { path: "human", body: { action: "done" } },
    { path: "human", body: { action: "done" } },
  ]);
});

test("Hint 保存失败保留文字且不交还控制权", async ({ page }) => {
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/projects/fgs/hints", (route) =>
    route.fulfill({ status: 503, json: { detail: "暂不可保存" } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({
      json: { status: "handed_back", handed_back: true },
    });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "附带提示交还 AI", exact: true })
    .click();
  const input = page.getByLabel("Hint（可选）", { exact: true });
  await input.fill("管理后台仍无权限。");
  await page
    .getByRole("button", { name: "发送提示并交还 AI", exact: true })
    .click();
  await expect(page.getByText(/提示未确认保存，尚未交还 AI/)).toBeVisible();
  await expect(input).toHaveValue("管理后台仍无权限。");
  await expect(input).toBeEnabled();
  expect(actions).toEqual([]);
});

test("提示可留空，直接交还不创建空 Hint", async ({ page }) => {
  let hints = 0;
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/projects/fgs/hints", (route) => {
    hints++;
    return route.fulfill({ json: { id: "unexpected" } });
  });
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.fulfill({
      json: { status: "handed_back", handed_back: true },
    });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "附带提示交还 AI", exact: true })
    .click();
  await page.getByRole("button", { name: "直接交还 AI", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  expect(hints).toBe(0);
  expect(actions).toEqual([{ action: "done" }]);
});

test("已确认交还不被晚到截图错误降级，新请求不会挤掉旧链接终态", async ({
  page,
}) => {
  let terminal = false,
    hold = false,
    held = false;
  let releaseShot = () => {};
  const oldView = (): BrowserSession => ({
    ...session,
    takeover_status: terminal ? "handed_back" : "pending",
    ...(terminal
      ? { failure_code: "browser_human_control", recovery_required: true }
      : {}),
  });
  await mockSessions(
    page,
    () => (terminal ? [{ ...session, session_id: "takeover-2" }] : [session]),
    oldView,
  );
  await page.route(
    "**/api/login-browser/takeover-1/screenshot",
    async (route) => {
      if (hold) {
        held = true;
        await new Promise<void>((resolve) => {
          releaseShot = resolve;
        });
        return route.fulfill({
          status: 409,
          json: {
            error: { code: "browser_handback_pending", message: "交还待确认" },
          },
        });
      }
      return route.fulfill({ json: { image: png } });
    },
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    terminal = true;
    return route.fulfill({
      json: { status: "handed_back", handed_back: true },
    });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  hold = true;
  await page.clock.fastForward(1600);
  await expect.poll(() => held).toBe(true);
  await page
    .getByRole("button", { name: "登录完成，交还 AI", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  releaseShot();
  await page.clock.fastForward(5000);
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "交还结果待确认", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "返回项目", exact: true }),
  ).toHaveAttribute("href", "/projects/fgs/approvals?tab=login");
});

test("截图先停止输入仍能接收原交还成功回执", async ({ page }) => {
  let handback = false,
    terminal = false;
  let releaseDone = () => {};
  await mockSessions(
    page,
    () => (terminal ? [] : [session]),
    () => ({
      ...session,
      takeover_status: terminal ? "handed_back" : "pending",
    }),
  );
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    handback
      ? route.fulfill({
          status: 409,
          json: {
            error: { code: "browser_handback_pending", message: "交还待确认" },
          },
        })
      : route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", async (route) => {
    handback = true;
    await new Promise<void>((resolve) => {
      releaseDone = resolve;
    });
    terminal = true;
    return route.fulfill({
      json: { status: "handed_back", handed_back: true },
    });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "登录完成，交还 AI", exact: true })
    .click();
  await expect.poll(() => handback).toBe(true);
  await page.clock.fastForward(1600);
  await expect(
    page.getByRole("heading", { name: "交还结果待确认", exact: true }),
  ).toBeVisible();
  releaseDone();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
});

test("运行结束从列表消失后仍通过单会话确认交还，终态停止轮询", async ({
  page,
}) => {
  let terminal = false,
    detailReads = 0;
  await page.route("**/api/login-browser", (route) =>
    route.fulfill({ json: terminal ? [] : [session] }),
  );
  await page.route("**/api/login-browser/takeover-1", (route) => {
    detailReads++;
    return route.fulfill({
      json: {
        ...session,
        takeover_status: terminal ? "handed_back" : "pending",
      },
    });
  });
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) =>
    route.abort("failed"),
  );
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "登录完成，交还 AI", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "交还结果待确认", exact: true }),
  ).toBeVisible();
  terminal = true;
  await page.clock.fastForward(2500);
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toBeVisible();
  const settledReads = detailReads;
  await page.clock.fastForward(5000);
  expect(detailReads).toBe(settledReads);
  await expect(
    page.getByRole("link", { name: "返回项目", exact: true }),
  ).toHaveAttribute("href", "/projects/fgs/approvals?tab=login");
});

test("取消不等待卡住的画面，显示后台清理并保持已取消终态", async ({ page }) => {
  let cancelled = false,
    cleanup = true,
    screenshotWaiting = false;
  let releaseShot = () => {};
  await mockSessions(
    page,
    () => (cancelled ? [] : [session]),
    () => ({
      ...session,
      takeover_status: cancelled ? "cancelled" : "pending",
      takeover_reason: cancelled ? "operator_cancelled" : undefined,
      cleanup_pending: cancelled && cleanup,
      recovery_required: cancelled && !cleanup,
    }),
  );
  await page.route(
    "**/api/login-browser/takeover-1/screenshot",
    async (route) => {
      screenshotWaiting = true;
      await new Promise<void>((resolve) => {
        releaseShot = resolve;
      });
      return route.fulfill({
        status: 409,
        json: {
          error: { code: "browser_result_unknown", message: "结果未知" },
        },
      });
    },
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    cancelled = true;
    return route.fulfill({
      json: {
        status: "cancelled",
        reason: "operator_cancelled",
        cleanup_pending: true,
        handed_back: false,
      },
    });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect.poll(() => screenshotWaiting).toBe(true);
  await page.getByRole("button", { name: "取消本次登录", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "已取消本次登录", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("正在结束浏览器接管，请稍候…", { exact: true }),
  ).toBeVisible();
  releaseShot();
  cleanup = false;
  await page.clock.fastForward(2500);
  await expect(
    page.getByText("浏览器仍需要恢复，请返回项目处理。", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "已取消本次登录", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "已交还 AI", exact: true }),
  ).toHaveCount(0);
});

test("已确认取消不会被迟到的交还回执覆盖", async ({ page }) => {
  let handback = false,
    cancelled = false;
  let releaseDone = () => {};
  await mockSessions(
    page,
    () => [session],
    () => ({
      ...session,
      takeover_status: cancelled ? "cancelled" : "pending",
      takeover_reason: cancelled ? "operator_cancelled" : undefined,
    }),
  );
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", async (route) => {
    if (route.request().postDataJSON().action === "dismiss") {
      cancelled = true;
      return route.fulfill({
        json: {
          status: "cancelled",
          reason: "operator_cancelled",
          handed_back: false,
        },
      });
    }
    handback = true;
    await new Promise<void>((resolve) => {
      releaseDone = resolve;
    });
    return route.fulfill({
      json: { status: "handed_back", handed_back: true },
    });
  });
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "登录完成，交还 AI", exact: true })
    .click();
  await expect.poll(() => handback).toBe(true);
  await page.getByRole("button", { name: "取消本次登录", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "已取消本次登录", exact: true }),
  ).toBeVisible();
  releaseDone();
  await expect(
    page.getByRole("heading", { name: "已取消本次登录", exact: true }),
  ).toBeVisible();
});

test("输入回执丢失后清空草稿并冻结发送，健康状态不会鼓励重发", async ({
  page,
}) => {
  const actions: unknown[] = [];
  await mockSessions(page, () => [session]);
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) =>
    route.fulfill({ json: { image: png } }),
  );
  await page.route("**/api/login-browser/takeover-1/human", (route) => {
    actions.push(route.request().postDataJSON());
    return route.abort("failed");
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "辅助输入" }).click();
  await page
    .getByRole("menuitem", { name: "打开文字输入框", exact: true })
    .click();
  const input = page.getByLabel("文字输入", { exact: true });
  await input.fill("synthetic input");
  await page.getByRole("button", { name: "发送文字", exact: true }).click();
  await expect(
    page.getByText(/输入结果尚未确认，已停止继续输入/),
  ).toBeVisible();
  await expect(input).toHaveValue("");
  await expect(
    page.getByRole("button", { name: "发送文字", exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "查看请求状态", exact: true }).click();
  await page.clock.fastForward(5000);
  await expect(input).toBeDisabled();
  expect(actions).toEqual([{ action: "type", text: "synthetic input" }]);
});

test("准备中的旧链接只轮询状态，确认准备完成后才加载画面", async ({ page }) => {
  let prepared = false,
    screenshots = 0;
  await mockSessions(
    page,
    () => [],
    () => ({
      ...session,
      human: prepared,
      prepare_pending: !prepared,
      takeover_status: "pending",
    }),
  );
  await page.route("**/api/login-browser/takeover-1/screenshot", (route) => {
    screenshots++;
    return route.fulfill({ json: { image: png } });
  });
  await page.clock.install();
  await page.goto("/login-browser/takeover-1");
  await expect(
    page.getByRole("heading", { name: "正在准备登录页面", exact: true }),
  ).toBeVisible();
  expect(screenshots).toBe(0);
  await expect(
    page.getByRole("button", { name: "取消本次登录", exact: true }),
  ).toBeEnabled();
  prepared = true;
  await page.clock.fastForward(2500);
  await expect(
    page.getByRole("img", { name: "远端登录页面截图" }),
  ).toBeVisible();
});

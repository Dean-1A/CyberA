import { test as base, expect } from "./fixtures/fgs";
import type { Approval } from "../../src/lib/types";

const test = base.extend<{
  approvals: {
    items: Approval[];
    posts: unknown[];
    error: boolean;
    conflict: boolean;
  };
}>({
  approvals: async ({ page, fgs }, use) => {
    fgs.detail.project.capabilities.push("approvals");
    fgs.detail.project.status = "active";
    const state = {
      items: [
        {
          id: "approval-1",
          run_id: "project/goal/execute/step/attempt-1",
          attempt: 1,
          tool: "bash",
          command:
            "curl --silent --show-error --include --connect-timeout 10 --max-time 20 --max-filesize 65536 'https://approval-target.example.test/'",
          status: "pending",
          created_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 600000).toISOString(),
          rationale:
            "仅对已授权目标的根路径发起一次只读 GET，记录响应状态，不携带登录凭据，也不跟随重定向。",
          audit_reason:
            "AI 审批分析：\n操作：对根路径发送 GET。\n目标：用户指定的测试服务。\n影响：发送请求但不提交表单。\n核对建议：确认目标在授权范围内。",
        },
      ] as Approval[],
      posts: [] as unknown[],
      error: false,
      conflict: false,
    };
    await page.route("**/api/projects/fgs/approvals**", async (route) => {
      if (route.request().method() === "POST") {
        state.posts.push(route.request().postDataJSON());
        if (state.conflict)
          return route.fulfill({
            status: 409,
            json: { detail: "approval changed; refresh the list" },
          });
        const [item] = state.items.splice(0, 1);
        return route.fulfill({ json: { ...item, status: "approved" } });
      }
      return route.fulfill({
        status: state.error ? 503 : 200,
        json: state.error ? { detail: "审批服务暂不可用" } : state.items,
      });
    });
    await page.goto("/projects/fgs/approvals");
    await expect(page.getByRole("article")).toHaveCount(1);
    await use(state);
  },
});

test("完整命令优先；批准需确认，双击初始按钮不会提交", async ({
  page,
  approvals,
}, testInfo) => {
  await expect(page.getByLabel("待执行命令")).toContainText(
    approvals.items[0].command,
  );
  await expect(page.getByText("AI 审批分析：", { exact: false })).toBeVisible();
  await expect(
    page.getByText("核对建议：确认目标在授权范围内。", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "批准一次", exact: true }),
  ).toBeEnabled();
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await page.getByRole("button", { name: "批准一次", exact: true }).dblclick();
  expect(approvals.posts).toHaveLength(0);
  await page.getByRole("button", { name: "批准一次", exact: true }).click();
  await expect(page.getByRole("button", { name: "确认批准" })).toBeVisible();
  await page.screenshot({
    path: testInfo.outputPath("confirm-desktop.png"),
    fullPage: true,
  });
  await page.getByRole("button", { name: /^取\s*消$/ }).click();
  await expect(page.getByRole("button", { name: "确认批准" })).toHaveCount(0);
  expect(approvals.posts).toHaveLength(0);
});

test("确认期间过期即失效，不发送决策", async ({
  page,
  approvals,
}, testInfo) => {
  await page.clock.install();
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await page.getByRole("button", { name: "批准一次", exact: true }).click();
  await page.clock.fastForward(660000);
  await expect(page.locator(".approval-expired-hint")).toHaveText("已失效");
  await expect(page.getByRole("button", { name: "确认批准" })).toHaveCount(0);
  expect(approvals.posts).toHaveLength(0);
  await page.screenshot({
    path: testInfo.outputPath("expired.png"),
    fullPage: true,
  });
});

test("刷新失败保留命令和备注，但撤销确认并禁用操作", async ({
  page,
  approvals,
}) => {
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await page.getByLabel("备注", { exact: true }).fill("仅限根路径");
  await page.getByRole("button", { name: "批准一次", exact: true }).click();
  approvals.error = true;
  await page
    .locator(".approvals-page")
    .getByRole("button", { name: /刷\s*新/ })
    .click();
  await expect(
    page.getByText("列表同步失败，请刷新", { exact: false }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "批准一次", exact: true }),
  ).toBeDisabled();
  await expect(page.getByLabel("备注", { exact: true })).toHaveValue(
    "仅限根路径",
  );
  expect(approvals.posts).toHaveLength(0);
});

test("其他终端处理冲突时显示错误，不伪报成功", async ({ page, approvals }) => {
  approvals.conflict = true;
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await page.getByRole("button", { name: "批准一次", exact: true }).click();
  await page.getByRole("button", { name: "确认批准" }).click();
  await expect(
    page.getByText("申请已失效或已处理，请刷新。"),
  ).toBeVisible();
  await expect(page.getByRole("status")).toHaveCount(0);
  await expect(page.getByRole("article")).toHaveCount(1);
  expect(approvals.posts).toHaveLength(1);
});

test("项目暂停后不能提交；窄屏完整展示命令与动作", async ({
  page,
  approvals,
  fgs,
}, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await page
    .getByRole("button", { name: "批准一次", exact: true })
    .scrollIntoViewIfNeeded();
  await page.screenshot({
    path: testInfo.outputPath("pending-mobile.png"),
    fullPage: true,
  });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  fgs.detail.project.status = "paused";
  await page.reload();
  await expect(page.getByText("项目未运行", { exact: true })).toBeVisible();
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await expect(
    page.getByRole("button", { name: "批准一次", exact: true }),
  ).toBeDisabled();
  expect(approvals.posts).toHaveLength(0);
});

test("刷新后命令发生变化，原确认不能授权新命令", async ({
  page,
  approvals,
}) => {
  await page.getByLabel("审批人", { exact: true }).fill("reviewer");
  await page.getByRole("button", { name: "批准一次", exact: true }).click();
  approvals.items[0].command = "curl https://different.invalid/";
  await page
    .locator(".approvals-page")
    .getByRole("button", { name: /刷\s*新/ })
    .click();
  await expect(page.getByLabel("待执行命令")).toContainText(
    "different.invalid",
  );
  await expect(page.getByRole("button", { name: "确认批准" })).toHaveCount(0);
  expect(approvals.posts).toHaveLength(0);
});

test("详情自动弹出审批，留空审批人即可批准且不离开调查图", async ({
  page,
  approvals,
}, testInfo) => {
  await page.goto("/projects/fgs/investigation");
  const dialog = page.getByRole("dialog", { name: "命令审批" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByLabel("待执行命令")).toContainText(
    approvals.items[0].command,
  );
  await page.screenshot({
    path: testInfo.outputPath("approval-popup.png"),
    fullPage: true,
  });
  await dialog.getByRole("button", { name: "批准一次", exact: true }).click();
  await dialog.getByRole("button", { name: "确认批准" }).click();
  await expect(dialog).toBeHidden();
  expect(approvals.posts).toEqual([
    { approved: true, decided_by: "未填写", note: "" },
  ]);
  await expect(page).toHaveURL(/\/investigation$/);
});

test("关闭弹窗不是拒绝，同批不重弹，新申请才重新提醒", async ({
  page,
  approvals,
}) => {
  await page.goto("/projects/fgs/investigation");
  const dialog = page.getByRole("dialog", { name: "命令审批" });
  await expect(dialog).toBeVisible();
  await dialog.locator(".ant-modal-close").click();
  await expect(dialog).toBeHidden();
  await page.getByRole("button", { name: /人工协同 \(1\)/ }).click();
  const hitlDrawer = page.getByRole("dialog", { name: "人工协同" });
  await expect(hitlDrawer).toBeVisible();
  await hitlDrawer.locator(".ant-drawer-close").click();
  await expect(hitlDrawer).toBeHidden();
  await expect(dialog).toBeHidden();
  expect(approvals.posts).toHaveLength(0);
  approvals.items.push({
    ...approvals.items[0],
    id: "approval-2",
    command: "curl https://new-request.invalid/",
  });
  await expect(dialog).toBeVisible({ timeout: 10000 });
  await expect(dialog.getByLabel("待执行命令")).toContainText(
    "new-request.invalid",
  );
  expect(approvals.posts).toHaveLength(0);
});

test("其他终端已处理时自动关闭旧审批，不再发送网页决策", async ({
  page,
  approvals,
}) => {
  await page.goto("/projects/fgs/investigation");
  const dialog = page.getByRole("dialog", { name: "命令审批" });
  await dialog.getByRole("button", { name: "批准一次", exact: true }).click();
  approvals.items = [];
  await expect(dialog).toBeHidden({ timeout: 10000 });
  expect(approvals.posts).toHaveLength(0);
});

test("窄屏弹窗可查看命令和处理按钮，关闭不触发审批", async ({
  page,
  approvals,
}, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/projects/fgs/investigation");
  const dialog = page.getByRole("dialog", { name: "命令审批" });
  await expect(dialog).toBeVisible();
  await dialog
    .getByRole("button", { name: "批准一次", exact: true })
    .scrollIntoViewIfNeeded();
  await page.screenshot({
    path: testInfo.outputPath("approval-popup-mobile.png"),
    fullPage: true,
  });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await dialog.locator(".ant-modal-close").click();
  await expect(dialog).toBeHidden();
  expect(approvals.posts).toHaveLength(0);
});

test("打开人工协同抽屉期间新审批到达，只显示单个抽屉不叠加命令审批弹窗", async ({
  page,
  approvals,
}) => {
  const incoming = {
    ...approvals.items[0],
    id: "approval-drawer-1",
    command: "curl https://drawer-only.invalid/",
  };
  approvals.items = [];
  await page.goto("/projects/fgs/investigation");
  await page.getByRole("button", { name: /人工协同/ }).click();
  const drawer = page.getByRole("dialog", { name: "人工协同" });
  await expect(drawer).toBeVisible();
  approvals.items.push(incoming);
  await expect(drawer.getByLabel("待执行命令")).toContainText(
    "drawer-only.invalid",
    { timeout: 10000 },
  );
  await expect(page.getByRole("dialog", { name: "命令审批" })).toHaveCount(0);
  await expect(page.getByRole("dialog")).toHaveCount(1);
});

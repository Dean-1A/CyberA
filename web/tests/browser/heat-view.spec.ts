import { test, expect } from "./fixtures/fgs";
import type { Core } from "cytoscape";

test("冷 Step 留在图上淡化，详情给出 Agent 看到的摘要与冻结输入", async ({
  page,
  fgs,
}) => {
  fgs.detail.intents = [
    {
      ...fgs.detail.intents![0],
      worker: undefined,
      concluded_at: "2026-11-15",
      execution: { checkpoint: "87/87 匿名软401" },
    },
    { ...fgs.detail.intents![1], from_facts: ["origin"] },
  ];
  fgs.detail.facts![0].claim = "匿名按实际方法测试87个端点，87/87软401";
  // The projection is its own read (GET /heat), not part of the project detail.
  fgs.heat = {
    view_version: "v1",
    hot_steps: ["i002"],
    hot_facts: [],
    heat_reasons: {},
    cold_cards: [
      {
        branch_key: "step:i001",
        subgoal_id: "sg001",
        title: "i065 匿名对照",
        member_step_ids: ["i001"],
        member_fact_ids: ["f001"],
        summary: "87/87 有效匿名对照",
        conditions: ["匿名；实际HTTP方法"],
        gaps: ["已登录用户访问他人对象未验证"],
        source_refs: [{ kind: "fact", id: "f001" }],
        observations: [
          {
            fact_id: "f001",
            claim: "匿名按实际方法测试87个端点，87/87软401",
            basis: "observed",
          },
        ],
        status: "valid",
        invalid_reasons: [],
        version_id: "digest-v1",
      },
    ],
  };
  fgs.detail.intents.push({
    ...fgs.detail.intents[0],
    id: "i066",
    produced: ["f299"],
    execution: { checkpoint: "0/138有效测量；测量失败" },
  });
  fgs.detail.facts!.push({
    id: "f299",
    claim: "138个端点未得到有效测量，不能计为已测试",
  });
  fgs.heat.cold_cards.push({
    ...fgs.heat.cold_cards[0],
    branch_key: "step:i066",
    title: "i066 测量失败",
    member_step_ids: ["i066"],
    member_fact_ids: ["f299"],
    summary: "0/138 有效测量；测量失败，不能计为已测试",
    gaps: ["138个端点有效样本缺失"],
    source_refs: [{ kind: "fact", id: "f299" }],
    // The card lists the basis it inherited too; the Agent sees only products.
    observations: [
      { fact_id: "f001", claim: "匿名按实际方法测试87个端点，87/87软401" },
      { fact_id: "f299", claim: "138个端点未得到有效测量，不能计为已测试" },
    ],
    status: "stale",
    invalid_reasons: ["f299 内容已变化"],
  });
  await page.route("**/api/projects/fgs/runs/d1/input", (route) =>
    route.fulfill({
      json: {
        run_id: "d1",
        spec_sha256: "frozen-sha-1",
        frozen_at: "2026-11-15",
        history_available: true,
        history_note: "本Run冻结输入；不含接续会话历史与后续工具回执",
        resume_session_from: "prior-session",
        prompt: { text: "87/87 匿名；0/138 测量失败（本轮启动时）" },
      },
    }),
  );
  await page.goto("/projects/fgs/investigation");
  await page
    .getByRole("button", { name: "展开全部子目标", exact: true })
    .click();
  // The cold Step stays a Step card; no summary node replaces it.
  const card = page.getByRole("button", { name: /^i001 · .* · 冷/ }).first();
  await expect(card).toBeVisible();
  await expect(page.getByRole("button", { name: /冷摘要/ })).toHaveCount(0);
  const opacity = () =>
    page.locator(".cytoscape").evaluate((host) =>
      Number(
        (host as HTMLElement & { _cyreg: { cy: Core } })._cyreg.cy
          .getElementById("intent:i001")
          .style("opacity"),
      ),
    );
  await expect.poll(opacity).toBeLessThan(1);
  await card.focus();
  await card.press("Enter");
  await expect.poll(opacity).toBe(1);
  const summary = page.getByRole("region", { name: "冷摘要", exact: true });
  await expect(summary).toContainText("有效");
  await expect(summary).toContainText("匿名；实际HTTP方法");
  await expect(summary).toContainText("已登录用户访问他人对象未验证");
  // The summary is the Step's checkpoint, shown once in the Step details.
  await expect(page.getByText("87/87 匿名软401")).toHaveCount(1);
  await expect(page.getByRole("button", { name: /冷分支/ })).toHaveCount(0);
  // A stale summary looks the same on the graph; its details say why.
  const failed = page.getByRole("button", { name: /^i066 · .* · 冷/ }).first();
  await failed.focus();
  await failed.press("Enter");
  await expect(summary).toContainText("已失效");
  await expect(summary).toContainText("f299 内容已变化");
  await expect(summary).toContainText("138个端点未得到有效测量");
  // Only Facts this Step produced; i066 did not produce f001.
  await expect(
    summary.getByRole("button", { name: "f001", exact: true }),
  ).toHaveCount(0);
  await card.focus();
  await card.press("Enter");
  await page.getByRole("button", { name: "f001", exact: true }).click();
  await expect(
    page.getByText("匿名按实际方法测试87个端点，87/87软401", { exact: true }),
  ).toBeVisible();
  await page.getByRole("tab", { name: "轨迹", exact: true }).click();
  await page
    .locator(".run-log-row", { hasText: "建立两个方向" })
    .getByRole("button", { name: /模型输入/ })
    .click();
  await expect(page.getByRole("dialog")).toContainText("冻结输入");
  await expect(page.getByRole("dialog")).toBeVisible();
  await expect(page.getByRole("dialog")).toContainText("frozen-sha-1");
  await expect(page.getByRole("dialog")).toContainText(
    "不含接续会话历史与后续工具回执",
  );
  await expect(page.getByRole("dialog")).toContainText("prior-session");
  await expect(page.getByRole("dialog")).toContainText(
    "87/87 匿名；0/138 测量失败（本轮启动时）",
  );
});

test("实时刷新复热依据显示新步骤引用原因，子目标默认折叠", async ({
  page,
  fgs,
}) => {
  // Legacy location: a server that still embeds the projection in the detail.
  fgs.detail.fgs_projection = {
    view_version: "reheated",
    hot_steps: ["i001", "i002"],
    hot_facts: ["f001"],
    heat_reasons: { f001: ["旧Fact被新Step i002直接引用，恢复热依赖"] },
    cold_cards: [],
  };
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByRole("button", { name: /i001 ·/ })).toHaveCount(0);
  // Fact nodes are drawn on the full graph; the main line keeps them on cards.
  await page.getByRole("button", { name: "全部", exact: true }).click();
  await expect(page.getByRole("button", { name: /i001 ·/ })).toBeVisible();
  const fact = page.getByRole("button", { name: /f001 ·/ }).first();
  await fact.focus();
  await fact.press("Enter");
  await expect(
    page.getByText("旧Fact被新Step i002直接引用，恢复热依赖", { exact: true }),
  ).toBeVisible();
});


test("无资产能力的调查项目同样读取热度投影", async ({ page, fgs }) => {
  expect(fgs.detail.project.capabilities).not.toContain("asset_inventory");
  fgs.heat = {
    view_version: "v1",
    hot_steps: [],
    hot_facts: [],
    heat_reasons: {},
    cold_cards: [
      {
        branch_key: "step:i001",
        subgoal_id: "sg001",
        title: "i001 基线复核",
        member_step_ids: ["i001"],
        member_fact_ids: ["f001"],
        summary: "基线复核已完成",
        conditions: [],
        gaps: [],
        source_refs: [{ kind: "fact", id: "f001" }],
        status: "valid",
        invalid_reasons: [],
        version_id: "digest-v1",
      },
    ],
  };
  await page.goto("/projects/fgs/investigation");
  await page
    .getByRole("button", { name: "展开全部子目标", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: /^i001 · .* · 冷/ }).first(),
  ).toBeVisible();
});

test("热度读取返回非投影内容时回退而不崩溃", async ({ page, fgs }) => {
  await page.route("**/api/projects/fgs/heat", (route) =>
    route.fulfill({ status: 200, contentType: "text/plain", body: "null" }),
  );
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByRole("button", { name: "适配图形" })).toBeVisible();
});

test("暂停项目不轮询，手动刷新仍更新详情、Run 和热图", async ({
  page,
  fgs,
}) => {
  fgs.detail.project.status = "paused";
  const paths = [
    "/api/projects/fgs",
    "/api/projects/fgs/runs",
    "/api/projects/fgs/heat",
  ];
  const counts = paths.map(() => 0);
  page.on("response", (response) => {
    if (!response.ok()) return;
    const index = paths.indexOf(new URL(response.url()).pathname);
    if (index >= 0) counts[index] += 1;
  });

  await page.clock.install();
  await page.goto("/projects/fgs/investigation");
  await expect(page.getByRole("button", { name: "适配图形" })).toBeVisible();
  await expect.poll(() => counts).toEqual([1, 1, 1]);
  // Past one 4 s poll interval; a mocked poll would answer within the
  // short real wait that follows.
  await page.clock.fastForward(4500);
  await page.waitForTimeout(300);
  expect(counts).toEqual([1, 1, 1]);

  await page.getByRole("button", { name: /刷新$/ }).click();
  await expect.poll(() => counts).toEqual([2, 2, 2]);
});

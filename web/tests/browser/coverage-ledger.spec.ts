import { test, expect } from "./fixtures/fgs";

const entry = {
  observation_id: "exclusion-new",
  asset_id: "asset-site",
  kind: "web_origin",
  label: "https://coverage-fixture.test",
  scope_status: "in_scope",
  run_id: "run-exclusion-1",
  attempt: 2,
  intent_id: "i001",
  created_at: "2026-11-15T12:00:00Z",
  valid: true,
  reason_code: "no_attack_surface",
  rationale: "匿名 GET 实测为静态资源，无参数或身份边界",
  retest_when: "新增动态行为或鉴权时重测",
  probe_observation_id: "probe-1",
  probe_summary: "匿名 GET；200，纯静态首页",
  probe_summary_truncated: false,
  probe_run_id: "run-probe-0",
  probe_intent_id: "i000",
};

function catalogAsset(index: number) {
  return {
    id: `catalog-${index}`,
    kind: "endpoint",
    label: `GET https://catalog.example.test/entries/${index}`,
    scope_status: "in_scope",
    first_seen_at: entry.created_at,
    last_seen_at: entry.created_at,
    has_verification_fact: index % 4 === 0 || index % 4 === 3,
    has_valid_exclusion: index % 4 === 1 || index % 4 === 3,
    has_exclusion_record: index % 4 === 1 || index % 4 === 3,
  };
}

test("台账入口、历史分页、理由筛选和原始探测追溯", async ({
  page,
  fgs,
}, testInfo) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  const requests: URL[] = [];
  await page.route("**/api/projects/fgs/coverage-ledger/assets?*", (route) =>
    route.fulfill({
      json: {
        items: Array.from({ length: 4 }, (_, i) => ({
          ...catalogAsset(i),
          coverage_basis: {
            facts:
              i === 0
                ? {
                    count: 2,
                    latest: {
                      id: "f010",
                      claim: "匿名 GET 返回 401，鉴权生效",
                      created_at: entry.created_at,
                      intent_id: "i007",
                    },
                  }
                : null,
            exclusion:
              i === 1
                ? {
                    observation_id: "exclusion-new",
                    intent_id: "i001",
                    reason_code: "no_attack_surface",
                    rationale: "纯静态资源，无参数或身份边界",
                    created_at: entry.created_at,
                  }
                : null,
            findings:
              i === 0
                ? {
                    count: 1,
                    top: { id: 9, title: "越权读取订单", severity: "high" },
                  }
                : null,
          },
        })),
        total: 4,
        next_cursor: null,
      },
    }),
  );
  await page.route("**/api/projects/fgs/coverage-ledger?*", (route) => {
    const url = new URL(route.request().url());
    requests.push(url);
    const older = url.searchParams.get("cursor") === "80";
    return route.fulfill({
      json: {
        project_id: "fgs",
        total: 2,
        note: "逐次排除记录保留原始条件；有效排除计入资产覆盖，不代表所有风险均已验证。",
        items: [
          {
            ...entry,
            ...(older
              ? {
                  observation_id: "exclusion-old",
                  valid: false,
                  rationale: "历史记录缺少探测引用",
                }
              : {}),
          },
        ],
        previous_cursor: older ? 0 : null,
        next_cursor: older ? null : 80,
      },
    });
  });
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({ json: { total: 5, tested: 3, excluded_total: 2 } }),
  );
  await page.route(
    "**/api/projects/fgs/assets/asset-site/observations?*",
    (route) => {
      expect(
        new URL(route.request().url()).searchParams.get("observation_id"),
      ).toBe("probe-1");
      return route.fulfill({
        json: {
          items: [
            {
              id: "probe-1",
              summary: "原始请求条件与响应证据",
              attributes_json: { method: "GET", identity: "anonymous" },
            },
          ],
        },
      });
    },
  );
  await page.route("**/api/projects/fgs/assets?*", (route) =>
    route.fulfill({ json: { items: [], total: 0, next_cursor: null } }),
  );
  await page.route("**/api/projects/fgs/assets/summary", (route) =>
    route.fulfill({
      json: { total: 5, by_kind: {}, root_domains: 0, subdomains: 0 },
    }),
  );
  await page.goto("/projects/fgs/investigation");
  await page.getByRole("tab", { name: /资产/ }).click();
  await page.getByText("覆盖", { exact: true }).click();
  await expect(page).toHaveURL(/\/projects\/fgs\/coverage$/);
  await expect(
    page.getByRole("heading", { name: "覆盖", exact: true }),
  ).toBeVisible();
  const figures = page.getByRole("group", { name: "覆盖概况" });
  await expect(figures).toContainText("范围内已覆盖3 / 5");
  await expect(figures).toContainText("覆盖率60%");
  // A countable figure is a filter: it narrows the list and toggles back.
  const excluded = figures.getByRole("button", { name: "有效排除 2" });
  await excluded.click();
  await expect(page).toHaveURL(/coverage_status=excluded/);
  await expect(excluded).toHaveAttribute("aria-pressed", "true");
  await excluded.click();
  await expect(page).not.toHaveURL(/coverage_status=/);
  await expect(
    page.getByRole("link", { name: "查看范围内资产" }),
  ).toHaveAttribute(
    "href",
    "/projects/fgs/assets?dimension=all&scope=in_scope",
  );
  await expect(page.getByRole("heading", { name: "全部资产" })).toBeVisible();
  const rows = page.getByRole("table").getByRole("row");
  await expect(rows.nth(1)).toContainText("已验证");
  // Each row says how it was covered, without leaving the ledger.
  await expect(rows.nth(1)).toContainText(
    "i007匿名 GET 返回 401，鉴权生效等 2 条",
  );
  await expect(rows.nth(1)).toContainText("高危越权读取订单");
  await expect(rows.nth(2)).toContainText("有排除记录");
  await expect(rows.nth(2)).toContainText(
    "无可测攻击面纯静态资源，无参数或身份边界",
  );
  await expect(rows.nth(3)).toContainText("待覆盖");
  await expect(rows.nth(4)).toContainText("已验证");
  await expect(rows.nth(4)).toContainText("有排除记录");
  expect(requests).toHaveLength(0);
  await page.getByRole("link", { name: "排除历史", exact: true }).click();
  await expect(page).toHaveURL(/ledger_view=history/);
  await expect(
    page.getByText(entry.retest_when, { exact: true }),
  ).toBeVisible();
  await page.screenshot({
    path: testInfo.outputPath("coverage-ledger.png"),
    fullPage: true,
  });
  await expect(
    page.getByRole("link", { name: "i001", exact: true }),
  ).toHaveAttribute("href", "/projects/fgs/investigation?node=intent:i001");
  await page.getByRole("button", { name: "查看原始观察", exact: true }).click();
  await expect(
    page.getByText("原始请求条件与响应证据", { exact: false }),
  ).toBeVisible();
  await page.getByRole("button", { name: "下一页", exact: true }).click();
  await expect(
    page.getByText("历史记录缺少探测引用", { exact: true }).first(),
  ).toBeVisible();
  await expect(
    page.getByText("缺少可核对的本项目探测依据；此记录不能独立计入覆盖"),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "下一页", exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "上一页", exact: true }).click();
  await page.locator(".list-toolbar-filters .ant-select-selector").click();
  await page.getByText("所需凭据不可用", { exact: true }).click();
  await expect
    .poll(() => requests.at(-1)?.searchParams.get("reason_code"))
    .toBe("requires_credential_unavailable");
  await page
    .getByRole("textbox", { name: "搜索覆盖资产" })
    .fill("fixture.test");
  await expect
    .poll(() => requests.at(-1)?.searchParams.get("query"))
    .toBe("fixture.test");
});

test("满页台账在笔记本上展示多条完整记录，手机可打开详情并返回", async ({
  page,
  fgs,
}) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  const items = Array.from({ length: 25 }, (_, index) => ({
    ...entry,
    observation_id: `record-${index}`,
    kind: "endpoint",
    label: `GET https://catalog.example.test/entries/${index}`,
    rationale: "历史记录保留当时的处理条件和复核依据。".repeat(8),
  }));
  await page.route("**/api/projects/fgs/login", (route) =>
    route.fulfill({
      json: {
        can_prepare: true,
        accounts: ["A", "B"],
        sessions: [],
        requests: [],
      },
    }),
  );
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({
      json: { total: 60, tested: 50, excluded_total: 30 },
    }),
  );
  await page.route("**/api/projects/fgs/coverage-ledger?*", (route) =>
    route.fulfill({
      json: { items, total: 60, next_cursor: 25 },
    }),
  );
  await page.route("**/api/projects/fgs/coverage-ledger/assets?*", (route) =>
    route.fulfill({
      json: {
        items: Array.from({ length: 25 }, (_, i) => catalogAsset(i)),
        total: 60,
        next_cursor: 25,
      },
    }),
  );
  await page.setViewportSize({ width: 1366, height: 768 });
  await page.goto("/projects/fgs/coverage");
  const rows = page.getByRole("table").getByRole("row");
  await expect(rows).toHaveCount(26);
  await expect(rows.nth(8)).toBeInViewport({ ratio: 0.99 });
  await page.screenshot({
    path: test.info().outputPath("coverage-inventory-desktop.png"),
  });
  await rows.last().scrollIntoViewIfNeeded();
  await expect(rows.last()).toBeInViewport({ ratio: 0.99 });
  await expect(
    page.getByRole("columnheader", { name: "资产", exact: true }),
  ).toBeInViewport();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/projects/fgs/coverage?record=missing");
  await page
    .getByRole("button", { name: items[1].label, exact: true })
    .press("Enter");
  const panel = page.getByRole("article", { name: "排除记录" });
  await expect(panel).toBeFocused();
  await expect(
    panel.getByRole("heading", { name: /entries\/1/ }),
  ).toBeInViewport();
  await panel.getByRole("button", { name: "返回列表" }).click();
  await expect(page.getByRole("heading", { name: "排除历史" })).toBeFocused();
  // Re-picking the record the URL already names still opens its details.
  await page
    .getByRole("button", { name: items[1].label, exact: true })
    .press("Enter");
  await expect(panel).toBeFocused();
});

test("空台账明确说明未记录不代表安全", async ({ page, fgs }) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  await page.route("**/api/projects/fgs/coverage-ledger?*", (route) =>
    route.fulfill({ json: { items: [], total: 0, next_cursor: null } }),
  );
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({ json: { total: 5, tested: 0, excluded_total: 0 } }),
  );
  await page.goto("/projects/fgs/coverage?ledger_view=history");
  const summary = page.getByRole("region", { name: "结项摘要" });
  await expect(summary.getByText("尚未结项", { exact: true })).toBeVisible();
  await expect(
    summary.getByText("缺口尚未汇总", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("暂无排除记录", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "下一页", exact: true }),
  ).toBeDisabled();
});

test("全部资产的状态筛选、翻页与单资产排除历史彼此独立", async ({
  page,
  fgs,
}) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  const pending = { ...catalogAsset(2), has_exclusion_record: true };
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({
      json: { total: 3, tested: 1, excluded_total: 0 },
    }),
  );
  await page.route("**/api/projects/fgs/coverage-ledger/assets?*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const second = params.get("cursor") === "11";
    const onlyPending = params.get("status") === "pending";
    return route.fulfill({
      json: {
        items: onlyPending || second ? [pending] : [catalogAsset(0)],
        total: onlyPending ? 1 : 3,
        next_cursor: onlyPending || second ? null : 11,
        previous_cursor: second ? 0 : null,
      },
    });
  });
  await page.route("**/api/projects/fgs/coverage-ledger?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("asset_id")).toBe(
      pending.id,
    );
    return route.fulfill({
      json: {
        items: [{ ...entry, asset_id: pending.id, valid: false }],
        total: 1,
        next_cursor: null,
      },
    });
  });
  await page.goto("/projects/fgs/coverage");
  await page.getByRole("button", { name: "下一页" }).click();
  await expect(page).toHaveURL(/asset_cursor=11/);
  await expect(page.getByRole("row").nth(1)).toContainText("待覆盖");
  await page.getByRole("button", { name: "上一页" }).click();
  await expect(page.getByRole("row").nth(1)).toContainText("已验证");
  await page.getByText("全部状态", { exact: true }).click();
  await page
    .locator(".ant-select-dropdown:visible")
    .getByText("待覆盖", { exact: true })
    .click();
  await expect(page).toHaveURL(/coverage_status=pending/);
  const row = page.getByRole("row").nth(1);
  await expect(row).toContainText("有排除记录");
  await expect(row).toContainText("待覆盖");
  await expect(row).not.toContainText("已验证");
  await page.getByRole("link", { name: "查看该资产排除历史" }).click();
  await expect(page.getByRole("heading", { name: "排除历史" })).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("heading", { name: "全部资产" })).toBeVisible();
  await expect(page).toHaveURL(/coverage_status=pending/);
});

test("URL 指定的记录不在当前页时不替换成第一行", async ({ page, fgs }) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  await page.route("**/api/projects/fgs/coverage-ledger?*", (route) =>
    route.fulfill({ json: { items: [entry], total: 1, next_cursor: null } }),
  );
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({ json: { total: 5, tested: 3, excluded_total: 2 } }),
  );
  await page.goto("/projects/fgs/coverage?record=exclusion-missing");
  await expect(page.getByText("当前页无此记录", { exact: true })).toBeVisible();
  await expect(page.getByText("复测条件", { exact: true })).toBeHidden();
  await page.getByRole("button", { name: "清除选择", exact: true }).click();
  await expect(page).not.toHaveURL(/record=/);
  await expect(page.getByText("复测条件", { exact: true })).toBeVisible();
});

test("台账搜索停顿后才请求，连续输入只产生一次查询", async ({ page, fgs }) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  const queries: string[] = [];
  await page.route("**/api/projects/fgs/coverage-ledger?*", (route) => {
    const query = new URL(route.request().url()).searchParams.get("query");
    if (query) queries.push(query);
    return route.fulfill({
      json: { items: [entry], total: 1, next_cursor: null },
    });
  });
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({ json: { total: 5, tested: 3, excluded_total: 2 } }),
  );
  await page.goto("/projects/fgs/coverage?ledger_view=history");
  await page
    .getByRole("textbox", { name: "搜索覆盖资产" })
    .pressSequentially("fixt", { delay: 30 });
  await expect.poll(() => queries).toEqual(["fixt"]);
});

test("仅台账收口的 Step 显示已完成并可返回台账", async ({ page, fgs }) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  fgs.detail.intents![0] = {
    ...fgs.detail.intents![0],
    to: null,
    produced: [],
    concluded_at: "2026-11-15T12:00:00Z",
    execution: {
      outcome: "completed",
      checkpoint: "静态路径已完成有据排除",
      coverage: {
        count: 2,
        observation_ids: ["exclusion-new", "exclusion-old"],
      },
    },
  };
  await page.route("**/api/projects/fgs/intents/i001/assets*", (route) =>
    route.fulfill({ json: { items: [], total: 0, next_cursor: null } }),
  );
  await page.goto("/projects/fgs/investigation?node=intent:i001");
  await expect(page.getByText("已登记覆盖记录", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("link", { name: "覆盖记录 · 2 条排除", exact: true }),
  ).toHaveAttribute(
    "href",
    "/projects/fgs/coverage?ledger_view=history&intent_id=i001",
  );
});

test("覆盖台账在同一张表里显示资产覆盖和风险覆盖，可从缺口回到 Step", async ({
  page,
  fgs,
}, testInfo) => {
  fgs.detail.project.capabilities.push("asset_inventory", "asset_intel");
  fgs.detail.project.status = "completed";
  fgs.detail.phase = "awaiting_goal_decision";
  fgs.detail.goals![0].status = "achieved";
  fgs.detail.goals![0].achieved_via_intent_id = "i-review";
  fgs.detail.facts = [
    {
      id: "f001",
      claim: "目录接口的输入处理未验证",
      evidence: "仅记录到一次正常响应。",
      asset_ids: ["a_catalog"],
    },
    {
      id: "f002",
      claim: "状态接口没有可注入的输入",
      asset_ids: ["a_status"],
    },
  ];
  const counts = {
    entries: 3,
    assets: 2,
    gaps: 1,
    by_outcome: { not_applicable: 1, no_issue_found: 1, reported: 1 },
    by_area: {
      injection: { not_applicable: 1, no_issue_found: 1 },
      xss: { reported: 1 },
    },
  };
  fgs.detail.intents!.push({
    id: "i-review",
    goal_id: "g001",
    description: "离线结项分析",
    to: "goal",
    from_facts: ["f001", "f002"],
    created_at: "2026-11-19T11:00:00Z",
    execution: {
      completion: {
        outcome: "completed_with_unverified_gaps",
        // Counts as of completion; the entries themselves stay in the ledger.
        risk_coverage: {
          ...counts,
          pk_max: 2,
          completeness: { complete: false, state: "manual", label: "人工结项" },
        },
      },
    },
  });
  const coverageEntry = (risk_area: string, outcome: string, more = {}) => ({
    observation_id: `o-${risk_area}`,
    asset_id: "",
    risk_area,
    outcome,
    evidence: null,
    reason: null,
    gap: null,
    intent_id: "i001",
    created_at: "2026-11-19T10:00:00Z",
    ...more,
  });
  const asset = (
    id: string,
    kind: string,
    label: string,
    entries: object[] = [],
  ) => ({
    id,
    kind,
    label,
    scope_status: "in_scope",
    first_seen_at: entry.created_at,
    last_seen_at: entry.created_at,
    has_verification_fact: entries.length > 0,
    has_valid_exclusion: false,
    has_exclusion_record: false,
    risk_coverage: entries,
  });
  const assets = [
    asset("a_status", "endpoint", "GET https://fixture.test/api/status", [
      coverageEntry("injection", "not_applicable", { reason: "接口没有输入" }),
    ]),
    asset("a_catalog", "endpoint", "GET https://fixture.test/api/catalog", [
      coverageEntry("injection", "no_issue_found", { gap: "no_evidence" }),
      coverageEntry("xss", "reported", { evidence: "f001" }),
    ]),
    asset("a_new", "endpoint", "POST https://fixture.test/api/orders"),
    asset("a_site", "web_origin", "https://fixture.test"),
  ];
  const requested: (string | null)[] = [];
  await page.route("**/api/projects/fgs/coverage-ledger/assets?*", (route) => {
    const filter = new URL(route.request().url()).searchParams.get("risk");
    requested.push(filter);
    const items = filter === "gaps" ? [assets[1]] : assets;
    return route.fulfill({
      json: { items, total: items.length, next_cursor: null },
    });
  });
  await page.route("**/api/projects/fgs/assets/coverage", (route) =>
    route.fulfill({
      json: {
        total: 4,
        tested: 2,
        excluded_total: 0,
        // One entry was recorded after the completion snapshot.
        risk_coverage: { ...counts, pk_max: 3 },
      },
    }),
  );
  await page.route("**/api/projects/fgs/intents/i001/assets*", (route) =>
    route.fulfill({ json: { items: [], total: 0, next_cursor: null } }),
  );

  await page.goto("/projects/fgs/coverage?asset=a_catalog");
  await expect(page.getByRole("heading", { name: "全部资产" })).toBeVisible();
  const overview = page.getByRole("group", { name: "覆盖概况" });
  await expect(overview).toContainText("范围内已覆盖2 / 4");
  await expect(overview).toContainText("风险覆盖3 项 / 2 个资产");
  await expect(
    overview.getByRole("button", { name: "已登记资产 2" }),
  ).toBeVisible();
  await expect(
    page.getByText("带未验证缺口完成", { exact: true }),
  ).toBeVisible();

  const rows = page.getByRole("table").getByRole("row");
  await expect(rows).toHaveCount(5);
  await expect(
    page.getByRole("columnheader", { name: "风险覆盖", exact: true }),
  ).toBeVisible();
  await expect(rows.nth(1)).toContainText("1 类");
  await expect(rows.nth(2)).toContainText("2 类，1 项缺口");
  await expect(rows.nth(2)).toContainText("注入");
  await expect(rows.nth(3)).toContainText("未登记");

  const detail = page.getByRole("article", { name: "资产覆盖详情" });
  await expect(detail.getByText("未发现", { exact: true })).toBeVisible();
  await expect(detail.getByText("已报告", { exact: true })).toBeVisible();
  await expect(
    detail.getByText("未发现但缺少依据", { exact: true }),
  ).toBeVisible();
  await page.screenshot({
    path: testInfo.outputPath("coverage-merged.png"),
    fullPage: true,
  });

  const summary = page.getByRole("region", { name: "结项摘要" });
  await expect(summary.getByText("已完成", { exact: true })).toBeVisible();
  await expect(
    summary.getByText("不完整（人工结项）", { exact: true }),
  ).toBeVisible();
  await expect(
    summary.getByText("1 项风险覆盖缺口", { exact: true }),
  ).toBeVisible();
  await expect(
    summary.getByText("结项后有新记录", { exact: true }),
  ).toBeVisible();
  await summary.getByRole("button", { name: "查看缺口", exact: true }).click();
  await expect(page).toHaveURL(/\/coverage\?risk_filter=gaps$/);
  await expect(rows).toHaveCount(2);
  expect(requested).toContain("gaps");
  await expect(
    page.getByRole("combobox", { name: "风险覆盖", exact: true }),
  ).toBeVisible();
  // The gap figure is the same filter as the toolbar select.
  await overview.getByRole("button", { name: "风险覆盖缺口 1" }).click();
  await expect(page).not.toHaveURL(/risk_filter=/);

  await page.goto("/projects/fgs/coverage?asset=a_catalog");
  await detail.getByRole("link", { name: "i001" }).first().click();
  await expect(page).toHaveURL(/\/investigation\?node=intent:i001$/);
});

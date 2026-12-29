import type { Page, Route } from "@playwright/test";
import type { Project } from "../../src/lib/types";
import { test, expect, mockApi } from "./fixtures/test";

function project(index: number): Project {
  return {
    id: `dast-${index}`,
    project_type: "dast",
    title: `dast project ${index}`,
    status: "completed",
    capabilities: [],
    read_only: true,
    created_at: new Date(Date.UTC(2026, 0, 1, 0, index)).toISOString(),
  };
}

const RANK: Record<string, number> = {
  active: 0,
  paused: 1,
  failed: 2,
  completed: 3,
  initializing: 4,
};

const ACTIVE = ["active", "initializing"];

function summaryOf(rows: Project[]) {
  const scenarios: Record<
    string,
    {
      total: number;
      active: number;
      completed: number;
      failed: number;
      paused: number;
    }
  > = {};
  for (const row of rows) {
    const entry = (scenarios[row.project_type] ??= {
      total: 0,
      active: 0,
      completed: 0,
      failed: 0,
      paused: 0,
    });
    entry.total += 1;
    if (ACTIVE.includes(row.status)) entry.active += 1;
    else if (row.status === "completed") entry.completed += 1;
    else if (row.status === "failed") entry.failed += 1;
    else if (row.status === "paused") entry.paused += 1;
  }
  return { scenarios };
}

interface HomeState {
  rows: Project[];
}

async function homeServer(page: Page, initial: Project[]): Promise<HomeState> {
  const state: HomeState = { rows: [...initial] };
  await page.route("**/api/projects*", async (route: Route) => {
    const url = new URL(route.request().url());
    if (url.pathname !== "/api/projects") return route.fallback();
    let rows = state.rows;
    const type = url.searchParams.get("project_type");
    if (type) rows = rows.filter((row) => row.project_type === type);
    const q = (url.searchParams.get("q") || "").toLowerCase();
    if (q) {
      rows = rows.filter((row) =>
        `${row.title} ${row.id}`.toLowerCase().includes(q),
      );
    }
    const sorted = [...rows].sort((a, b) => {
      const rank = (RANK[a.status] ?? 9) - (RANK[b.status] ?? 9);
      if (rank) return rank;
      return String(b.created_at).localeCompare(String(a.created_at));
    });
    const offset = Number(url.searchParams.get("offset") || 0);
    const limit = Number(url.searchParams.get("limit") || 100);
    const pageRows = sorted.slice(offset, offset + limit);
    await route.fulfill({
      json: pageRows,
      headers: { "X-Total-Count": String(sorted.length) },
    });
  });
  await page.route("**/api/projects/summary", async (route: Route) => {
    await route.fulfill({ json: summaryOf(state.rows) });
  });
  return state;
}

async function home(page: Page, projects: Project[]) {
  const responses = {
    "GET /api/config": {},
  };
  await mockApi(page, responses);
  const state = await homeServer(page, projects);
  await page.goto("/");
  await expect(
    page.getByRole("button", { name: /新建 DAST/ }),
  ).toBeEnabled();
  return state;
}

const projects = Array.from({ length: 600 }, (_, index) => project(index));

function pagination(page: Page) {
  return page.getByRole("navigation", { name: "项目分页" });
}

async function jump(page: Page, number: number) {
  const input = pagination(page).locator(
    ".ant-pagination-options-quick-jumper input",
  );
  await input.fill(String(number));
  await input.press("Enter");
}

test("600 个项目分页展示，统计不随页码变化，每页条数可切换", async ({
  page,
}) => {
  await home(page, projects);
  await expect(page.locator(".project-card")).toHaveCount(20);
  await expect(pagination(page)).toContainText("1–20 / 600");
  await expect(page.locator(".project-card h3").first()).toHaveText(
    "dast project 599",
  );
  await pagination(page).getByTitle("下一页").click();
  await expect(pagination(page)).toContainText("21–40");
  await expect(page.locator(".project-card h3").first()).toHaveText(
    "dast project 579",
  );
  await expect(page.locator(".stat-list > *").first()).toContainText("600");

  await jump(page, 30);
  await expect(pagination(page)).toContainText("581–600");
  await expect(pagination(page).getByTitle("下一页")).toHaveAttribute(
    "aria-disabled",
    "true",
  );
  await expect(page.locator(".project-card h3").last()).toHaveText(
    "dast project 0",
  );

  await pagination(page).getByTitle("20 条/页").click();
  await page.getByRole("option", { name: "50 条/页" }).click();
  await expect(page.locator(".project-card")).toHaveCount(50);
  await expect(pagination(page)).toContainText("1–50");
  await pagination(page).locator(".ant-select-selector").click();
  await page.getByRole("option", { name: "100 条/页" }).click();
  await expect(page.locator(".project-card")).toHaveCount(100);
  await expect(pagination(page)).toContainText("1–100");
});

test("搜索覆盖其他页，清空搜索回到第一页", async ({ page }) => {
  await home(page, projects);
  await jump(page, 30);
  await page.getByRole("searchbox", { name: "搜索项目" }).fill("dast-599");
  await expect(page.locator(".project-card")).toHaveCount(1);
  await expect(pagination(page)).toContainText("1–1 / 1");
  await page.getByRole("searchbox", { name: "搜索项目" }).fill("no-match");
  await expect(page.locator(".project-card")).toHaveCount(0);
  await expect(pagination(page)).toHaveCount(0);
  await page.getByRole("searchbox", { name: "搜索项目" }).fill("");
  await expect(pagination(page)).toContainText("1–20");
});

test("翻页后输入只请求新关键词的第一页", async ({ page }) => {
  await page.clock.install();
  await home(page, projects);
  await jump(page, 30);
  await expect(page.locator(".project-card h3").first()).toHaveText("dast project 19");
  // Expire the original page's cache so it cannot hide a premature reset.
  await page.clock.fastForward(2_100);
  const firstPageSearches: string[] = [];
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.pathname === "/api/projects" && url.searchParams.get("offset") === "0") {
      firstPageSearches.push(url.searchParams.get("q") ?? "");
    }
  });
  const search = page.getByRole("searchbox", { name: "搜索项目" });
  await search.fill("dast-599");
  await page.clock.runFor(320);
  await expect(page.locator(".project-card h3")).toHaveText(["dast project 599"]);
  expect(firstPageSearches).toEqual(["dast-599"]);
});

test("自动刷新保留当前页，项目减少后收缩到最后一页", async ({ page }) => {
  const state = await home(page, projects);
  await jump(page, 30);
  await expect(pagination(page)).toContainText("581–600");
  state.rows = projects.slice(0, 580);
  await expect(pagination(page)).toContainText("561–580 / 580", {
    timeout: 10000,
  });
  await expect(page.locator(".project-card")).toHaveCount(20);
  state.rows = [...projects];
  await expect(pagination(page)).toContainText("561–580 / 600", {
    timeout: 10000,
  });
});

test("同名项目不产生重试标记，统计按项目计数", async ({ page }) => {
  const rows = projects.map((row) => ({ ...row }));
  rows[599].title = rows[0].title;
  await home(page, rows);
  await expect(page.locator(".retry-badge")).toHaveCount(0);
  await expect(page.locator(".stat-list > *").first()).toContainText("600");
});

test("不足一页的尾页显示正确，空列表不显示分页", async ({ page }) => {
  const state = await home(page, projects.slice(0, 25));
  await expect(pagination(page).getByTitle("上一页")).toHaveAttribute(
    "aria-disabled",
    "true",
  );
  await pagination(page).getByTitle("下一页").click();
  await expect(page.locator(".project-card")).toHaveCount(5);
  await expect(pagination(page)).toContainText("21–25");
  state.rows = [];
  await expect(pagination(page)).toHaveCount(0, { timeout: 10000 });
  await expect(page.locator(".project-empty")).toBeVisible();
});

test("窄屏分页可换行且仍能翻页", async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await home(page, projects);
  await pagination(page).scrollIntoViewIfNeeded();
  const bounds = await pagination(page).boundingBox();
  expect(bounds).not.toBeNull();
  expect(bounds!.x).toBeGreaterThanOrEqual(0);
  expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(375);
  await pagination(page).getByTitle("下一页").click();
  await expect(pagination(page)).toContainText("21–40");
  await page.screenshot({
    path: testInfo.outputPath("home-pagination-mobile.png"),
  });
});

import type { Page } from "@playwright/test";
import type { SavedReport } from "../../src/investigation/products/report-state";
import { test, expect } from "./fixtures/test";
import { data } from "../fixtures/fgs";

const generation = "a".repeat(32);
const runId = `fgs/report/${generation}`;
const events = [
  { id: 11, seq: 1, attempt: 1, kind: "status", content: "running", recorded_at: "2026-11-06T00:00:00Z" },
  { id: 12, seq: 2, attempt: 1, turn_index: 1, kind: "think", content: "核对材料中的", recorded_at: "2026-11-06T00:00:01Z" },
  { id: 13, seq: 3, attempt: 1, turn_index: 1, kind: "think", content: "证据", recorded_at: "2026-11-06T00:00:02Z" },
  { id: 14, seq: 4, attempt: 1, turn_index: 2, kind: "tool_use", tool_name: "report_material", call_id: "call-1", content: "{\"source\":\"FINDINGS\"}", recorded_at: "2026-11-06T00:00:03Z" },
  { id: 15, seq: 5, attempt: 1, turn_index: 2, kind: "tool_result", tool_name: "report_material", call_id: "call-1", content: "2 findings", recorded_at: "2026-11-06T00:00:04Z" },
  { id: 16, seq: 6, attempt: 1, turn_index: 3, kind: "tool_use", tool_name: "save_report_draft", call_id: "call-2", content: "{\"section\":\"intro\"}", recorded_at: "2026-11-06T00:00:05Z" },
];

type Report = { status: string; markdown: string; createError?: string };

async function mockReport(page: Page, report: Report) {
  const calls: string[] = [];
  const detail = structuredClone(data);
  Object.assign(detail.project, {
    // Report creation is available only after the project reaches a terminal state.
    project_type: "dast", status: "completed", read_only: false,
    capabilities: ["fact_graph", "findings", "durable_reports", "model_recovery", "report_workspace", "report_reproduction"],
  });
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    calls.push(`${request.method()} ${path}${url.search}`);
    const run = { id: generation, run_id: runId, status: report.status, model_id: "report-model",
      allow_reproduction: true, elapsed: 75, markdown: report.markdown, error_message: null };
    if (path === "/api/config") return route.fulfill({ json: {} });
    if (path === "/api/llm/models") return route.fulfill({ json: { models: [
      { llm_model_id: "report-model", display_name: "Report model", available: true },
    ] } });
    if (path === "/api/projects/fgs") return route.fulfill({ json: detail });
    if (path === "/api/projects/fgs/report/profiles") return route.fulfill({ json: { profiles: [
      { id: "src-generic", name: "SRC 通用", version: "1" },
    ] } });
    if (path === "/api/projects/fgs/report/final/saved") return route.fulfill({ status: 204 });
    if (path === "/api/projects/fgs/report/runs/latest") return route.fulfill({ json: run });
    if (path === "/api/projects/fgs/report/runs" && request.method() === "POST") {
      if (report.createError) return route.fulfill({ status: 409, json: { detail: report.createError } });
      return route.fulfill({ json: run });
    }
    if (path.endsWith("/events")) {
      const since = Number(url.searchParams.get("since") || 0);
      expect(path).toBe(`/api/projects/fgs/runs/${encodeURIComponent(runId)}/events`);
      return route.fulfill({ json: { events: events.filter((event) => event.id > since) } });
    }
    return route.fulfill({ json: {} });
  });
  return calls;
}

test("durable report shows the real execution trajectory beside the draft", async ({ page }) => {
  await mockReport(page, { status: "running", markdown: "# 项目安全报告\n\n草稿正文" });
  await page.goto("/projects/fgs/report");
  const dock = page.getByRole("complementary", { name: "报告生成过程" });
  await expect(dock.getByText("核对材料中的证据")).toBeVisible();
  await expect(dock.getByText("2 次工具调用")).toBeVisible();
  await expect(dock.getByText("正在调用 save_report_draft")).toBeVisible();
  await expect(dock.getByText("第 3 轮").first()).toBeVisible();
  await expect(page.getByText("草稿正文")).toBeVisible();
});

test("busy reports poll quickly; leaving the page never cancels the server job", async ({ page }) => {
  await page.clock.install();
  const calls = await mockReport(page, { status: "running", markdown: "" });
  await page.goto("/projects/fgs/report");
  await expect(page.getByText("核对材料中的证据")).toBeVisible();
  const latest = () => calls.filter((call) => call.endsWith("/report/runs/latest")).length;
  const before = latest();
  await page.clock.runFor(4600);
  await expect.poll(latest).toBeGreaterThanOrEqual(before + 3);
  await page.goto("/");
  expect(calls.some((call) => call.includes("/cancel"))).toBe(false);
});

test("finished reports poll slowly and read their history once", async ({ page }) => {
  await page.clock.install();
  const calls = await mockReport(page, { status: "succeeded", markdown: "# 完整报告" });
  await page.goto("/projects/fgs/report");
  await expect(page.getByText("完整报告").first()).toBeVisible();
  const latest = () => calls.filter((call) => call.endsWith("/report/runs/latest")).length;
  const history = () => calls.filter((call) => call.includes("/events")).length;
  await expect.poll(history).toBeGreaterThan(0);
  const [polls, reads] = [latest(), history()];
  await page.clock.runFor(10_000);
  expect(latest()).toBe(polls);
  await page.clock.runFor(6_000);
  await expect.poll(latest).toBeGreaterThan(polls);
  expect(history()).toBe(reads);
});

const oldReport = {
  revision: "b".repeat(32), markdown: "# 完整旧版", model_id: "旧模型",
  saved_at: "2026-01-01T00:00:00Z", chars: 6,
  completion_summary_source: "report_snapshot",
  completion_summary: {
    run_status: "completed", goal_outcome: "converged_no_findings", outcome_category: "zero_reported", reported_count: 0,
    machine_reproduced_count: 0, human_confirmed_count: 0, coverage_gaps: 0, ledger_empty: false,
    denominator_scope: {
      in_scope_assets: 2, total_assets: 2, tested_assets: 2, risk_entries: 2, scope_label: "旧版统计范围",
    },
  },
} satisfies SavedReport;

async function downloadMarkdown(page: Page, label: string) {
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: label }).click(),
  ]);
  const chunks = [];
  for await (const chunk of await download.createReadStream()) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

test("完成后不闪回上次报告，正文和下载使用同一版本", async ({ page }) => {
  const report = { status: "running", markdown: "# 本次草稿" };
  await mockReport(page, report);
  let saved = oldReport;
  await page.route("**/api/projects/fgs/report/final/saved", route => route.fulfill({ json: saved }));
  await page.goto("/projects/fgs/report");
  const body = page.locator("article.final-report");
  await expect(body).toHaveText("本次草稿");
  await expect(page.getByRole("button", { name: "已保存版本" })).toBeVisible();
  await expect(page.locator(".report-completion-summary")).toHaveCount(0);
  report.status = "succeeded";
  report.markdown = "# 本次完整报告";
  await expect(page.getByRole("button", { name: "刷新已保存版本" })).toBeVisible();
  await expect(body).toHaveText("本次完整报告");
  await expect(page.locator(".report-document-footer")).toHaveCount(0);
  await expect(page.locator(".report-completion-summary")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "导出 ZIP" })).toHaveCount(0);
  expect(await downloadMarkdown(page, "导出 MD")).toBe(report.markdown);

  saved = {
    ...oldReport, revision: generation, markdown: report.markdown + "\n", model_id: "新模型",
    chars: report.markdown.length + 1,
    completion_summary: {
      ...oldReport.completion_summary,
      denominator_scope: { ...oldReport.completion_summary.denominator_scope, scope_label: "新版统计范围" },
    },
  };
  await page.getByRole("button", { name: "刷新已保存版本" }).click();
  await expect(page.locator(".report-document-footer")).toContainText("新模型");
  await expect(page.locator(".report-completion-summary")).toContainText("新版统计范围");
  expect(await downloadMarkdown(page, "导出 MD")).toBe(saved.markdown);
  const zip = page.waitForRequest(request => new URL(request.url()).pathname.endsWith("/report/final/bundle"));
  await page.getByRole("button", { name: "导出 ZIP" }).click();
  expect(new URL((await zip).url()).searchParams.get("revision")).toBe(generation);
});

test("报告中止后可在已保存版本与草稿间切换并分别导出", async ({ page }) => {
  const report = { status: "cancelled", markdown: "# 未完成的新稿" };
  await mockReport(page, report);
  await page.route("**/api/projects/fgs/report/final/saved", route => route.fulfill({ json: oldReport }));
  await page.goto("/projects/fgs/report");
  const body = page.locator("article.final-report");
  await expect(page.getByRole("button", { name: "已保存版本" })).toHaveAttribute("aria-pressed", "true");
  await expect(body).toHaveText("完整旧版");
  await expect(page.locator(".report-completion-summary")).toContainText("旧版统计范围");
  expect(await downloadMarkdown(page, "导出 MD")).toBe(oldReport.markdown);
  await page.getByRole("button", { name: "本次生成", exact: true }).click();
  await expect(body).toHaveText("未完成的新稿");
  await expect(page.locator(".report-completion-summary")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "导出 ZIP" })).toHaveCount(0);
  expect(await downloadMarkdown(page, "导出草稿")).toBe(report.markdown);
});

test("行内引用打开相应证据卡，代码块引用保持纯文本", async ({ page }) => {
  const markdown = "引用 `Finding #7` 与 `f001`。\n```text\nFinding #8 f002\n```";
  await mockReport(page, { status: "succeeded", markdown });
  await page.route("**/api/projects/fgs/report/final/saved", route =>
    route.fulfill({ json: { ...oldReport, revision: generation, markdown, completion_summary_source: "current_project" } }),
  );
  await page.route("**/api/projects/fgs/report/evidence-card?*", route =>
    route.fulfill({ status: 404, json: { detail: "该引用没有记录" } }),
  );
  await page.goto("/projects/fgs/report");
  await expect(page.locator(".report-completion-summary")).toContainText("当前 · 旧版统计范围");
  await expect(page.locator(".report-ref")).toHaveCount(2);
  for (const [label, kind, id] of [["Finding #7", "finding", "7"], ["f001", "fact", "f001"]]) {
    const [request] = await Promise.all([
      page.waitForRequest(request => new URL(request.url()).pathname.endsWith("/report/evidence-card")),
      page.getByRole("button", { name: label, exact: true }).click(),
    ]);
    const search = new URL(request.url()).searchParams;
    expect([search.get("kind"), search.get("id")]).toEqual([kind, id]);
    await expect(page.getByRole("dialog")).toContainText("该引用没有记录");
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toBeHidden();
  }
});

test("a rejected creation stays visible while an older report is polled", async ({ page }) => {
  await page.clock.install();
  await mockReport(page, { status: "cancelled", markdown: "", createError: "原运行配置已移除。" });
  await page.goto("/projects/fgs/report");
  await page.getByRole("button", { name: /生成 AI 报告|重新生成/ }).click();
  await expect(page.getByText("原运行配置已移除。").first()).toBeVisible();
  await page.clock.runFor(31_000);
  await expect(page.getByText("原运行配置已移除。").first()).toBeVisible();
});

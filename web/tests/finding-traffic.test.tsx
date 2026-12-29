import { expect, it, vi } from "vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import type { Detail } from "../src/lib/types";
import { useInvestigationProducts } from "../src/investigation/products/Products";
import type { FindingDetail } from "../src/investigation/products/types";

const finding: FindingDetail = {
  id: 7,
  title: "IDOR on orders",
  severity: "high",
  poe_level: 3,
  verification_status: "unverified",
  threat_class: "authorization",
  created_at: "2026-11-11T00:00:00Z",
  report: "",
  investigation_context: {
    report_schema_version: 2, cwe_ids: ["CWE-639"], location: "/api/orders/{id}",
    target_revision: "r", mechanism: "order lookup ignores the owner", preconditions: "p",
    poe_level: 3, verification_status: "unverified", verification_note: null,
    verification_downgrade: "verified 需要至少一条 evidence_quotes 逐字命中所引证据原文",
    evidence_quotes: [
      { source: "traffic", ref: "1700000002-00000002", quote: '{"owner":"A"}', matched: true },
      { source: "fact", ref: "f001", quote: "remembered text", matched: false },
    ],
    reproduction_steps: ["GET /api/orders/7"], asset_ids: [],
    fact_ids: ["f001"], evidence: [], intent_id: "i001", run_id: "run", attempt: 1,
    validation_level: "recorded",
  },
  traffic_evidence: [
    {
      position: 1, traffic_id: "1700000002-00000002", role: "proof", note: "B 读到 A 的订单",
      method: "GET", url: "https://shop.test/api/orders/7", status: 200, captured_at: 1700000002,
      request: "GET /api/orders/7 HTTP/1.1\nHost: shop.test\n",
      response: 'HTTP/1.1 200 OK\n\n{"owner":"A"}', response_truncated: true,
    },
    {
      position: 2, traffic_id: "1700000001-00000001", role: "baseline", note: "",
      method: "GET", url: "https://shop.test/api/orders/3", status: 200, captured_at: 1700000001,
      request: null, response: null, error: "流量证据正文校验失败",
    },
  ],
};

vi.mock("../src/lib/api", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/lib/api")>(),
  useResource: (path: string) => ({
    data: path.endsWith("/findings/7") ? finding : path.includes("/occurrences") ? { items: [], next_offset: null } : undefined,
    error: null,
    refetch: vi.fn(),
  }),
}));

function Inspect() {
  const data = { project: { id: "p", project_type: "dast", status: "running", capabilities: ["findings"] } } as unknown as Detail;
  return useInvestigationProducts(data, "findings", () => {}).inspect;
}

it("shows bound traffic in order with roles, notes and damaged snapshots", () => {
  const html = renderToStaticMarkup(
    <QueryClientProvider client={new QueryClient()}>
    <MemoryRouter initialEntries={["/projects/p/findings?finding=7"]}>
      <Inspect />
    </MemoryRouter>
    </QueryClientProvider>,
  );
  expect(html).toContain("相关流量");
  const proof = html.indexOf("漏洞证明");
  const baseline = html.indexOf("正常对照");
  expect(proof).toBeGreaterThan(0);
  expect(baseline).toBeGreaterThan(proof);
  expect(html).toContain("B 读到 A 的订单");
  expect(html).toContain("GET https://shop.test/api/orders/7 · 200");
  expect(html).toContain("{&quot;owner&quot;:&quot;A&quot;}");
  expect(html).toContain("完整内容见报告导出");
  expect(html).toContain("流量证据正文校验失败");
});

it("shows the proof ladder, platform downgrade and verbatim quotes", () => {
  const html = renderToStaticMarkup(
    <QueryClientProvider client={new QueryClient()}>
    <MemoryRouter initialEntries={["/projects/p/findings?finding=7"]}>
      <Inspect />
    </MemoryRouter>
    </QueryClientProvider>,
  );
  expect(html).toContain("poe L3");
  expect(html).toContain("未验证");
  expect(html).toContain("L3 · 取出真实数据");
  expect(html).toContain("平台已降级为未验证");
  expect(html).toContain("order lookup ignores the owner");
  expect(html).toContain("未逐字命中所引证据");
  expect(html).not.toContain("修复建议");
  expect(html).not.toContain("置信度");
});

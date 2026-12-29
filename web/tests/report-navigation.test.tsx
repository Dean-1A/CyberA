import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { InvestigationProductTabs } from "../src/investigation/products/Products";
import type { Detail } from "../src/lib/types";

it("exposes 4 consolidated project tabs with finding count badge", () => {
  const data = {
    project: {
      id: "p",
      project_type: "dast",
      finding_count: 3,
      capabilities: ["fact_graph", "asset_inventory", "findings"],
    },
  } as Detail;
  const client = new QueryClient();
  const html = renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <InvestigationProductTabs data={data} view="report" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  expect(html).toContain("调查图");
  expect(html).toContain("发现");
  expect(html).toContain("tab-count\">3</span>");
  expect(html).toContain("资产");
  expect(html).not.toContain("资产与覆盖");
  expect(html).not.toContain("人工协同");
  expect(html).toContain("报告");
  expect(html).toContain('data-node-key="report"');
  expect(html).toContain('aria-selected="true"');
});

it("keeps assets tab active for coverage and topology views", () => {
  const data = {
    project: {
      id: "p",
      project_type: "dast",
      capabilities: ["fact_graph", "asset_inventory", "asset_intel", "findings"],
    },
  } as Detail;
  const client = new QueryClient();
  for (const subview of ["assets", "coverage", "topology"]) {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <InvestigationProductTabs data={data} view={subview} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(html).toContain('data-node-key="assets" class="ant-tabs-tab ant-tabs-tab-active"');
  }
});

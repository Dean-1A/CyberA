import type { ReactNode } from "react";
import { beforeEach, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { InvestigationProductLinks } from "../src/investigation/products/Products";

const mocks = vi.hoisted(() => ({
  resource: vi.fn(),
  assetsRefetch: vi.fn(),
  findingsRefetch: vi.fn(),
  retry: undefined as (() => void) | undefined,
  error: false,
}));

vi.mock("../src/lib/api", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/lib/api")>(),
  useResource: mocks.resource,
}));
vi.mock("antd", async (importOriginal) => ({
  ...await importOriginal<typeof import("antd")>(),
  Collapse: ({ items }: { items: { label: ReactNode; children: ReactNode }[] }) => (
    <div>{items.map((item, index) => <section key={index}>{item.label}{item.children}</section>)}</div>
  ),
}));
vi.mock("../src/shared/components", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/shared/components")>(),
  QueryState: ({ retry }: { retry: () => void }) => {
    mocks.retry = retry;
    return null;
  },
}));

beforeEach(() => {
  vi.clearAllMocks();
  mocks.retry = undefined;
  mocks.error = false;
  // Return cached data even for disabled queries to verify it stays hidden.
  mocks.resource.mockImplementation((path: string) => {
    const assets = path.includes("/assets?");
    return {
      data: mocks.error ? undefined : assets
        ? { total: 1, items: [] }
        : [{ id: 7, title: "Test finding" }],
      error: mocks.error ? new Error("request failed") : null,
      refetch: assets ? mocks.assetsRefetch : mocks.findingsRefetch,
    };
  });
});

function render(capabilities: string[], kind: "fact" | "intent" = "fact") {
  return renderToStaticMarkup(
    <MemoryRouter>
      <InvestigationProductLinks projectId="p" capabilities={capabilities} kind={kind} id="node/1" poll />
    </MemoryRouter>,
  );
}

it.each(["fact", "intent"] as const)("only queries Findings for a Findings-only %s", (kind) => {
  const html = render(["findings"], kind);
  expect(mocks.resource).toHaveBeenNthCalledWith(1, `/projects/p/${kind}s/node%2F1/assets?limit=8`, false, false);
  expect(mocks.resource).toHaveBeenNthCalledWith(2, `/projects/p/findings?${kind}_id=node%2F1&limit=8`, true, true);
  expect(html).toContain("发现 · 1");
  expect(html).toContain("Test finding");
  expect(html).not.toContain("关联资产");
  mocks.retry!();
  expect(mocks.assetsRefetch).not.toHaveBeenCalled();
  expect(mocks.findingsRefetch).toHaveBeenCalledOnce();
});

it("only queries and retries assets for an assets-only project", () => {
  const html = render(["asset_inventory"]);
  expect(mocks.resource.mock.calls.map((call) => call.slice(1))).toEqual([[true, true], [false, false]]);
  expect(html).toContain("关联资产 · 1");
  expect(html).not.toContain("发现");
  expect(html).not.toContain("Test finding");
  mocks.retry!();
  expect(mocks.assetsRefetch).toHaveBeenCalledOnce();
  expect(mocks.findingsRefetch).not.toHaveBeenCalled();
});

it("preserves combined links when both capabilities are available", () => {
  const html = render(["asset_inventory", "findings"]);
  expect(mocks.resource.mock.calls.map((call) => call.slice(1))).toEqual([[true, true], [true, true]]);
  expect(html).toContain("关联资产 / 发现 · 1 / 1");
  mocks.retry!();
  expect(mocks.assetsRefetch).toHaveBeenCalledOnce();
  expect(mocks.findingsRefetch).toHaveBeenCalledOnce();
});

it("hides cached results and disables queries without either capability", () => {
  expect(render([])).toBe("");
  expect(mocks.resource.mock.calls.map((call) => call.slice(1))).toEqual([[false, false], [false, false]]);
});

it("does not display failed requests as zero results", () => {
  mocks.error = true;
  const html = render(["findings"]);
  expect(html).toContain("发现 · 加载失败");
  expect(html).not.toContain("关联资产");
  expect(html).not.toContain("发现 · 0");
});

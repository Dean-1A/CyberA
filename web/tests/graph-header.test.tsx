import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import GraphHeader from "../src/investigation/GraphHeader";
import type { Detail } from "../src/lib/types";
import { data } from "./fixtures/fgs";

function renderHeader(
  status: string,
  budgetStop?: Detail["budget_stop"],
  projectOverrides: Partial<Detail["project"]> = {},
) {
  const client = new QueryClient({ defaultOptions: { queries: { gcTime: Infinity } } });
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <GraphHeader
            data={{
              project: { ...data.project, status, ...projectOverrides },
              budget_stop: budgetStop,
            }}
            runs={[]}
            onRefresh={vi.fn()}
            actionsDisabled={false}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  } finally {
    client.clear();
  }
}

const exhausted = {
  reason: "token_limit" as const,
  total_tokens: 125_003,
  token_budget_limit: 120_000,
};

it("shows actual usage and the limit on a budget pause without offering to resume", () => {
  const html = renderHeader("paused", exhausted);
  expect(html).toContain("项目已自动暂停");
  expect(html).toContain("Token 用量已达预算上限。已用 125,003，限额 120,000。");
  expect(html).not.toMatch(/>恢\s*复</);
});

it("does not report a budget overrun or unverified totals when accounting is pending", () => {
  const html = renderHeader("paused", { ...exhausted, reason: "usage_unavailable" });
  expect(html).toContain("Token 用量尚未核实");
  expect(html).not.toContain("已达预算上限");
  expect(html).not.toContain("125,003");
  expect(html).not.toMatch(/>恢\s*复</);
});

it("retains ordinary pause controls once the server clears the budget stop", () => {
  for (const stop of [undefined, null]) {
    const html = renderHeader("paused", stop);
    expect(html).toContain("已暂停");
    expect(html).toMatch(/>恢\s*复</);
    expect(html).not.toContain("项目已自动暂停");
  }
});

it("ignores a stale stop on a project that is no longer paused", () => {
  const html = renderHeader("active", exhausted);
  expect(html).not.toContain("项目已自动暂停");
  expect(html).toMatch(/>暂\s*停</);
});

it("formats read-only badge without duplicating 只读 when namespace is absent", () => {
  const withoutNs = renderHeader("completed", undefined, {
    read_only: true,
    namespace: undefined,
  });
  expect(withoutNs).toContain(">只读<");
  expect(withoutNs).not.toContain("只读 · 只读");

  const withNs = renderHeader("completed", undefined, {
    read_only: true,
    namespace: "history",
  });
  expect(withNs).toContain("history · 只读");
});

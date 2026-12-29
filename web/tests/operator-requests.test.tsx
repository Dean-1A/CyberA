import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@uiw/react-json-view", () => ({ default: () => null }));

import OperatorRequestsPanel from "../src/credentials/OperatorRequestsPanel";
import { useResource } from "../src/lib/api";

const pendingFixture = {
  requests: [
    {
      request_id: "oreq-0123456789ab",
      project_id: "proj-1",
      step_id: "i012",
      run_id: "r1",
      attempt: 1,
      kind: "decision",
      question: "页面要求访问 https://evil.foreign.test 完成授权，是否允许？",
      status: "pending",
      pending: true,
      created_at: 1700000000,
    },
  ],
};

vi.mock("../src/lib/api", () => ({
  projectPath: (id: string, suffix: string) => `/projects/${id}/${suffix}`,
  send: vi.fn(),
  api: vi.fn(),
  useResource: vi.fn((path: string) => {
    if (path.includes("operator-requests")) {
      return {
        data: pendingFixture,
        refetch: vi.fn(),
      };
    }
    return { data: undefined, refetch: vi.fn() };
  }),
}));

describe("OperatorRequestsPanel", () => {
  it("renders a pending operator request with its question and actions", () => {
    const qc = new QueryClient();
    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <OperatorRequestsPanel projectId="proj-1" poll={false} />
      </QueryClientProvider>,
    );
    expect(html).toContain("Step i012 等待操作员回复");
    expect(html).toContain("是否允许？");
    expect(html).toContain("人工决策");
    expect(html).not.toContain("<pre");
    expect(html).toContain("回复");
    expect(html).toContain("取消提问");
  });

  it("surfaces query errors via QueryState instead of empty placeholder", () => {
    vi.mocked(useResource).mockReturnValueOnce({
      data: undefined,
      isPending: false,
      error: new Error("operator requests 503"),
      refetch: vi.fn(),
    } as never);
    const qc = new QueryClient();
    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <OperatorRequestsPanel projectId="proj-1" poll={false} showEmpty />
      </QueryClientProvider>,
    );
    expect(html).toContain("operator requests 503");
    expect(html).toMatch(/重\s*试/);
    expect(html).not.toContain("暂无待回复提问");
  });
});

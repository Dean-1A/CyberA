import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type * as Antd from "antd";
import type { ComponentProps } from "react";

const capturedModals: Array<Record<string, unknown>> = [];
vi.mock("antd", async (importOriginal) => {
  const actual = await importOriginal<typeof Antd>();
  const ActualModal = actual.Modal;
  const SpyModal = Object.assign(
    function SpyModal(props: ComponentProps<typeof ActualModal>) {
      capturedModals.push(props as Record<string, unknown>);
      return <ActualModal {...props} />;
    },
    ActualModal,
  );
  return { ...actual, Modal: SpyModal };
});

import App from "../src/App";
import type { Project } from "../src/lib/types";

// Rendering cached read-only data must not contact a backend or trigger actions.
afterEach(() => vi.unstubAllGlobals());

function renderHome(
  rows: Project[],
  config: Record<string, never> = {},
  pendingLogin = false,
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: Infinity } },
  });
  client.setQueryData(["/config"], config);
  client.setQueryData(["/login-browser"], pendingLogin ? [{
    session_id: "login-test", scope: "example", run_id: "proj_test/g001/execute/i006",
    human: true, reason: "等待验证码",
  }] : []);
  client.setQueryData(["projects", "page", "dast", "", 1, 20], {
    rows,
    total: rows.length,
  });
  client.setQueryData(["projects", "summary"], { scenarios: {} });
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={["/"]}>
          <App />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  } finally {
    client.clear();
  }
}

describe("projects page route", () => {
  it.each([
    ["failed", false, true, true],
    ["failed", true, true, false],
    ["paused", false, true, false],
    ["completed", false, true, false],
    ["failed", false, false, false],
  ] as const)("gates session recovery for %s readOnly=%s modelRecovery=%s", (status, read_only, recoverable, visible) => {
    const fetch = vi.fn(() => { throw new Error("unexpected recovery request"); });
    vi.stubGlobal("fetch", fetch);
    const html = renderHome([{
      id: "recovery", project_type: "dast", title: "Recovery fixture", status, read_only,
      capabilities: recoverable ? ["model_recovery"] : [], created_at: "2026-11-03T00:00:00Z",
    }]);
    expect(html.includes("恢复会话")).toBe(visible);
    expect(fetch).not.toHaveBeenCalled();
  });
  it("shows queued projects and a separate waiting count", () => {
    const html = renderHome([{
      id: "queued", project_type: "dast", title: "Queued project", status: "waiting",
      capabilities: [], created_at: "2026-11-01T00:00:00Z",
    }]);
    expect(html).toContain("排队中");
    expect(html).not.toContain("等待空闲名额，随后自动开始");
    expect(html).toContain('<span class="stat-label">排队中</span>');
    expect(html).toContain("status-pill is-waiting");
  });
  it("surfaces pending human login in the home header without exposing its reason", () => {
    const fetch = vi.fn(() => {
      throw new Error("unexpected network request");
    });
    vi.stubGlobal("fetch", fetch);
    const html = renderHome([], {}, true);
    expect(html).toContain("待人工登录（1）");
    expect(html).not.toContain("等待验证码");
    expect(fetch).not.toHaveBeenCalled();
  });
  it("keeps the home route, settings links and empty state after extraction", () => {
    const fetch = vi.fn(() => {
      throw new Error("unexpected network request");
    });
    vi.stubGlobal("fetch", fetch);
    const html = renderHome([]);
    expect(html).toContain('href="/settings/models"');
    expect(html).not.toContain('href="/settings/credentials"');
    expect(html).toContain("暂无项目");
    expect(html).toContain("新建 DAST");
    expect(html).toContain("默认账号");
    expect(html).not.toContain('role="tablist"');
    expect(html).not.toContain('href="/settings/materials"');
    expect(fetch).not.toHaveBeenCalled();
  });

  it("preserves project display and foreign-namespace read-only labels", () => {
    const fetch = vi.fn(() => {
      throw new Error("unexpected network request");
    });
    vi.stubGlobal("fetch", fetch);
    const html = renderHome([
      {
        id: "proj_display_test",
        project_type: "dast",
        title: "Read-only display fixture",
        status: "completed",
        capabilities: [],
        created_at: "2026-09-14T09:17:38Z",
        namespace: "history",
        read_only: true,
      },
    ]);
    expect(html).toContain("Read-only display fixture");
    expect(html).toContain("proj_display_test");
    expect(html).toContain("history");
    expect(html).toContain("只读");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("uses a non-empty confirm button label for the icon-only rename project modal", () => {
    const fetch = vi.fn(() => {
      throw new Error("unexpected network request");
    });
    vi.stubGlobal("fetch", fetch);
    capturedModals.length = 0;
    const html = renderHome([
      {
        id: "proj_rename_test",
        project_type: "dast",
        title: "Rename fixture",
        status: "paused",
        capabilities: [],
        created_at: "2026-11-03T00:00:00Z",
      },
    ]);
    const renameModal = capturedModals.find((modal) => modal.title === "重命名项目");
    expect(renameModal).toBeDefined();
    expect(renameModal?.okText).toBe("确定");
    expect(renameModal?.destroyOnHidden).toBe(true);
    expect(renameModal?.destroyOnClose).toBeUndefined();
    expect(html).toContain('<span class="stat-label">已暂停</span>');
    expect(fetch).not.toHaveBeenCalled();
  });
});

import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import ProjectLoginPanel from "../src/credentials/ProjectLoginPanel";
import {
  projectLoginOptions,
  projectLoginPath,
  setLoginAvailability,
  type ProjectLoginState,
} from "../src/credentials/project-login";

const state: ProjectLoginState = {
  available: null,
  reason: null,
  decision_hint_id: null,
  sessions: [
    {
      session_id: "s1",
      scope: "target",
      run_id: "proj_one/g001/execute/i005",
      human: true,
      reason: "请完成本项目登录",
    },
    {
      session_id: "other",
      scope: "other",
      run_id: "proj_two/g001/execute/i001",
      human: true,
      reason: "其他项目原因不可见",
    },
  ],
};
afterEach(() => vi.unstubAllGlobals());
function render(value: ProjectLoginState, readOnly = false) {
  const client = new QueryClient({
    defaultOptions: { queries: { gcTime: Infinity } },
  });
  client.setQueryData(projectLoginOptions("proj_one").queryKey, value);
  try {
    return renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <ProjectLoginPanel projectId="proj_one" readOnly={readOnly} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  } finally {
    client.clear();
  }
}

describe("project runtime login", () => {
  it("shows only this project's request and never loads screenshots just to list it", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const html = render(state);
    expect(html).toContain('id="project-login"');
    expect(html).toContain("请完成本项目登录");
    expect(html).toContain("g001/execute/i005");
    expect(html).toContain("打开接管画面");
    expect(html).toContain("此站点无账号，跳过登录");
    expect(html).not.toContain("其他项目原因不可见");
    expect(html).not.toContain("管理员令牌");
    expect(html).not.toContain("data:image");
    expect(fetch).not.toHaveBeenCalled();
  });
  it("hides idle sessions instead of linking to an unavailable takeover", () => {
    const html = render({
      ...state,
      sessions: [{ ...state.sessions[0], human: false }],
    });
    expect(html).toBe("");
  });
  it("renders nothing when there are no sessions or requests", () => {
    expect(render({ ...state, sessions: [] })).toBe("");
  });
  it("offers login only for accounts provided at creation", () => {
    const idle = { ...state, sessions: [] };
    const single = render({ ...idle, can_prepare: true, accounts: ["A"] });
    expect(single).toContain("登录 A");
    expect(single).not.toContain("登录 B");
    const dual = render({ ...idle, can_prepare: true, accounts: ["A", "B"] });
    expect(dual).toContain("登录 B");
    expect(render({ ...idle, can_prepare: false, accounts: [] })).toBe("");
  });
  it("shows a persistent no-account decision without asking for login again", () => {
    const html = render({
      ...state,
      available: false,
      reason: "operator_no_account",
      sessions: [],
    });
    expect(html).toContain("本项目无账号");
    expect(html).toContain("已有账号，允许重试");
    expect(html).not.toContain("打开接管画面");
  });
  it("lists the sites skipped for login and offers a retry for each", () => {
    const html = render({
      ...state,
      skipped_sites: ["https://sso.example"],
      sessions: [],
    });
    expect(html).toContain("已跳过登录");
    expect(html).toContain("https://sso.example");
    expect(html).toContain("已有账号，允许重试");
    expect(html).not.toContain("本项目无账号");
  });
  it("disables project writes and takeover for a read-only project", () => {
    const html = render(state, true);
    expect(html).toContain("当前项目只读");
    expect(html).toContain('aria-disabled="true"');
    expect(html).not.toContain("data:image");
  });
  it("uses the project-scoped endpoint for skip/retry and never starts a Run", async () => {
    const fetch = vi.fn(
      async (_url: string, _options?: RequestInit) =>
        new Response(JSON.stringify({ available: false }), {
          headers: { "Content-Type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetch);
    await setLoginAvailability("proj_one", {
      available: false,
      session_id: "s1",
    });
    await setLoginAvailability("proj_one", { available: true });
    expect(fetch.mock.calls).toHaveLength(2);
    expect(
      fetch.mock.calls.every(
        ([url]) => url === "/api/projects/proj_one/login/availability",
      ),
    ).toBe(true);
    expect(JSON.parse(fetch.mock.calls[0][1]!.body as string)).toEqual({
      available: false,
      session_id: "s1",
    });
    expect(JSON.parse(fetch.mock.calls[1][1]!.body as string)).toEqual({
      available: true,
    });
    expect(projectLoginPath("proj_one")).toBe(
      "/projects/proj_one/approvals?tab=login",
    );
    expect(projectLoginOptions("proj_one", true).refetchInterval).toBe(2000);
    expect(projectLoginOptions("proj_one", false).refetchInterval).toBe(false);
  });
});

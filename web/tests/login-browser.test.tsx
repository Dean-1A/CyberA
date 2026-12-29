import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import {
  QueryClient,
  QueryClientProvider,
  QueryObserver,
} from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import LoginBrowserIndicator from "../src/credentials/LoginBrowserIndicator";
import {
  browserApi,
  loginBrowserOptions,
  loginBrowserSessionOptions,
  loginBrowserFailure,
  loginProjectId,
  loginSessionLabel,
  type BrowserSession,
} from "../src/credentials/login-browser";
import { ApiError } from "../src/lib/api";

const sessions: BrowserSession[] = [
  {
    session_id: "session-1",
    scope: "example",
    run_id: "proj_one/g001/execute/i006",
    human: true,
    reason: "请完成验证码",
  },
  {
    session_id: "session-2",
    scope: "other",
    run_id: "proj_two/g001/execute/i001",
    human: true,
    reason: "请扫码",
  },
  {
    session_id: "session-3",
    scope: "ai",
    run_id: "proj_one/g001/execute/i002",
    human: false,
    reason: "",
  },
];
afterEach(() => vi.unstubAllGlobals());

function render(client: QueryClient) {
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <LoginBrowserIndicator projectId="proj_one" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function clientWithSessions() {
  const client = new QueryClient({
    defaultOptions: { queries: { gcTime: Infinity } },
  });
  client.setQueryData(loginBrowserOptions().queryKey, sessions);
  return client;
}

describe("login browser discovery", () => {
  it("keeps human control visible after a transient frame failure", () => {
    expect(
      loginSessionLabel({
        ...sessions[0],
        takeover_status: "pending",
        failure_code: "browser_frame_unavailable",
      }),
    ).toBe("人工接管中");
    expect(
      loginBrowserFailure(
        new ApiError("frame unavailable", 409, "browser_frame_unavailable"),
      ),
    ).toBeNull();
  });

  it("keeps the backend domain error message and HTTP status", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              error: {
                code: "unavailable",
                message: "浏览器连接暂不可用 (409 是历史记录)",
              },
            }),
            { status: 503, headers: { "content-type": "application/json" } },
          ),
      ),
    );
    await expect(browserApi("/s1/screenshot", "GET")).rejects.toMatchObject({
      name: "Error",
      status: 503,
      code: "unavailable",
      message: "浏览器连接暂不可用 (409 是历史记录)",
    });
    await expect(
      browserApi("/s1/human", "POST", { action: "done" }),
    ).rejects.toBeInstanceOf(ApiError);
  });
  it("classifies browser failures by code rather than treating every 409 as ended", () => {
    expect(loginBrowserFailure(new ApiError("冲突", 409))).toBeNull();
    expect(
      loginBrowserFailure(
        new ApiError("结果待确认", 409, "browser_result_unknown"),
      ),
    ).toBe("recovery");
    expect(
      loginBrowserFailure(
        new ApiError("连接异常", 503, "browser_transport_error"),
      ),
    ).toBe("recovery");
    expect(
      loginBrowserFailure(
        new ApiError("交还在途", 409, "browser_handback_pending"),
      ),
    ).toBe("unconfirmed");
    expect(
      loginBrowserFailure(new ApiError("失权", 409, "browser_stale_epoch")),
    ).toBe("lost");
    expect(loginBrowserFailure(new ApiError("失效", 410))).toBe("lost");
  });
  it("does not label a failed session as handed back", () => {
    expect(
      loginSessionLabel({
        ...sessions[0],
        takeover_status: "handed_back",
        failure_code: "browser_human_control",
        recovery_required: true,
      }),
    ).toBe("已交还，继续原页面");
    expect(
      loginSessionLabel({
        ...sessions[0],
        takeover_status: "cancelled",
        takeover_reason: "operator_cancelled",
        cleanup_pending: true,
        recovery_required: true,
      }),
    ).toBe("已取消登录");
    expect(
      loginSessionLabel({
        ...sessions[0],
        takeover_status: "pending",
        recovery_required: false,
        failure_code: "browser_transport_error",
      }),
    ).toBe("人工接管中");
    expect(
      loginSessionLabel({
        ...sessions[0],
        takeover_status: "cancelled",
        recovery_required: true,
        failure_code: "browser_result_unknown",
        takeover_reason: "browser_unavailable",
      }),
    ).toBe("浏览器需要恢复");
    expect(
      loginSessionLabel({
        ...sessions[0],
        takeover_status: "cancelled",
        failure_code: "browser_stale_epoch",
        recovery_required: true,
      }),
    ).toBe("本次接管已失效");
  });
  it("reads a retained session independently of the active-session list", async () => {
    const final = { ...sessions[0], takeover_status: "handed_back" };
    const fetch = vi.fn(
      async () =>
        new Response(JSON.stringify(final), {
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetch);
    const client = new QueryClient();
    client.setQueryData(loginBrowserOptions().queryKey, []);
    try {
      expect(
        await client.fetchQuery(loginBrowserSessionOptions("session-1")),
      ).toEqual(final);
      expect(fetch).toHaveBeenCalledWith(
        "/api/login-browser/session-1",
        expect.objectContaining({ cache: "no-store" }),
      );
      expect(client.getQueryData(loginBrowserOptions().queryKey)).toEqual([]);
    } finally {
      client.clear();
    }
  });
  it("allows the browser response budget while retaining the shorter discovery timeout", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response("[]", {
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    const client = new QueryClient();
    try {
      await browserApi("/s1/screenshot", "GET");
      await client.fetchQuery(loginBrowserOptions());
      expect(timeout.mock.calls.map(([value]) => value)).toEqual([
        75000, 10000,
      ]);
    } finally {
      client.clear();
    }
  });
  it("distinguishes expired and handed-back sessions", () => {
    expect(loginSessionLabel(sessions[0])).toBe("人工接管中");
    expect(loginSessionLabel(sessions[2])).toBe("AI 控制中");
    expect(
      loginSessionLabel({ ...sessions[2], takeover_status: "expired" }),
    ).toBe("人工等待已过期");
    expect(
      loginSessionLabel({ ...sessions[2], takeover_status: "handed_back" }),
    ).toBe("已交还，继续原页面");
    expect(
      loginSessionLabel({ ...sessions[2], takeover_status: "cancelled" }),
    ).toBe("已取消登录");
  });
  it("counts only the current project human sessions without fetching screenshots or credentials", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const client = clientWithSessions();
    try {
      const html = render(client);
      expect(html).toContain("待人工登录（1）");
      expect(html).not.toContain("请完成验证码");
      expect(html).not.toContain("screenshot");
      expect(fetch).not.toHaveBeenCalled();
      expect(loginProjectId(sessions[0])).toBe("proj_one");
    } finally {
      client.clear();
    }
  });

  it("deduplicates concurrent readers and retains pending requests after refresh failure", async () => {
    let reject = false;
    const fetch = vi.fn(async () => {
      if (reject) throw new Error("offline");
      return new Response(JSON.stringify(sessions), {
        headers: { "content-type": "application/json" },
      });
    });
    vi.stubGlobal("fetch", fetch);
    const client = new QueryClient({
      defaultOptions: { queries: { gcTime: Infinity } },
    });
    try {
      await Promise.all([
        client.fetchQuery(loginBrowserOptions()),
        client.fetchQuery(loginBrowserOptions()),
      ]);
      expect(fetch).toHaveBeenCalledTimes(1);
      expect(fetch).toHaveBeenCalledWith(
        "/api/login-browser",
        expect.objectContaining({
          cache: "no-store",
          signal: expect.any(AbortSignal),
          headers: { "Content-Type": "application/json" },
        }),
      );
      const observer = new QueryObserver(client, loginBrowserOptions());
      const stop = observer.subscribe(() => {});
      try {
        reject = true;
        await observer.refetch();
        expect(observer.getCurrentResult().isError).toBe(true);
        expect(observer.getCurrentResult().data).toEqual(sessions);
        expect(render(client)).toContain("待人工登录（1） · 上次记录");
      } finally {
        stop();
      }
    } finally {
      client.clear();
    }
  });

  it("distinguishes unavailable state from an empty queue", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("offline");
      }),
    );
    const client = new QueryClient({
      defaultOptions: { queries: { gcTime: Infinity } },
    });
    try {
      await expect(client.fetchQuery(loginBrowserOptions())).rejects.toThrow(
        "offline",
      );
      expect(render(client)).toContain("人工登录状态暂不可用");
      client.setQueryData(loginBrowserOptions().queryKey, []);
      expect(render(client)).toBe("");
    } finally {
      client.clear();
    }
  });
});

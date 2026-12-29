import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import LoginBrowserPrompt from "../src/credentials/LoginBrowserPrompt";
import LoginTakeoverPage from "../src/credentials/LoginTakeoverPage";
import {
  loginBrowserOptions,
  type BrowserSession,
} from "../src/credentials/login-browser";

const pending: BrowserSession = {
  session_id: "session-1",
  scope: "example",
  run_id: "proj_one/g001/execute/i006",
  human: true,
  reason: "请完成验证码",
};

afterEach(() => vi.unstubAllGlobals());

function clientWith(sessions: BrowserSession[]) {
  const client = new QueryClient({
    defaultOptions: { queries: { gcTime: Infinity } },
  });
  client.setQueryData(loginBrowserOptions().queryKey, sessions);
  return client;
}

function renderPrompt(sessions: BrowserSession[]) {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const client = clientWith(sessions);
  try {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <LoginBrowserPrompt />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    return { html, fetch };
  } finally {
    client.clear();
  }
}

describe("global login takeover prompt", () => {
  it("stays hidden when no session waits for a human", () => {
    const { html, fetch } = renderPrompt([
      { ...pending, human: false, reason: "" },
    ]);
    expect(html).not.toContain("待人工登录");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("links straight to the takeover page without exposing the reason", () => {
    const { html, fetch } = renderPrompt([pending]);
    expect(html).toContain("待人工登录（1）");
    expect(html).toContain('href="/login-browser/session-1"');
    expect(html).toContain("打开接管画面");
    expect(html).not.toContain("请完成验证码");
    expect(html).not.toContain("screenshot");
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("standalone takeover page", () => {
  it("shows a confirmed handback as pending login verification", () => {
    const client = clientWith([
      { ...pending, human: false, takeover_status: "handed_back" },
    ]);
    try {
      const html = renderToStaticMarkup(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={["/login-browser/session-1"]}>
            <Routes>
              <Route
                path="/login-browser/:sessionId"
                element={<LoginTakeoverPage />}
              />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      expect(html).toContain("登录状态待验证");
    } finally {
      client.clear();
    }
  });

  it("keeps single-request cancellation and the existing back link before a frame loads", () => {
    const client = clientWith([pending]);
    try {
      const html = renderToStaticMarkup(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={["/login-browser/session-1"]}>
            <Routes>
              <Route
                path="/login-browser/:sessionId"
                element={<LoginTakeoverPage />}
              />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      expect(html).toContain("取消本次登录");
      expect(html).toContain('aria-label="返回项目"');
      expect(html).toContain("正在连接登录页面");
    } finally {
      client.clear();
    }
  });
  it("renders a known failed session as requiring recovery without a success message", () => {
    const client = clientWith([
      {
        ...pending,
        takeover_status: "cancelled",
        takeover_reason: "browser_unavailable",
        failure_code: "browser_result_unknown",
        recovery_required: true,
      },
    ]);
    try {
      const html = renderToStaticMarkup(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={["/login-browser/session-1"]}>
            <Routes>
              <Route
                path="/login-browser/:sessionId"
                element={<LoginTakeoverPage />}
              />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      expect(html).toContain("浏览器需要恢复");
      expect(html).toContain("取消本次登录");
      expect(html).not.toContain("已交还 AI");
      expect(html).not.toContain("远端登录页面截图");
    } finally {
      client.clear();
    }
  });
  it("renders the remote controls without fetching the frame during SSR", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const html = renderToStaticMarkup(
      <QueryClientProvider client={clientWith([])}>
        <MemoryRouter initialEntries={["/login-browser/session-1"]}>
          <Routes>
            <Route
              path="/login-browser/:sessionId"
              element={<LoginTakeoverPage />}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(html).toContain("协同登录");
    expect(html).toContain("交还 AI");
    expect(html).not.toContain("发送文字");
    expect(html).toContain("远端浏览器键盘输入");
    expect(html).toContain("辅助输入");
    expect(fetch).not.toHaveBeenCalled();
  });
});

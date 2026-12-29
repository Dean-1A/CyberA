import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import AccountSettingsButton from "../src/credentials/AccountSettingsButton";
import DefaultContactsButton from "../src/credentials/DefaultContactsButton";
describe("automatic account collaboration", () => {
  it("shows account setup without preloading contacts or requesting login", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    try {
      const html = renderToStaticMarkup(
        <AccountSettingsButton projectId="proj_one" account="A" />,
      );
      expect(html).toContain("自动登录 A");
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
  it("shows the default contacts entry without reading them during render", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    try {
      const html = renderToStaticMarkup(
        <QueryClientProvider client={new QueryClient()}>
          <DefaultContactsButton />
        </QueryClientProvider>,
      );
      expect(html).toContain("账号 A：");
      expect(html).toContain("未配置");
      expect(html).toContain("设置默认账号");
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("login copy matches takeover-only login", () => {
  const source = (path: string) =>
    readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");
  const files = [
    "credentials/AccountSettingsButton.tsx",
    "credentials/DefaultContactsButton.tsx",
    "features/projects/DASTLaunch.tsx",
  ];
  it.each(files)("%s no longer promises code login or agent sign-up", (path) => {
    const text = source(path);
    for (const promise of [
      "验证码登录",
      "优先使用短信或邮件验证码",
      "填写验证码",
      "自动注册",
      "自助注册",
      "自行登录或注册",
      "allow_registration",
    ])
      expect(text).not.toContain(promise);
  });
});

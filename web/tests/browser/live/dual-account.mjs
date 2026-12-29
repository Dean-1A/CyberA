// Driven by dispatcher/tests/docker/test_dual_account.py against both live APIs.
import assert from "node:assert/strict";
import path from "node:path";
import { chromium, expect } from "@playwright/test";

const [base, project, mode] = process.argv.slice(2);
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
const projectUrl = base + "/projects/" + project + "/investigation";
const done = page.getByRole("button", { name: "登录完成，交还 AI" });
const frame = page.getByRole("img", { name: "远端登录页面截图" });

async function action(kind, send) {
  const [response] = await Promise.all([
    page.waitForResponse(
      (r) =>
        r.url().endsWith("/human") &&
        r.request().postDataJSON()?.action === kind,
    ),
    send(),
  ]);
  assert.equal(response.status(), 200, kind);
}

async function checkFrame(account) {
  await expect(
    page.getByRole("heading", { name: "协同登录 · 账号 " + account }),
  ).toBeVisible();
  await expect.poll(() => frame.evaluate((img) => img.naturalWidth)).toBe(1440);
  await expect(done).toBeEnabled();
}

try {
  await page.goto(projectUrl);
  const evidence = process.env.DUAL_ACCOUNT_SCREENSHOTS;
  if (mode === "assist") {
    const link = page.getByRole("link", { name: "打开接管画面" });
    await expect(link).toBeVisible();
    await page.goto(new URL(await link.getAttribute("href"), base).href);
    await checkFrame("B");
    if (evidence) await page.screenshot({ path: path.join(evidence, "account-b.png") });
    await page
      .getByRole("searchbox", { name: "登录页面地址" })
      .fill("http://127.0.0.1:18721/me");
    await action("navigate", () =>
      page.getByRole("searchbox", { name: "登录页面地址" }).press("Enter"),
    );
    await expect(done).toBeEnabled();
    await action("done", () => done.click());
  } else {
    await expect(page.getByRole("button", { name: "登录 B", exact: true })).toBeVisible();
    if (evidence) await page.screenshot({ path: path.join(evidence, "project-accounts.png") });
    let oldSession;
    for (const [account, user] of [
      ["A", "alice"],
      ["B", "bob"],
    ]) {
      await page
        .getByRole("button", { name: "登录 " + account, exact: true })
        .click();
      await page.waitForURL("**/login-browser/pb-*", { timeout: 90000 });
      await checkFrame(account);
      const sid = new URL(page.url()).pathname.split("/").pop();
      if (oldSession) {
        const stale = base + "/api/login-browser/" + oldSession;
        assert.equal(
          (
            await page.request.post(stale + "/human", {
              data: { action: "type", text: "late-fixture" },
            })
          ).status(),
          409,
        );
        assert.equal(
          (await page.request.get(stale + "/screenshot")).status(),
          409,
        );
      }
      const other = await page.request.post(
        base + "/api/projects/" + project + "/login/prepare",
        { data: { account: account === "A" ? "B" : "A" } },
      );
      assert.equal(other.status(), 409);
      const rect = await frame.boundingBox();
      await action("click", () =>
        frame.click({
          position: {
            x: (100 * rect.width) / 1440,
            y: (42 * rect.height) / 900,
          },
        }),
      );
      await action("type", () => page.keyboard.insertText(user));
      await action("press", () => page.keyboard.press("Tab"));
      await action("type", () => page.keyboard.insertText(user + "-fixture"));
      await action("press", () => page.keyboard.press("Enter"));
      await expect(done).toBeEnabled();
      await action("done", () => done.click());
      oldSession = sid;
      await page.goto(projectUrl);
    }
  }
} finally {
  await browser.close();
}

import { test as base, expect, type Page } from "@playwright/test";

export const test = base.extend<{ browserErrors: void }>({
  browserErrors: [
    async ({ page }, use) => {
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(error.message));
      await use();
      expect(errors, "Unhandled browser errors").toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };

// Match the HTTP contract, not a suffix shared by unrelated project endpoints.
export async function mockApi(page: Page, responses: Record<string, unknown>) {
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const key = `${request.method()} ${new URL(request.url()).pathname}`;
    if (
      !Object.hasOwn(responses, key) &&
      request.method() === "GET" &&
      /^\/api\/projects\/[^/]+\/login$/.test(new URL(request.url()).pathname)
    ) {
      await route.fulfill({
        json: {
          available: null,
          reason: null,
          decision_hint_id: null,
          sessions: [],
          requests: [],
        },
      });
      return;
    }
    // Every investigation workbench reads the heat view; null means no active Goal.
    if (
      !Object.hasOwn(responses, key) &&
      request.method() === "GET" &&
      /^\/api\/projects\/[^/]+\/heat$/.test(new URL(request.url()).pathname)
    ) {
      await route.fulfill({ json: null });
      return;
    }
    // Shared login notifications poll sessions; unrelated fixtures have no requests.
    if (
      !Object.hasOwn(responses, key) &&
      ["GET /api/admin/login-requests", "GET /api/login-browser"].includes(key)
    ) {
      await route.fulfill({ json: [] });
      return;
    }
    // The home page always reads the scenario summary next to the project list.
    if (key === "GET /api/projects/summary" && !Object.hasOwn(responses, key)) {
      await route.fulfill({ json: { scenarios: {} } });
      return;
    }
    expect(
      Object.hasOwn(responses, key),
      `Unexpected API request: ${key}`,
    ).toBe(true);
    const body = responses[key];
    // The paginated project list carries its total in X-Total-Count.
    await route.fulfill({
      json: body,
      headers:
        key === "GET /api/projects" && Array.isArray(body)
          ? { "X-Total-Count": String(body.length) }
          : undefined,
    });
  });
}

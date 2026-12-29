import { test as base, expect } from "./test";
import { data, runs } from "../../fixtures/fgs";
import type { Detail, HeatProjection, Run } from "../../../src/lib/types";

export const test = base.extend<{
  fgs: { detail: Detail; runs: Run[]; heat: HeatProjection | null };
}>({
  fgs: async ({ page }, use) => {
    const detail = structuredClone(data);
    detail.project.capabilities = ["fact_graph"];
    const state = {
      detail,
      runs: structuredClone(runs),
      heat: null as HeatProjection | null,
    };
    const unexpected: string[] = [];
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const path = url.pathname;
      let json: unknown;
      if (path === "/api/login-browser") json = [];
      else if (path === "/api/projects/fgs/login")
        json = {
          available: null,
          reason: null,
          decision_hint_id: null,
          sessions: [],
          requests: [],
        };
      else if (path === "/api/projects/fgs/operator-requests")
        json = { project_id: "fgs", requests: [] };
      else if (path === "/api/config") json = {};
      else if (path === "/api/projects/fgs") json = state.detail;
      else if (path === "/api/projects/fgs/runs") json = { runs: state.runs };
      else if (path === "/api/projects/fgs/heat") json = state.heat;
      else if (path.endsWith("/events"))
        json = {
          events: Number(url.searchParams.get("since"))
            ? []
            : [
                {
                  id: 1,
                  seq: 1,
                  kind: "tool_use",
                  tool_name: "add_steps",
                  call_id: "c1",
                  content: JSON.stringify({
                    steps: [
                      { description: "复核输入", from_facts: ["origin"] },
                    ],
                  }),
                  recorded_at: "2026-09-14T00:00:00Z",
                },
                {
                  id: 2,
                  seq: 2,
                  kind: "tool_result",
                  tool_name: "add_steps",
                  call_id: "c1",
                  content: JSON.stringify({ steps: [{ id: "i001" }] }),
                  recorded_at: "2026-09-14T00:00:00Z",
                },
              ],
        };
      else {
        unexpected.push(path);
        await route.abort();
        return;
      }
      // Like the real server: a JSON content type even for a null body.
      await route.fulfill({
        contentType: "application/json",
        body: JSON.stringify(json),
      });
    });
    await use(state);
    expect(
      unexpected,
      "Unmocked requests (including the retired Plan API)",
    ).toEqual([]);
  },
});
export { expect };

import { afterEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import {
  FindingHumanReviewControls,
  latestFindingReview,
  markFindingEvidenceViewed,
  submitFindingHumanReview,
} from "../src/investigation/products/FindingProducts";
import type { ProjectOutcome } from "../src/investigation/products/types";

afterEach(() => vi.unstubAllGlobals());

const sampleOutcomes: ProjectOutcome[] = [
  {
    project_id: "proj_1",
    version: 1,
    parent_version: null,
    run_status: "completed",
    goal_outcome: "achieved",
    summary: {},
    finding_reviews: {
      "7": {
        finding_id: "7",
        machine_reproduced: true,
        human_review: {
          status: "pending",
          evidence_viewed_first: false,
          evidence_viewed_at: null,
          reviewer: null,
          note: null,
          decided_at: null,
        },
      },
    },
    reason: "completed",
    created_by: "system",
    created_at: "2026-12-29T00:00:00Z",
  },
  {
    project_id: "proj_1",
    version: 2,
    parent_version: 1,
    run_status: "completed",
    goal_outcome: "achieved",
    summary: {},
    finding_reviews: {
      "7": {
        finding_id: "7",
        machine_reproduced: true,
        human_review: {
          status: "confirmed",
          evidence_viewed_first: true,
          evidence_viewed_at: "2026-12-29T01:00:00Z",
          reviewer: "alice",
          note: "verified cross-tenant CSV",
          decided_at: "2026-12-29T01:01:00Z",
        },
      },
    },
    reason: "human_review:finding=7:status=confirmed",
    created_by: "alice",
    created_at: "2026-12-29T01:01:00Z",
  },
];

describe("finding human review", () => {
  it("extracts the latest outcome snapshot review for a finding", () => {
    expect(latestFindingReview(sampleOutcomes, 7)).toMatchObject({
      status: "confirmed",
      evidence_viewed_first: true,
      reviewer: "alice",
    });
    expect(latestFindingReview(sampleOutcomes, 999)).toBeUndefined();
    expect(latestFindingReview([], 7)).toBeUndefined();
  });

  it("enforces two-step evidence-first button states before and after evidence is viewed", () => {
    const htmlPending = renderToStaticMarkup(
      <FindingHumanReviewControls
        projectId="proj_1"
        findingId={7}
        review={sampleOutcomes[0].finding_reviews["7"].human_review}
        hasOutcome
        onUpdated={vi.fn()}
      />,
    );
    expect(htmlPending).toContain("人工复核");
    expect(htmlPending).toContain("待复核");
    // Evidence button is enabled while verdict buttons remain disabled until evidence is viewed.
    expect(htmlPending).toMatch(/<button[^>]*>(?:(?!<\/button>).)*已阅证据<\/span><\/button>/);
    expect(htmlPending).not.toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*已阅证据/);
    expect(htmlPending).toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*确\s*认/);
    expect(htmlPending).toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*驳\s*回/);
    expect(htmlPending).toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*补\s*证/);

    const htmlConfirmed = renderToStaticMarkup(
      <FindingHumanReviewControls
        projectId="proj_1"
        findingId={7}
        review={sampleOutcomes[1].finding_reviews["7"].human_review}
        hasOutcome
        onUpdated={vi.fn()}
      />,
    );
    expect(htmlConfirmed).toContain("已确认");
    expect(htmlConfirmed).toContain("alice");
    // Once viewed, evidence tag is displayed and verdict buttons are enabled.
    expect(htmlConfirmed).not.toMatch(/<button[^>]*>(?:(?!<\/button>).)*已阅证据/);
    expect(htmlConfirmed).toContain("已阅证据");
    expect(htmlConfirmed).not.toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*确\s*认/);
    expect(htmlConfirmed).not.toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*驳\s*回/);
    expect(htmlConfirmed).not.toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*补\s*证/);
  });

  it("disables controls when readOnly or no outcome snapshot exists", () => {
    const html = renderToStaticMarkup(
      <FindingHumanReviewControls
        projectId="proj_1"
        findingId={7}
        hasOutcome={false}
        onUpdated={vi.fn()}
      />,
    );
    expect(html).toContain("disabled");
  });

  it("surfaces outcomes fetch errors with retry via QueryState", () => {
    const html = renderToStaticMarkup(
      <FindingHumanReviewControls
        projectId="proj_1"
        findingId={7}
        hasOutcome={false}
        outcomesError={new Error("outcomes endpoint 503")}
        onRetryOutcomes={vi.fn()}
        onUpdated={vi.fn()}
      />,
    );
    expect(html).toContain("outcomes endpoint 503");
    expect(html).toMatch(/重\s*试/);
  });

  it("does not silently auto-POST evidence-viewed inside submitFindingHumanReview", async () => {
    const fetch = vi.fn(
      async (_url: string, _options?: RequestInit) =>
        new Response(JSON.stringify(sampleOutcomes[1]), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetch);

    await submitFindingHumanReview("proj_1", 7, "confirmed", {
      note: "confirmed via replay",
      reviewer: "alice",
    });

    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0][0]).toBe(
      "/api/projects/proj_1/outcomes/human-review",
    );
    expect(JSON.parse(fetch.mock.calls[0][1]!.body as string)).toEqual({
      finding_id: 7,
      reviewer: "alice",
      status: "confirmed",
      note: "confirmed via replay",
      require_evidence_first: true,
    });
  });

  it("supports explicit two-step evidence-viewed then human-review calls", async () => {
    const fetch = vi.fn(
      async (_url: string, _options?: RequestInit) =>
        new Response(JSON.stringify(sampleOutcomes[1]), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    vi.stubGlobal("fetch", fetch);

    await markFindingEvidenceViewed("proj_1", 7, "bob");
    await submitFindingHumanReview("proj_1", 7, "needs_more_evidence", {
      note: "need baseline",
      reviewer: "bob",
    });

    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch.mock.calls[0][0]).toBe(
      "/api/projects/proj_1/outcomes/evidence-viewed",
    );
    expect(JSON.parse(fetch.mock.calls[0][1]!.body as string)).toEqual({
      finding_id: 7,
      viewer: "bob",
    });
    expect(fetch.mock.calls[1][0]).toBe(
      "/api/projects/proj_1/outcomes/human-review",
    );
    expect(JSON.parse(fetch.mock.calls[1][1]!.body as string)).toEqual({
      finding_id: 7,
      reviewer: "bob",
      status: "needs_more_evidence",
      note: "need baseline",
      require_evidence_first: true,
    });
  });
});

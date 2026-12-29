import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchProjectPage, fetchProjectSummary } from "../src/features/projects/queries";
import type { Project } from "../src/lib/types";

function json(
  body: unknown,
  status = 200,
  headers: Record<string, string> = {},
) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function project(id: string, partial: Partial<Project> = {}): Project {
  return {
    id,
    project_type: "dast",
    title: id,
    status: "completed",
    capabilities: [],
    created_at: "2026-09-01T00:00:00Z",
    ...partial,
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("homepage summary", () => {
  it("returns the server summary in one request", async () => {
    const summary = {
      scenarios: {
        dast: {
          total: 8,
          active: 0,
          completed: 7,
          failed: 0,
          paused: 1,
        },
      },
    };
    const fetch = vi.fn().mockResolvedValueOnce(json(summary));
    vi.stubGlobal("fetch", fetch);
    const signal = new AbortController().signal;

    expect(await fetchProjectSummary(signal)).toEqual(summary);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith(
      "/api/projects/summary",
      expect.objectContaining({ signal }),
    );
  });

  it.each([401, 500])(
    "does not hide summary HTTP %s errors",
    async (status) => {
      const fetch = vi
        .fn()
        .mockResolvedValueOnce(
          json({ error: { message: "summary failed" } }, status),
        );
      vi.stubGlobal("fetch", fetch);

      await expect(fetchProjectSummary()).rejects.toThrow("summary failed");
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  it("does not fall back when the summary request fails on the network", async () => {
    const error = new TypeError("Failed to fetch");
    const fetch = vi.fn().mockRejectedValueOnce(error);
    vi.stubGlobal("fetch", fetch);

    await expect(fetchProjectSummary()).rejects.toBe(error);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("homepage project page", () => {
  it("keeps the server's page and total", async () => {
    const rows = [
      project("server-completed", {}),
      project("server-active", { status: "active" }),
    ];
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json(rows, 200, { "X-Total-Count": "123" }));
    vi.stubGlobal("fetch", fetch);
    const signal = new AbortController().signal;

    expect(
      await fetchProjectPage({
        type: "dast",
        q: "Portal #7",
        page: 2,
        pageSize: 2,
        signal,
      }),
    ).toEqual({ rows, total: 123 });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith(
      "/api/projects?order=home&limit=2&offset=2&project_type=dast&q=Portal+%237",
      expect.objectContaining({ signal }),
    );
  });

  it("recognizes an empty page with X-Total-Count zero", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(json([], 200, { "X-Total-Count": "0" }));
    vi.stubGlobal("fetch", fetch);

    expect(
      await fetchProjectPage({ type: "", q: "", page: 1, pageSize: 20 }),
    ).toEqual({ rows: [], total: 0 });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it.each([401, 500])(
    "does not hide project page HTTP %s errors",
    async (status) => {
      const fetch = vi
        .fn()
        .mockResolvedValueOnce(json({ detail: "page failed" }, status));
      vi.stubGlobal("fetch", fetch);

      await expect(
        fetchProjectPage({ type: "dast", q: "", page: 1, pageSize: 20 }),
      ).rejects.toThrow("page failed");
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  it("rejects a listing without X-Total-Count instead of reading every project", async () => {
    const fetch = vi.fn().mockResolvedValueOnce(json([project("only")]));
    vi.stubGlobal("fetch", fetch);

    await expect(
      fetchProjectPage({ type: "", q: "", page: 1, pageSize: 20 }),
    ).rejects.toThrow("X-Total-Count");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("does not fall back when the project page request fails on the network", async () => {
    const error = new TypeError("Failed to fetch");
    const fetch = vi.fn().mockRejectedValueOnce(error);
    vi.stubGlobal("fetch", fetch);

    await expect(
      fetchProjectPage({ type: "dast", q: "", page: 1, pageSize: 20 }),
    ).rejects.toBe(error);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

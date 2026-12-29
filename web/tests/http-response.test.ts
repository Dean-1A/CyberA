import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../src/lib/api";
import { fetchProjectPage } from "../src/features/projects/queries";

const clients = [
  ["generic API", () => api("/display-fixture")],
  [
    "project page",
    () => fetchProjectPage({ type: "", q: "", page: 1, pageSize: 20 }),
  ],
] as const;

afterEach(() => vi.unstubAllGlobals());

// Both callers must preserve the same errors without retrying or hiding failures.
describe.each(clients)("HTTP response errors: %s", (_label, request) => {
  it.each([
    [
      "nested error",
      JSON.stringify({
        error: { message: "nested failure" },
        detail: "secondary",
      }),
      "nested failure",
    ],
    ["detail", JSON.stringify({ detail: "detail failure" }), "detail failure"],
    [
      "structured detail",
      JSON.stringify({ detail: [{ msg: "validation" }] }),
      "请求失败 (422)",
    ],
    [
      "empty messages",
      JSON.stringify({ error: { message: "" }, detail: "" }),
      "",
    ],
    ["JSON null", "null", "请求失败 (422)"],
    ["non-JSON", "<html>Bad gateway</html>", "请求失败 (422)"],
    ["empty response", "", "请求失败 (422)"],
  ])("preserves %s message and status", async (_kind, body, message) => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(new Response(body, { status: 422 }));
    vi.stubGlobal("fetch", fetch);
    const error = await request().catch((value: unknown) => value);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ message, status: 422 });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("propagates an aborted request unchanged", async () => {
    const error = new DOMException("aborted", "AbortError");
    const fetch = vi.fn().mockRejectedValueOnce(error);
    vi.stubGlobal("fetch", fetch);
    await expect(request()).rejects.toBe(error);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("successful response handling", () => {
  it("preserves generic JSON, text and no-content responses", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(
        new Response('{"title":"fixture"}', {
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(new Response("plain text"))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetch);
    expect(await api("/display-fixture")).toEqual({ title: "fixture" });
    expect(await api("/display-fixture")).toBe("plain text");
    expect(await api("/display-fixture")).toBeUndefined();
  });

  it("keeps project headers available and does not consume successful JSON twice", async () => {
    const response = new Response("[]", { headers: { "X-Total-Count": "7" } });
    const parse = vi.spyOn(response, "json");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(response));
    expect(
      await fetchProjectPage({ type: "", q: "", page: 1, pageSize: 20 }),
    ).toEqual({ rows: [], total: 7 });
    expect(parse).toHaveBeenCalledTimes(1);
  });
});

it("preserves a structured error code and supports legacy ApiError callers", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: { code: "browser_result_unknown", message: "结果待确认" },
          }),
          { status: 409 },
        ),
      ),
  );
  await expect(api("/login-browser/s1/screenshot")).rejects.toMatchObject({
    status: 409,
    code: "browser_result_unknown",
    message: "结果待确认",
  });
  expect(new ApiError("旧调用", 409).code).toBeUndefined();
});

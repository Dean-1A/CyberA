import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createDastProject,
  proxyHostChoices,
  validateDastMaterial,
  type DastCreateValues,
} from "../src/features/projects/dast-create";

const values: DastCreateValues = {
  title: "DAST test",
  entry_url: "https://target.example",
};
const detail = { project: { id: "p1" } };
const response = () =>
  new Response(JSON.stringify(detail), {
    headers: { "Content-Type": "application/json" },
  });
afterEach(() => vi.unstubAllGlobals());

describe("DAST creation with optional materials", () => {
  it("preserves JSON creation", async () => {
    const fetch = vi.fn().mockResolvedValue(response());
    vi.stubGlobal("fetch", fetch);
    expect(await createDastProject({ ...values })).toEqual(detail);
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe("/api/projects");
    expect(JSON.parse(options.body)).toEqual({
      project_type: "dast",
      title: values.title,
      entry_url: values.entry_url,
      account_mode: "none",
      operator_attended: false,
    });
  });

  it("defaults to anonymous and passes the chosen account mode through", async () => {
    const fetch = vi.fn().mockImplementation(async () => response());
    vi.stubGlobal("fetch", fetch);
    await createDastProject({
      title: "t",
      entry_url: "https://target.example",
    });
    await createDastProject({
      title: "t",
      entry_url: "https://target.example",
      account_mode: "dual",
    });
    const [plain, dual] = fetch.mock.calls.map((call) =>
      JSON.parse(call[1].body),
    );
    expect(plain).toEqual({
      project_type: "dast",
      title: "t",
      entry_url: "https://target.example",
      account_mode: "none",
      operator_attended: false,
    });
    expect(dual).toMatchObject({ account_mode: "dual" });
    expect(dual).not.toHaveProperty("allow_registration");
    // Unselected profiles stay absent instead of being sent as null.
    expect(
      JSON.parse(fetch.mock.calls[0][1].body).runtime_profile,
    ).toBeUndefined();
  });

  it("sends attended mode only when the operator turns it on", async () => {
    const fetch = vi.fn().mockImplementation(async () => response());
    vi.stubGlobal("fetch", fetch);
    await createDastProject(values);
    await createDastProject({ ...values, operator_attended: true });
    const [unattended, attended] = fetch.mock.calls.map((call) =>
      JSON.parse(call[1].body),
    );
    expect(unattended.operator_attended).toBe(false);
    expect(attended.operator_attended).toBe(true);
  });

  it("sends the selected runtime profile and keeps it out when unset", async () => {
    const fetch = vi.fn().mockResolvedValue(response());
    vi.stubGlobal("fetch", fetch);
    await createDastProject({ ...values, runtime_profile: "dast-android-v1" });
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toMatchObject({
      runtime_profile: "dast-android-v1",
    });
  });

  it("sends Decide Quiet Mode only when the creator turns it on", async () => {
    const fetch = vi.fn().mockImplementation(async () => response());
    vi.stubGlobal("fetch", fetch);
    await createDastProject({ ...values, decide_quiet_mode: true });
    await createDastProject({ ...values, decide_quiet_mode: false });
    const [on, kept] = fetch.mock.calls.map((call) => JSON.parse(call[1].body));
    expect(on.decide_quiet_mode).toBe(true);
    // Omitted keeps the server default: off.
    expect(kept.decide_quiet_mode).toBeUndefined();
  });

  it("sends egress pacing only when the creator picks active pacing", async () => {
    const fetch = vi.fn().mockImplementation(async () => response());
    vi.stubGlobal("fetch", fetch);
    await createDastProject({ ...values, egress_pacing: "off" });
    await createDastProject({ ...values, egress_pacing: "quiet" });
    const [full, quiet] = fetch.mock.calls.map((call) => JSON.parse(call[1].body));
    // Omitted keeps the server default: full speed with passive backoff.
    expect(full.egress_pacing).toBeUndefined();
    expect(quiet.egress_pacing).toBe("quiet");
  });

  it("sends egress headers only when custom UA or headers are configured", async () => {
    const fetch = vi.fn().mockImplementation(async () => response());
    vi.stubGlobal("fetch", fetch);
    await createDastProject({
      ...values,
      egress_headers: {
        ua_mode: "default",
        user_agent: "",
        headers_rows: [],
        hosts: [],
      },
    });
    await createDastProject({
      ...values,
      egress_headers: {
        ua_mode: "append",
        user_agent: "researcher-handle",
        headers_rows: [{ name: "X-Bug-Bounty", value: "handle" }],
        hosts: ["*.target.example"],
      },
    });
    const [inactive, active] = fetch.mock.calls.map((call) =>
      JSON.parse(call[1].body),
    );
    expect(inactive.egress_headers).toBeUndefined();
    expect(active.egress_headers).toEqual({
      ua_mode: "append",
      user_agent: "researcher-handle",
      headers: { "X-Bug-Bounty": "handle" },
      hosts: ["*.target.example"],
    });
  });

  it("sends a multipart request with original ZIP bytes", async () => {
    const fetch = vi.fn().mockResolvedValue(response());
    vi.stubGlobal("fetch", fetch);
    const file = new File(["zip bytes"], "materials.ZIP", {
      type: "application/zip",
    });
    expect(await createDastProject({ ...values }, file)).toEqual(detail);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe("/api/projects/dast");
    expect(options.headers).toBeUndefined();
    expect(options.body).toBeInstanceOf(FormData);
    expect(JSON.parse(options.body.get("request"))).toMatchObject({
      project_type: "dast",
    });
    expect(await options.body.get("material").text()).toBe("zip bytes");
  });

  it("shows backend upload validation failures", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "unsafe ZIP member" }), {
          status: 422,
        }),
      ),
    );
    await expect(
      createDastProject(values, new File(["bad"], "bad.zip")),
    ).rejects.toThrow("unsafe ZIP member");
  });

  it("rejects wrong extensions, empty files and oversized files locally", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    await expect(
      createDastProject(values, new File(["bad"], "bad.tar")),
    ).rejects.toThrow("ZIP");
    expect(validateDastMaterial(new File([], "empty.zip"))).toContain(
      "不能为空",
    );
    const oversized = new File(["zip"], "large.zip");
    Object.defineProperty(oversized, "size", { value: 20 * 1024 ** 3 + 1 });
    expect(validateDastMaterial(oversized)).toContain("20 GiB");
    for (const size of [4 * 1024 ** 3 + 1, 20 * 1024 ** 3]) {
      const boundary = new File(["zip"], "boundary.zip");
      Object.defineProperty(boundary, "size", { value: size });
      expect(validateDastMaterial(boundary)).toBeUndefined();
    }
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("entry host suggestions", () => {
  it.each([
    [
      "https://api.app.example.test/login",
      ["api.app.example.test", "*.example.test"],
      ["api.app.example.test", "*.app.example.test", "*.example.test"],
    ],
    [
      "https://example.test",
      ["example.test", "*.example.test"],
      ["example.test", "*.example.test"],
    ],
    [
      "http://app.shop.com.cn:8080",
      ["app.shop.com.cn", "*.shop.com.cn"],
      ["app.shop.com.cn", "*.shop.com.cn"],
    ],
    ["http://intranet/", ["intranet"], ["intranet"]],
    ["http://10.0.0.8/", [], []],
    ["http://[::1]:8080/", [], []],
    ["not a url", [], []],
  ])("derives choices for %s", (url, defaults, options) => {
    expect(proxyHostChoices(url)).toEqual({ defaults, options });
  });

});

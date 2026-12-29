import { afterEach, describe, expect, it, vi } from "vitest";
import {
  adminRequest,
  clearSecrets,
  keyInput,
  modelInput,
  newResourceId,
  type Change,
} from "../src/models/model-settings-api";

afterEach(() => vi.unstubAllGlobals());

describe("model management boundary", () => {
  it.each(["key", "model"] as const)(
    "generates a %s ID without the secure-context randomUUID API",
    (kind) => {
      const getRandomValues = vi.fn((bytes: Uint8Array) => {
        expect(bytes.length).toBe(16);
        for (let i = 0; i < bytes.length; i++) bytes[i] = i;
        return bytes;
      });
      vi.stubGlobal("crypto", { getRandomValues });
      expect(newResourceId(kind)).toBe(
        `${kind}_000102030405060708090a0b0c0d0e0f`,
      );
      expect(getRandomValues).toHaveBeenCalledOnce();
    },
  );
  it("does not send runtime fields when updating resources", () => {
    const value = keyInput({
      key_id: "A",
      display_name: "A",
      base_url: "https://gateway.test",
      concurrency_limit: 2,
      enabled: true,
      in_use: 1,
      credential_version: 4,
    });
    expect(Object.keys(value).sort()).toEqual([
      "base_url",
      "concurrency_limit",
      "display_name",
      "enabled",
      "key_id",
    ]);
    expect(
      modelInput({
        model_id: "X",
        display_name: "X",
        api: "openai-responses",
        context_window: 10000,
        max_tokens: 1000,
        thinking: "off",
        enabled: true,
        model_revision: 8,
      }),
    ).not.toHaveProperty("model_revision");
  });
  it("clears a discarded secret payload", () => {
    const change: Change = {
      expected_version: 0,
      keys: [
        {
          key_id: "A",
          display_name: "A",
          base_url: "https://gateway.test",
          concurrency_limit: 2,
          enabled: true,
          api_key: "dummy-secret",
        },
      ],
    };
    clearSecrets(change);
    expect(JSON.stringify(change)).not.toContain("dummy-secret");
  });
  it("uses only the same-origin admin path and never caches sensitive requests", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ version: 1 }), { status: 200 }),
      );
    vi.stubGlobal("fetch", fetch);
    expect(
      await adminRequest("/llm/apply", "dummy-admin", { keys: [] }),
    ).toEqual({ version: 1 });
    const [url, options] = fetch.mock.calls[0];
    expect(url).toBe("/api/admin/llm/apply");
    expect(options.cache).toBe("no-store");
    expect(options.redirect).toBe("error");
    expect(options.headers.Authorization).toBe("Bearer dummy-admin");
  });
  it.each([
    ["model_must_be_disabled", "请先禁用模型再删除"],
    ["model_must_be_drained", "该模型仍有任务占用"],
    ["config_version_conflict", "配置已被其他页面修改"],
  ])("explains deletion blocker %s", async (code, message) => {
    const fetch = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ error: { message: code } }), {
          status: 409,
        }),
      );
    vi.stubGlobal("fetch", fetch);
    const change: Change = { expected_version: 23, delete_models: ["model-a"] };
    await expect(
      adminRequest("/llm/apply", "dummy-admin", change),
    ).rejects.toThrow(message);
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual(change);
  });
  it("never echoes an upstream error body", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          new Response('{"detail":"dummy-secret"}', { status: 409 }),
        ),
    );
    await expect(adminRequest("/llm/apply", "dummy-admin", {})).rejects.toThrow(
      "配置已变化",
    );
  });
});

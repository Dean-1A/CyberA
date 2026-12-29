import { afterEach, describe, expect, it, vi } from "vitest";
import {
  deleteConfiguredModel,
  modelReferences,
  modelsOnlyOn,
  stageModelOptions,
  withoutModel,
} from "../src/models/model-deletion";
import type {
  ModelRow,
  Registry,
  Settings,
} from "../src/models/model-settings-api";

const settings: Settings = {
  version: 18,
  validated_dispatcher_version: 24,
  stage_routes: {
    dast: {
      reason: ["other", "old"],
      explore: ["old", "other"],
      bootstrap: ["old", "other"],
    },
  },
  admission: {
    max_active_runs: "auto",
    max_running_projects: 6,
  },
};
afterEach(() => vi.unstubAllGlobals());

describe("model deletion with current stage references", () => {
  it("finds every stage reference including hidden legacy stages and removes only the target", () => {
    expect(modelReferences(settings.stage_routes, "old")).toEqual([
      "dast/reason",
      "dast/explore",
      "dast/bootstrap",
    ]);
    const routes = withoutModel(settings.stage_routes, "old");
    expect(modelReferences(routes, "old")).toEqual([]);
    expect(routes.dast.bootstrap).toEqual(["other"]);
    expect(settings.stage_routes.dast.reason).toEqual(["other", "old"]);
    expect(withoutModel({ dast: { reason: ["old"] } }, "old")).toEqual({
      dast: { reason: [] },
    });
  });
  it("saves reference removal before deleting, using separate expected versions", async () => {
    const fetch = vi.fn().mockImplementation(async () => new Response("{}"));
    vi.stubGlobal("fetch", fetch);
    await expect(
      deleteConfiguredModel("token", settings, 35, "old"),
    ).resolves.toBe(3);
    expect(fetch.mock.calls.map(([url]) => url)).toEqual([
      "/api/admin/model-settings/apply",
      "/api/admin/llm/apply",
    ]);
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({
      expected_version: 18,
      stage_routes: withoutModel(settings.stage_routes, "old"),
      admission: settings.admission,
    });
    expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({
      expected_version: 35,
      delete_models: ["old"],
    });
  });
  it("normalizes agent_runtime and strips forbidden bootstrap when saving reference removal", async () => {
    const fetch = vi.fn().mockImplementation(async () => new Response("{}"));
    vi.stubGlobal("fetch", fetch);
    const settingsWithRuntime: Settings = {
      ...settings,
      agent_runtime: {
        enabled: true,
        debounce_seconds: 2,
        min_reason_interval_seconds: 15,
        scenarios: {
          dast: {
            ...({
              bootstrap: { max_seconds: 1200, max_turns: 100 },
            } as Record<string, unknown>),
            explore: { max_seconds: 600, max_turns: 50 },
            reason: { max_seconds: 180, max_turns: 20 },
            conclude: { max_seconds: 90, max_turns: 5 },
            project_timeout_seconds: 3600,
          },
        },
      },
    };
    await expect(
      deleteConfiguredModel("token", settingsWithRuntime, 35, "old"),
    ).resolves.toBe(3);
    const body = JSON.parse(fetch.mock.calls[0][1].body);
    expect("bootstrap" in body.agent_runtime.scenarios.dast).toBe(false);
    expect(body.agent_runtime.scenarios.dast).toEqual({
      explore: { max_seconds: 600, max_turns: 50 },
      reason: { max_seconds: 180, max_turns: 20 },
      conclude: { max_seconds: 90, max_turns: 5 },
      project_timeout_seconds: 3600,
    });
  });
  it("does not delete on reference-save conflicts", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValue(new Response("{}", { status: 409 }));
    vi.stubGlobal("fetch", fetch);
    await expect(
      deleteConfiguredModel("token", settings, 35, "old"),
    ).rejects.toThrow();
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it("reports partial success when deletion is blocked, without a destructive rollback", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(new Response("{}"))
      .mockResolvedValueOnce(
        new Response('{"detail":"model_must_be_drained"}', { status: 409 }),
      );
    vi.stubGlobal("fetch", fetch);
    await expect(
      deleteConfiguredModel("token", settings, 35, "old"),
    ).rejects.toThrow("阶段引用已解除，但模型尚未删除");
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it("does not rewrite stage settings for an unreferenced model", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetch);
    await expect(
      deleteConfiguredModel("token", settings, 35, "unused"),
    ).resolves.toBe(0);
    expect(fetch.mock.calls.map(([url]) => url)).toEqual([
      "/api/admin/llm/apply",
    ]);
  });
  it("shows disabled and missing referenced models by name but does not offer them for new selection", () => {
    const models = [
      { model_id: "old", display_name: "DeepSeek old", enabled: false },
      { model_id: "other", display_name: "Grok", enabled: true },
      { model_id: "hidden", display_name: "Unused disabled", enabled: false },
    ] as ModelRow[];
    expect(stageModelOptions(models, ["other"], ["old", "missing"])).toEqual([
      { value: "other", label: "Grok", disabled: false },
      { value: "old", label: "DeepSeek old（已禁用）", disabled: true },
      { value: "missing", label: "missing（不可用）", disabled: true },
    ]);
  });
});

describe("Key deletion", () => {
  const binding = (key_id: string, model_id: string) => ({
    key_id,
    model_id,
    upstream_model: model_id,
    enabled: true,
    binding_revision: 1,
  });
  const registry = {
    version: 3,
    keys: [],
    models: [],
    bindings: [
      binding("key-a", "shared"),
      binding("key-a", "only-a"),
      binding("key-b", "shared"),
      binding("key-b", "only-b"),
    ],
  } as Registry;

  it("names the models left without any Key", () => {
    expect(modelsOnlyOn(registry, "key-a")).toEqual(["only-a"]);
    expect(modelsOnlyOn(registry, "key-b")).toEqual(["only-b"]);
    expect(modelsOnlyOn(registry, "key-c")).toEqual([]);
  });
});

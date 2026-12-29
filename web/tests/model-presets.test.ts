import { describe, expect, it } from "vitest";
import {
  modelPresets,
  presetDefaults,
  presetThinkingOptions,
  thinkingLevels,
} from "../src/models/model-presets";

const preset = (id: string) => modelPresets.find((item) => item.id === id)!;

describe("provider model templates", () => {
  it("supplies parameters only, without model identity", () => {
    expect(presetDefaults(preset("glm-5.3"))).toEqual({
      api: "openai-completions",
      context_window: 1000,
      max_tokens: 131072,
      thinking: "max",
    });
    for (const item of modelPresets) {
      expect(presetDefaults(item)).not.toHaveProperty("display_name");
      expect(presetDefaults(item)).not.toHaveProperty("model_id");
      expect(presetDefaults(item)).not.toHaveProperty("upstream_model");
    }
  });

  it("keeps model effort recommendations distinct without treating max and xhigh as aliases", () => {
    expect(preset("glm-5.3").thinking).toEqual(["low", "high", "max"]);
    expect(preset("glm-5.2").thinking).toEqual(["off", "high", "max"]);
    expect(preset("glm-5").thinking).toEqual(["off", "high"]);
    expect(preset("gpt-5.4").thinking).toContain("xhigh");
    expect(preset("gpt-5.4").thinking).not.toContain("max");
    expect(preset("deepseek-flash").thinking).toContain("max");
    expect(preset("deepseek-flash").thinking).not.toContain("xhigh");
    expect(preset("gpt-6.1-sol").thinking).not.toContain("off");
  });

  it("uses the documented Kimi default to leave room for input", () => {
    expect(preset("kimi-k3").max_tokens).toBe(1048576);
    expect(presetDefaults(preset("kimi-k3")).max_tokens).toBe(131072);
  });

  it("always offers every supported configuration level", () => {
    expect(presetThinkingOptions().map((option) => option.value)).toEqual(
      thinkingLevels,
    );
    expect(presetThinkingOptions()[0].label).toBe("off（关闭思考 / none）");
    expect(new Set(modelPresets.map((item) => item.id)).size).toBe(
      modelPresets.length,
    );
    for (const item of modelPresets) {
      expect(item.thinking).toContain(item.defaultThinking);
      expect(presetDefaults(item).max_tokens).toBeLessThanOrEqual(
        item.context_window,
      );
    }
  });
});

import type { ModelInput } from "./model-settings-api";

export const MODEL_PRESETS_CHECKED_AT = "2026-10-14";
export const thinkingLevels = [
  "off",
  "minimal",
  "low",
  "medium",
  "high",
  "xhigh",
  "max",
];

export type ModelPreset = {
  id: string;
  provider: string;
  api: string;
  context_window: number;
  max_tokens: number;
  defaultOutput?: number;
  thinking: string[];
  defaultThinking: string;
  source: string;
  note?: string;
};

// Limits come from the linked provider docs. `off` is the existing Dispatcher
// value for disabling thinking; providers may call it `none` or use a toggle.
export const modelPresets: ModelPreset[] = [
  ...["glm-5.3", "glm-5.2", "glm-5.1", "glm-5", "glm-4.7"].map(
    (id): ModelPreset => ({
      id,
      provider: "智谱 GLM",
      api: "openai-completions",
      context_window: ["glm-5.3", "glm-5.2"].includes(id) ? 1000000 : 200000,
      max_tokens: 131072,
      thinking:
        id === "glm-5.3"
          ? ["low", "high", "max"]
          : id === "glm-5.2"
            ? ["off", "high", "max"]
            : ["off", "high"],
      defaultThinking: ["glm-5.3", "glm-5.2"].includes(id) ? "max" : "high",
      source: `https://docs.z.ai/guides/llm/${id}`,
      note:
        id === "glm-5.2"
          ? "low / medium 实际映射为 high，xhigh 映射为 max。"
          : !["glm-5.3", "glm-5.2"].includes(id)
            ? "仅支持思考开关；high 表示开启思考，不代表独立 effort 档位。"
            : undefined,
    }),
  ),
  ...[
    "gpt-6-astra",
    "gpt-6.1-sol",
    "gpt-6-luna",
    "gpt-5.5",
    "gpt-5.4",
    "gpt-5.2",
    "gpt-5.1",
    "gpt-5",
  ].map((id): ModelPreset => ({
    id,
    provider: "OpenAI",
    api: "openai-responses",
    context_window: ["gpt-5.2", "gpt-5.1", "gpt-5"].includes(id)
      ? 400000
      : 1050000,
    max_tokens: 128000,
    thinking:
      id === "gpt-5"
        ? ["minimal", "low", "medium", "high"]
        : id === "gpt-5.1"
          ? ["off", "low", "medium", "high"]
          : ["gpt-6-astra", "gpt-6.1-sol"].includes(id)
            ? ["low", "medium", "high", "xhigh", "max"]
            : id === "gpt-6-luna"
              ? ["off", "low", "medium", "high", "xhigh", "max"]
              : ["off", "low", "medium", "high", "xhigh"],
    defaultThinking: ["gpt-5.4", "gpt-5.2", "gpt-5.1"].includes(id)
      ? "off"
      : "medium",
    source: `https://developers.openai.com/api/docs/models/${id}`,
  })),
  ...["deepseek-flash", "deepseek-v4-pro"].map((id): ModelPreset => ({
    id,
    provider: "DeepSeek",
    api: "openai-completions",
    context_window: 1000000,
    max_tokens: 393216,
    thinking: ["off", "low", "high", "max"],
    defaultThinking: "high",
    source: "https://api-docs.deepseek.com/quick_start/pricing/",
    note: "当前官方版本：V4.1-Flash / V4-Pro-0813；旧网关快照的上限可能不同。",
  })),
  {
    id: "kimi-k3",
    provider: "Kimi",
    api: "openai-completions",
    context_window: 1048576,
    max_tokens: 1048576,
    defaultOutput: 131072,
    thinking: ["low", "high", "max"],
    defaultThinking: "max",
    source: "https://platform.kimi.ai/docs/api/chat",
    note: "输出默认 131072，上限 1048576；输入与输出共用上下文，按官方默认值填入输出。",
  },
  ...["gemini-3.1-pro-preview", "gemini-3-flash-preview"].map(
    (id): ModelPreset => ({
      id,
      provider: "Google Gemini",
      api: "openai-completions",
      context_window: 1048576,
      max_tokens: 65536,
      thinking:
        id === "gemini-3-flash-preview"
          ? ["minimal", "low", "medium", "high"]
          : ["low", "medium", "high"],
      defaultThinking: "high",
      source: "https://ai.google.dev/gemini-api/docs/gemini-3",
      note: "使用 OpenAI 兼容接口；这里填写输入窗口上限，输出另有独立上限。",
    }),
  ),
  ...["qwen3.8-max", "qwen3.5-plus"].map((id): ModelPreset => ({
    id,
    provider: "阿里 Qwen",
    api: "openai-completions",
    context_window: 1000000,
    max_tokens: id === "qwen3.8-max" ? 131072 : 65536,
    thinking: ["off", "high"],
    defaultThinking: "high",
    source: `https://help.aliyun.com/zh/model-studio/${id.replaceAll(".", "-")}`,
    note: "使用 enable_thinking 开关；high 表示开启思考，不代表独立 effort 档位。",
  })),
];

export function presetDefaults(
  preset: ModelPreset,
): Pick<ModelInput, "api" | "context_window" | "max_tokens" | "thinking"> {
  return {
    api: preset.api,
    context_window: preset.context_window / 1000,
    max_tokens: preset.defaultOutput ?? preset.max_tokens,
    thinking: preset.defaultThinking,
  };
}

export function presetThinkingOptions() {
  return thinkingLevels.map((value) => ({
    value,
    label: value === "off" ? "off（关闭思考 / none）" : value,
  }));
}

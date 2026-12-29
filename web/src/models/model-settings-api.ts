import { AdminError, adminFetch } from "../lib/api";

export type KeyInput = {
  key_id: string;
  display_name: string;
  base_url: string;
  concurrency_limit: number;
  enabled: boolean;
  api_key?: string;
};
export type KeyRow = Omit<KeyInput, "api_key"> & {
  in_use: number;
  credential_version: number;
};
export type ModelInput = {
  model_id: string;
  display_name: string;
  api: string;
  context_window: number;
  max_tokens: number;
  thinking: string;
  enabled: boolean;
};
export type ModelRow = ModelInput & { model_revision: number };
export type BindingInput = {
  key_id: string;
  model_id: string;
  upstream_model: string;
  enabled: boolean;
};
export type BindingRow = BindingInput & { binding_revision: number };
export type BindingFault = {
  key_id: string;
  model_id: string;
  binding_revision: number;
  credential_version: number;
  state_revision: number;
  state: "quota_exhausted" | "available";
  fault: {
    message: string;
    http_status: number | null;
    retry_after: string | null;
  };
  updated_at: string;
  cleared_at: string | null;
};
export type Registry = {
  version: number;
  keys: KeyRow[];
  models: ModelRow[];
  bindings: BindingRow[];
};
export type Change = {
  expected_version: number;
  delete_keys?: string[];
  delete_models?: string[];
  delete_bindings?: { key_id: string; model_id: string }[];
  keys?: KeyInput[];
  models?: ModelInput[];
  bindings?: BindingInput[];
};
export type ScenarioAdmission = {
  max_active_runs: number | "auto";
  max_running_projects: number;
  project_run_limit: number;
};
export type AgentBudget = {
  max_seconds: number | null;
  max_turns: number | null;
};
export type ScenarioBudgets = Partial<
  Record<"explore" | "reason" | "conclude", AgentBudget>
> & { project_timeout_seconds?: number | null };
export type AgentRuntimeSettings = {
  enabled: boolean;
  scenarios: Record<"dast", ScenarioBudgets>;
  debounce_seconds: number;
  min_reason_interval_seconds: number;
};
const STAGE_BUDGET_KEYS = ["explore", "reason", "conclude"] as const;
export function defaultAgentRuntime(): AgentRuntimeSettings {
  const stages = (): ScenarioBudgets => ({
    explore: { max_seconds: 1200, max_turns: 100 },
    reason: { max_seconds: 180, max_turns: 20 },
    conclude: { max_seconds: 90, max_turns: 5 },
    project_timeout_seconds: null,
  });
  return {
    enabled: false,
    scenarios: {
      dast: stages(),
    },
    debounce_seconds: 2,
    min_reason_interval_seconds: 15,
  };
}
export function normalizeAgentRuntime(
  value: AgentRuntimeSettings,
): AgentRuntimeSettings {
  const defaults = defaultAgentRuntime();
  const rawDast = value?.scenarios?.dast;
  const dast: ScenarioBudgets = {};
  for (const key of STAGE_BUDGET_KEYS) {
    const source = rawDast?.[key] ?? defaults.scenarios.dast[key];
    dast[key] = {
      max_seconds: source?.max_seconds ?? null,
      max_turns: source?.max_turns ?? null,
    };
  }
  dast.project_timeout_seconds = rawDast?.project_timeout_seconds ?? null;
  return {
    enabled: Boolean(value?.enabled),
    scenarios: { dast },
    debounce_seconds: value?.debounce_seconds ?? defaults.debounce_seconds,
    min_reason_interval_seconds:
      value?.min_reason_interval_seconds ??
      defaults.min_reason_interval_seconds,
  };
}
export type ScenarioName = string & {};
export type ScenarioMeta = { stages: string[] };
export type Settings = {
  version: number;
  stage_routes: Record<string, Record<string, string[]>>;
  admission: {
    max_active_runs: number | "auto";
    max_running_projects: number;
    scenarios?: Partial<Record<ScenarioName, ScenarioAdmission>>;
  };
  validated_dispatcher_version: number | null;
  agent_runtime?: AgentRuntimeSettings;
  /** 场景清单与可配置阶段来自后端 SCENARIO_STAGES，前端不再硬编码。 */
  scenarios?: Record<ScenarioName, ScenarioMeta>;
};
export type Status = {
  version: number;
  loaded_version: number;
  ready: boolean;
  admission_paused: boolean;
  reason: string | null;
};

const STATUS_TEXT: Record<number, string> = {
  401: "请输入管理员令牌",
  403: "管理员权限校验失败",
  409: "配置已变化或资源尚未排空，请刷新后重试",
  422: "配置不合法，请检查字段、模型关联及网关地址",
  503: "管理服务尚未配置或暂不可用",
};

const ERROR_TEXT: Record<string, string> = {
  key_must_be_disabled: "请先禁用 Key 再删除",
  key_must_be_drained: "该 Key 仍有任务占用，请等待占用释放后再删除",
  key_not_found: "Key 已不存在，请刷新配置",
  model_must_be_disabled: "请先禁用模型再删除",
  model_must_be_drained: "该模型仍有任务占用，请等待占用释放后再删除",
  model_not_found: "模型已不存在，请刷新配置",
  binding_must_be_disabled: "请先禁用绑定再删除",
  binding_must_be_drained: "该绑定仍有任务占用，请等待占用释放后再删除",
  binding_not_found: "绑定已不存在，请刷新配置",
  config_version_conflict: "配置已被其他页面修改，请刷新后重试",
  binding_fault_version_conflict: "额度故障状态已变化，请刷新后重试",
  binding_fault_not_found: "额度故障记录已不存在，请刷新后重试",
  dispatcher_budget_capability_required:
    "当前无同时支持阶段预算与实时工具的 Worker，无法启用阶段预算",
  dispatcher_budget_capability_unavailable:
    "无法获取 Dispatcher 能力信息，请稍后重试",
  model_directory_unavailable: "模型目录暂不可用，请检查 Dispatcher 服务状态",
};

export { AdminError };

// Sensitive submissions do not use React Query/mutation caches or persisted state.
export function adminRequest<T>(
  path: string,
  token: string,
  body?: unknown,
): Promise<T> {
  return adminFetch<T>(path, token, {
    method: body === undefined ? "GET" : "POST",
    body,
    statusText: STATUS_TEXT,
    errorText: ERROR_TEXT,
    fallback: () => "管理请求失败，请检查服务状态",
  });
}

// getRandomValues also works on HTTP origins, unlike randomUUID.
export function newResourceId(kind: "key" | "model"): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return `${kind}_${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

export function keyInput(key: KeyRow): KeyInput {
  const { key_id, display_name, base_url, concurrency_limit, enabled } = key;
  return { key_id, display_name, base_url, concurrency_limit, enabled };
}
export function modelInput(model: ModelRow): ModelInput {
  const {
    model_id,
    display_name,
    api,
    context_window,
    max_tokens,
    thinking,
    enabled,
  } = model;
  return {
    model_id,
    display_name,
    api,
    context_window,
    max_tokens,
    thinking,
    enabled,
  };
}
export function bindingInput(binding: BindingRow): BindingInput {
  const { key_id, model_id, upstream_model, enabled } = binding;
  return { key_id, model_id, upstream_model, enabled };
}
export function clearSecrets(change: Change) {
  for (const key of change.keys || []) delete key.api_key;
}

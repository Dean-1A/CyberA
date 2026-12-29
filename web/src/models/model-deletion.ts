import {
  adminRequest,
  normalizeAgentRuntime,
  type ModelRow,
  type Registry,
  type Settings,
} from "./model-settings-api";

export function modelReferences(
  routes: Settings["stage_routes"],
  modelId: string,
) {
  return Object.entries(routes).flatMap(([scenario, stages]) =>
    Object.entries(stages)
      .filter(([, pool]) => pool.includes(modelId))
      .map(([stage]) => `${scenario}/${stage}`),
  );
}

/** Models bound to this Key and to no other Key: deleting the Key leaves them unroutable. */
export function modelsOnlyOn(registry: Registry, keyId: string) {
  const bound = registry.bindings.filter((b) => b.key_id === keyId);
  return bound
    .map((b) => b.model_id)
    .filter(
      (modelId) =>
        !registry.bindings.some(
          (b) => b.model_id === modelId && b.key_id !== keyId,
        ),
    );
}

export function withoutModel(
  routes: Settings["stage_routes"],
  modelId: string,
): Settings["stage_routes"] {
  return Object.fromEntries(
    Object.entries(routes).map(([scenario, stages]) => [
      scenario,
      Object.fromEntries(
        Object.entries(stages).map(([stage, pool]) => [
          stage,
          pool.filter((id) => id !== modelId),
        ]),
      ),
    ]),
  );
}

export function stageModelOptions(
  models: ModelRow[],
  allowed: string[],
  referenced: string[],
  cleanupOnly = false,
) {
  const selectable = new Set(
    models
      .filter((model) => model.enabled && allowed.includes(model.model_id))
      .map((model) => model.model_id),
  );
  const byId = new Map(models.map((model) => [model.model_id, model]));
  return [...new Set([...(cleanupOnly ? [] : selectable), ...referenced])].map(
    (id) => {
      const model = byId.get(id);
      const unavailable = !selectable.has(id);
      const suffix = unavailable
        ? model?.enabled === false
          ? "（已禁用）"
          : "（不可用）"
        : cleanupOnly
          ? "（仅供清理）"
          : "";
      return {
        value: id,
        label: `${model?.display_name || id}${suffix}`,
        disabled: cleanupOnly || unavailable,
      };
    },
  );
}

/** Two version-checked writes, not a distributed transaction. Never hide partial success. */
export async function deleteConfiguredModel(
  token: string,
  settings: Settings,
  registryVersion: number,
  modelId: string,
) {
  const references = modelReferences(settings.stage_routes, modelId);
  if (references.length) {
    await adminRequest("/model-settings/apply", token, {
      expected_version: settings.version,
      stage_routes: withoutModel(settings.stage_routes, modelId),
      admission: settings.admission,
      ...(settings.agent_runtime
        ? { agent_runtime: normalizeAgentRuntime(settings.agent_runtime) }
        : {}),
    });
  }
  try {
    await adminRequest("/llm/apply", token, {
      expected_version: registryVersion,
      delete_models: [modelId],
    });
  } catch (error) {
    if (references.length)
      throw new Error(
        `阶段引用已解除，但模型尚未删除：${(error as Error).message}。请刷新后重试删除。`,
      );
    throw error;
  }
  return references.length;
}

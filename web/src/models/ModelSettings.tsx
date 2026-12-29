import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Button,
  Form,
  Input,
  Space,
  Tabs,
  Tag,
} from "antd";
import { PageHeading } from "../shared/PageHeading";
import {
  adminRequest,
  defaultAgentRuntime,
  normalizeAgentRuntime,
  clearSecrets,
  type BindingFault,
  type BindingRow,
  type Change,
  type KeyRow,
  type Registry,
  type Settings,
  type Status,
} from "./model-settings-api";
import { deleteConfiguredModel } from "./model-deletion";
import "./model-settings.css";
import ResourceEditor, { type Editor } from "./ResourceEditor";
import { KeyTable, LeasesModal, type Lease } from "./KeyTable";
import { ModelTable } from "./ModelTable";
import { BindingTable } from "./BindingTable";
import { StageSettingsForm } from "./StageSettingsForm";

export default function ModelSettings() {
  const [token, setToken] = useState("");
  const [loginToken, setLoginToken] = useState("");
  const [registry, setRegistry] = useState<Registry>();
  const [settings, setSettings] = useState<Settings>();
  const [status, setStatus] = useState<Status>();
  const [bindingFaults, setBindingFaults] = useState<BindingFault[]>();
  const [allowedModels, setAllowedModels] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [editor, setEditor] = useState<Editor>();
  const [leases, setLeases] = useState<{ name: string; rows: Lease[] }>();
  const [stageForm] = Form.useForm();
  const generation = useRef(0);
  const logout = () => {
    generation.current++;
    setEditor(undefined);
    setLeases(undefined);
    stageForm.resetFields();
    setBusy(false);
    setToken("");
    setLoginToken("");
    setRegistry(undefined);
    setSettings(undefined);
    setStatus(undefined);
    setBindingFaults(undefined);
    setAllowedModels([]);
    setNotice("");
  };
  const load = async (auth: string, resetSettings = true) => {
    const current = ++generation.current;
    setBusy(true);
    setError("");
    try {
      const [config, info, directory, saved, faults] = await Promise.all([
        adminRequest<Registry>("/llm/config", auth),
        adminRequest<Status>("/llm/status", auth),
        adminRequest<{ models: { llm_model_id: string }[] }>("/models", auth),
        resetSettings
          ? adminRequest<Settings>("/model-settings", auth)
          : Promise.resolve(undefined),
        adminRequest<{ bindings: BindingFault[] }>(
          "/llm/binding-faults",
          auth,
        ).catch(() => undefined),
      ]);
      if (current !== generation.current) return;
      setRegistry(config);
      setStatus(info);
      setBindingFaults(faults?.bindings);
      setAllowedModels([
        ...new Set(directory.models.map((m) => m.llm_model_id)),
      ]);
      if (saved) {
        const defaults = {
          max_active_runs: "auto" as const,
          max_running_projects: 5,
        };
        const normalized = {
          ...saved,
          agent_runtime: normalizeAgentRuntime(saved.agent_runtime ?? defaultAgentRuntime()),
          admission: {
            ...saved.admission,
            scenarios: {
              dast: { ...defaults, project_run_limit: 2 },
              ...saved.admission.scenarios,
            },
          },
        };
        setSettings(normalized);
        stageForm.resetFields();
        stageForm.setFieldsValue(normalized);
      }
    } catch (cause) {
      if (current === generation.current) setError((cause as Error).message);
    } finally {
      if (current === generation.current) setBusy(false);
    }
  };
  useEffect(() => {
    if (token) void load(token);
    return () => {
      generation.current++;
    };
  }, [token]);

  const bindingFault = (binding: BindingRow) =>
    bindingFaults?.find(
      (fault) =>
        fault.key_id === binding.key_id &&
        fault.model_id === binding.model_id &&
        fault.binding_revision === binding.binding_revision &&
        fault.credential_version ===
          registry?.keys.find((key) => key.key_id === binding.key_id)
            ?.credential_version,
    );

  const clearBindingFault = async (fault: BindingFault) => {
    const current = generation.current;
    setBusy(true);
    setError("");
    try {
      await adminRequest("/llm/binding-faults/clear", token, {
        key_id: fault.key_id,
        model_id: fault.model_id,
        expected_revision: fault.state_revision,
      });
      if (current !== generation.current) return;
      setNotice("已清除故障标记");
      await load(token, false);
    } catch (cause) {
      if (current === generation.current) setError((cause as Error).message);
    } finally {
      if (current === generation.current) setBusy(false);
    }
  };

  const applyResource = async (payload: Change): Promise<boolean> => {
    const current = generation.current;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await adminRequest("/llm/apply", token, payload);
      if (current !== generation.current) return false;
      setEditor(undefined);
      await load(token, false);
      setNotice(
        payload.delete_keys?.length
          ? "Key 及其绑定已删除"
          : payload.delete_models?.length
          ? "模型及其绑定已删除"
          : payload.delete_bindings?.length
            ? "绑定已删除"
            : "配置已保存并生效",
      );
      return true;
    } catch (cause) {
      if (current === generation.current) setError((cause as Error).message);
      return false;
    } finally {
      clearSecrets(payload);
      if (current === generation.current) setBusy(false);
    }
  };
  const deleteModel = async (modelId: string) => {
    if (!settings || !registry) return;
    const current = generation.current;
    setBusy(true);
    setError("");
    setNotice("");
    let message: string;
    let failed = false;
    try {
      const count = await deleteConfiguredModel(
        token,
        settings,
        registry.version,
        modelId,
      );
      message = count
        ? `已解除 ${count} 处阶段引用，模型及其绑定已删除`
        : "模型及其绑定已删除";
    } catch (cause) {
      failed = true;
      message = (cause as Error).message;
    }
    if (current !== generation.current) return;
    // Reload both registries, including when only the reference cleanup succeeded.
    await load(token);
    if (generation.current !== current + 1) return;
    if (failed) setError(message);
    else setNotice(message);
  };
  const saveSettings = async (
    values: Pick<Settings, "stage_routes" | "admission" | "agent_runtime">,
  ) => {
    if (!settings) return;
    const current = generation.current;
    const routes: Settings["stage_routes"] = { ...settings.stage_routes };
    for (const [name, stages] of Object.entries(values.stage_routes || {})) {
      routes[name] = Object.fromEntries(
        Object.entries(stages).filter(([, models]) => models?.length > 0),
      );
    }
    const admission = {
      ...settings.admission,
      ...values.admission,
      scenarios: {
        ...settings.admission.scenarios,
        ...values.admission.scenarios,
      },
    };
    for (const limits of [
      admission,
      ...Object.values(admission.scenarios).filter(
        (limits): limits is NonNullable<typeof limits> => !!limits,
      ),
    ]) {
      const rawLimit = String(limits.max_active_runs).trim();
      if (!/^(auto|\d+)$/.test(rawLimit)) {
        setError("执行上限请填写 auto 或非负整数");
        return;
      }
      limits.max_active_runs = rawLimit === "auto" ? "auto" : Number(rawLimit);
    }
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await adminRequest("/model-settings/apply", token, {
        expected_version: settings.version,
        stage_routes: routes,
        admission,
        agent_runtime: normalizeAgentRuntime(
          values.agent_runtime ??
            settings.agent_runtime ??
            defaultAgentRuntime(),
        ),
      });
      if (current !== generation.current) return;
      await load(token);
      setNotice("配置已保存并生效");
    } catch (cause) {
      if (current === generation.current) setError((cause as Error).message);
    } finally {
      if (current === generation.current) setBusy(false);
    }
  };
  const showLeases = async (key: KeyRow) => {
    const current = generation.current;
    setBusy(true);
    try {
      const result = await adminRequest<{ leases: Lease[] }>(
        `/llm/leases?key_id=${encodeURIComponent(key.key_id)}&limit=100`,
        token,
      );
      if (current === generation.current)
        setLeases({ name: key.display_name, rows: result.leases });
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const edit = (
    kind: Editor["kind"],
    initial: Record<string, unknown>,
    fresh = false,
  ) => {
    const values = { ...initial };
    if (kind === "models" && values.context_window)
      values.context_window = Number(values.context_window) / 1000;
    setError("");
    setEditor({
      kind,
      initial: values,
      fresh,
      version: registry?.version ?? 0,
    });
  };
  const modelName = (id: string) =>
    registry?.models.find((m) => m.model_id === id)?.display_name || id;
  const keyName = (id: string) =>
    registry?.keys.find((k) => k.key_id === id)?.display_name || id;
  const state = (row: { enabled: boolean }) => (
    <Tag color={row.enabled ? "green" : undefined}>
      {row.enabled ? "启用" : "禁用"}
    </Tag>
  );

  return (
    <>
      <main className="project-list-surface model-settings">
        <PageHeading
          title="模型与额度"
          actions={
            token && (
              <>
                <Button
                  aria-label="刷新配置"
                  aria-busy={busy}
                  loading={busy}
                  onClick={() => void load(token)}
                >
                  刷新
                </Button>
                <Button onClick={logout}>退出</Button>
              </>
            )
          }
        />
        {error && <Alert type="error" showIcon message={error} />}
        {!token ? (
          <Form
            className="model-settings-login"
            layout="vertical"
            onFinish={() => {
              setToken(loginToken);
              setLoginToken("");
            }}
          >
            <Form.Item label="管理员令牌" htmlFor="model-admin-token" required>
              <Input.Password
                id="model-admin-token"
                value={loginToken}
                onChange={(e) => setLoginToken(e.target.value)}
                autoComplete="off"
                placeholder="Admin Token"
              />
            </Form.Item>
            <Button type="primary" htmlType="submit" disabled={!loginToken}>
              进入配置
            </Button>
          </Form>
        ) : (
          <>
            {notice && <Alert type="success" showIcon message={notice} />}
            {registry && (
              <>
                <Space className="model-settings-status" wrap>
                  <Tag>rev {registry.version}</Tag>
                  <Tag color={status?.ready ? "green" : "orange"}>
                    {status?.admission_paused
                      ? "待重载"
                      : status?.ready
                        ? "已就绪"
                        : "无可用模型"}
                  </Tag>
                  <span className="mono">
                    并发{" "}
                    {registry.keys.reduce((sum, k) => sum + k.in_use, 0)} /{" "}
                    {registry.keys
                      .filter((k) => k.enabled)
                      .reduce((sum, k) => sum + k.concurrency_limit, 0)}
                  </span>
                </Space>
                <Tabs
                  items={[
                    {
                      key: "keys",
                      label: "API Key",
                      children: (
                        <KeyTable
                          registry={registry}
                          busy={busy}
                          edit={edit}
                          applyResource={applyResource}
                          showLeases={showLeases}
                          modelName={modelName}
                          state={state}
                        />
                      ),
                    },
                    {
                      key: "models",
                      label: "模型与绑定",
                      children: (
                        <>
                          <ModelTable
                            registry={registry}
                            settings={settings}
                            busy={busy}
                            edit={edit}
                            applyResource={applyResource}
                            deleteModel={deleteModel}
                            bindingFault={bindingFault}
                            keyName={keyName}
                            state={state}
                          />
                          <BindingTable
                            registry={registry}
                            bindingFaults={bindingFaults}
                            busy={busy}
                            edit={edit}
                            applyResource={applyResource}
                            clearBindingFault={clearBindingFault}
                            bindingFault={bindingFault}
                            modelName={modelName}
                            keyName={keyName}
                            state={state}
                          />
                        </>
                      ),
                    },
                    {
                      key: "stages",
                      label: "阶段与并发",
                      children: (
                        <StageSettingsForm
                          stageForm={stageForm}
                          settings={settings}
                          registry={registry}
                          allowedModels={allowedModels}
                          busy={busy}
                          saveSettings={saveSettings}
                        />
                      ),
                    },
                  ]}
                />
              </>
            )}
          </>
        )}
        {editor && registry && (
          <ResourceEditor
            key={JSON.stringify([editor.kind, editor.initial])}
            editor={editor}
            registry={registry}
            busy={busy}
            error={error}
            cancel={() => setEditor(undefined)}
            submit={applyResource}
          />
        )}
        <LeasesModal
          leases={leases}
          onClose={() => setLeases(undefined)}
          modelName={modelName}
        />
      </main>
    </>
  );
}

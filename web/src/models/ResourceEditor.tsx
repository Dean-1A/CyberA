import { useState } from "react";
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Switch,
} from "antd";
import type {
  BindingInput,
  Change,
  KeyInput,
  ModelInput,
  Registry,
} from "./model-settings-api";
import {
  modelPresets,
  presetDefaults,
  presetThinkingOptions,
} from "./model-presets";

export type Editor = {
  kind: "keys" | "models" | "bindings";
  fresh: boolean;
  version: number;
  initial: Record<string, unknown>;
};
const apiOptions = [
  "openai-responses",
  "openai-completions",
  "anthropic-messages",
].map((value) => ({
  value,
  label: value,
}));
export const required = [{ required: true, message: "请填写此项" }];
const labels = { keys: "API Key", models: "模型", bindings: "Key–模型绑定" };
export default function ResourceEditor({
  editor,
  registry,
  busy,
  error,
  cancel,
  submit,
}: {
  editor: Editor;
  registry: Registry;
  busy: boolean;
  error?: string;
  cancel: () => void;
  submit: (change: Change) => Promise<boolean>;
}) {
  const [form] = Form.useForm();
  const [presetId, setPresetId] = useState<string>();
  const preset = modelPresets.find((item) => item.id === presetId);
  const applyPreset = (id?: string) => {
    setPresetId(id);
    const selected = modelPresets.find((item) => item.id === id);
    if (!selected) return;
    form.setFieldsValue({
      ...presetDefaults(selected),
      ...(!editor.fresh ? { api: editor.initial.api } : {}),
    });
  };
  return (
    <Modal
      title={`${editor.fresh ? "新增" : "编辑"}${labels[editor.kind]}`}
      open
      onCancel={() => {
        form.resetFields();
        cancel();
      }}
      footer={null}
      destroyOnHidden
    >
      {error && (
        <Alert
          type="error"
          showIcon
          message={error}
          style={{ marginBottom: 16 }}
        />
      )}
      <Form
        form={form}
        layout="vertical"
        preserve={false}
        initialValues={editor.initial}
        onFinish={async (values) => {
          const payload: Change = { expected_version: editor.version };
          if (editor.kind === "keys") {
            const input = {
              ...values,
              key_id: editor.initial.key_id,
            } as KeyInput;
            if (!input.api_key) delete input.api_key;
            payload.keys = [input];
          } else if (editor.kind === "models")
            payload.models = [
              {
                ...values,
                model_id: editor.initial.model_id,
                context_window: Math.round(
                  Number(values.context_window) * 1000,
                ),
              } as ModelInput,
            ];
          else {
            const model = registry.models.find(
              (m) => m.model_id === values.model_id,
            );
            payload.bindings = [
              {
                ...values,
                upstream_model:
                  values.upstream_model || model?.display_name || "",
              } as BindingInput,
            ];
          }
          const ok = await submit(payload);
          if (ok) {
            form.resetFields();
            cancel();
          } else if (editor.kind === "keys") {
            form.setFieldValue("api_key", undefined);
          }
        }}
      >
        {editor.kind === "keys" && (
          <>
            <Form.Item name="display_name" label="Key 名称" rules={required}>
              <Input maxLength={200} />
            </Form.Item>
            <Form.Item name="base_url" label="Base URL" rules={required}>
              <Input
                placeholder="https://your-gateway.example.com/v1"
                maxLength={2048}
              />
            </Form.Item>
            <Form.Item
              name="api_key"
              label={editor.fresh ? "API Key" : "替换 API Key（留空保留）"}
              rules={editor.fresh ? required : []}
            >
              <Input.Password autoComplete="new-password" maxLength={4096} />
            </Form.Item>
            <Form.Item
              name="concurrency_limit"
              label="共享并发上限"
              rules={required}
            >
              <InputNumber min={1} max={100000} precision={0} />
            </Form.Item>
          </>
        )}
        {editor.kind === "models" && (
          <>
            <Form.Item label="模型预设">
              <Select
                aria-label="模型预设"
                virtual={false}
                showSearch
                optionFilterProp="label"
                value={presetId || "custom"}
                options={[
                  { value: "custom", label: "自定义" },
                  ...modelPresets.map((item) => ({
                    value: item.id,
                    label: `${item.provider} · ${item.id}`,
                    disabled: !editor.fresh && item.api !== editor.initial.api,
                  })),
                ]}
                onChange={(id) => applyPreset(id === "custom" ? undefined : id)}
              />
            </Form.Item>
            {preset && (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 16 }}
                message={`${preset.context_window / 1000}K · max ${preset.max_tokens}`}
                action={
                  !editor.fresh ? (
                    <Button
                      type="link"
                      size="small"
                      onClick={() => applyPreset(preset.id)}
                    >
                      应用默认值
                    </Button>
                  ) : undefined
                }
              />
            )}
            <Form.Item name="display_name" label="模型名称" rules={required}>
              <Input maxLength={200} />
            </Form.Item>
            <Form.Item name="api" label="请求协议" rules={required}>
              <Select options={apiOptions} disabled={!editor.fresh} />
            </Form.Item>
            <div className="model-settings-fields">
              <Form.Item
                name="context_window"
                label="上下文窗口"
                rules={required}
              >
                <InputNumber
                  min={0.001}
                  max={4294967.295}
                  precision={3}
                  addonAfter="K"
                />
              </Form.Item>
              <Form.Item
                name="max_tokens"
                label="最大输出 Token"
                rules={required}
              >
                <InputNumber min={1} max={4294967295} precision={0} />
              </Form.Item>
            </div>
            <Form.Item
              name="thinking"
              label="推理档位"
              rules={required}
            >
              <Select virtual={false} options={presetThinkingOptions()} />
            </Form.Item>
          </>
        )}
        {editor.kind === "bindings" && (
          <>
            <Form.Item name="key_id" label="选择 Key" rules={required}>
              <Select
                disabled={!editor.fresh}
                options={registry.keys.map((k) => ({
                  value: k.key_id,
                  label: k.display_name,
                }))}
              />
            </Form.Item>
            <Form.Item name="model_id" label="选择模型" rules={required}>
              <Select
                disabled={!editor.fresh}
                options={registry.models.map((m) => ({
                  value: m.model_id,
                  label: m.display_name,
                }))}
                onChange={(modelId) => {
                  const model = registry.models.find(
                    (m) => m.model_id === modelId,
                  );
                  if (model)
                    form.setFieldsValue({ upstream_model: model.display_name });
                }}
              />
            </Form.Item>
            <Form.Item name="upstream_model" label="请求模型名">
              <Input maxLength={256} />
            </Form.Item>
          </>
        )}
        <Form.Item
          name="enabled"
          label="允许新任务使用"
          valuePropName="checked"
        >
          <Switch />
        </Form.Item>
        <Space>
          <Button type="primary" htmlType="submit" loading={busy}>
            保存
          </Button>
          <Button
            onClick={() => {
              form.resetFields();
              cancel();
            }}
          >
            取消
          </Button>
        </Space>
      </Form>
    </Modal>
  );
}

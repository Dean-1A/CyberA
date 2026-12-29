import type { ReactNode } from "react";
import { Button, Popconfirm, Space, Table, Tag } from "antd";
import {
  modelInput,
  newResourceId,
  type BindingFault,
  type BindingRow,
  type Change,
  type ModelRow,
  type Registry,
  type Settings,
} from "./model-settings-api";
import { modelReferences } from "./model-deletion";
import type { Editor } from "./ResourceEditor";

/** The model catalog: protocol parameters, bound Keys and model deletion. */
export function ModelTable({
  registry,
  settings,
  busy,
  edit,
  applyResource,
  deleteModel,
  bindingFault,
  keyName,
  state,
}: {
  registry: Registry;
  settings: Settings | undefined;
  busy: boolean;
  edit: (kind: Editor["kind"], initial: Record<string, unknown>, fresh?: boolean) => void;
  applyResource: (payload: Change) => Promise<boolean>;
  deleteModel: (modelId: string) => Promise<void>;
  bindingFault: (binding: BindingRow) => BindingFault | undefined;
  keyName: (id: string) => string;
  state: (row: { enabled: boolean }) => ReactNode;
}) {
  const deletionDescription = (model: ModelRow) => {
    const references = modelReferences(
      settings?.stage_routes || {},
      model.model_id,
    );
    if (!references.length) return undefined;
    return `引用阶段：${references.join("、")}`;
  };
  return (
    <>
      <div className="model-settings-toolbar">
        <h2>模型目录</h2>
        <Button
          type="primary"
          onClick={() =>
            edit(
              "models",
              {
                model_id: newResourceId("model"),
                api: "openai-responses",
                context_window: 200000,
                max_tokens: 32768,
                thinking: "high",
                enabled: true,
              },
              true,
            )
          }
        >
          新增模型
        </Button>
      </div>
      <Table<ModelRow>
        rowKey="model_id"
        dataSource={registry.models}
        scroll={{ x: 800 }}
        columns={[
          {
            title: "模型",
            dataIndex: "display_name",
          },
          {
            title: "协议 / 参数",
            render: (_, m) => (
              <>
                {m.api}
                <div>
                  上下文 {m.context_window / 1000}K · 输出{" "}
                  {m.max_tokens} · {m.thinking}
                </div>
              </>
            ),
          },
          {
            title: "关联 Key",
            render: (_, m) =>
              registry.bindings
                .filter(
                  (b) =>
                    b.model_id === m.model_id && b.enabled,
                )
                .map((b) => (
                  <Tag
                    key={b.key_id}
                    color={
                      bindingFault(b)?.state ===
                      "quota_exhausted"
                        ? "error"
                        : undefined
                    }
                  >
                    {keyName(b.key_id)}
                    {bindingFault(b)?.state ===
                    "quota_exhausted"
                      ? " · 额度耗尽"
                      : ""}
                  </Tag>
                )),
          },
          { title: "状态", render: (_, m) => state(m) },
          {
            title: "操作",
            render: (_, m) => (
              <Space>
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() =>
                    edit("models", modelInput(m))
                  }
                >
                  编辑
                </Button>
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() =>
                    void applyResource({
                      expected_version: registry.version,
                      models: [
                        {
                          ...modelInput(m),
                          enabled: !m.enabled,
                        },
                      ],
                    })
                  }
                >
                  {m.enabled ? "禁用" : "启用"}
                </Button>
                <Popconfirm
                  title={`删除模型「${m.display_name}」？`}
                  description={deletionDescription(m)}
                  okText={
                    modelReferences(
                      settings?.stage_routes || {},
                      m.model_id,
                    ).length
                      ? "解除引用并删除"
                      : "删除"
                  }
                  cancelText="取消"
                  okButtonProps={{ danger: true }}
                  disabled={busy || m.enabled || !settings}
                  onConfirm={() => deleteModel(m.model_id)}
                >
                  <Button
                    size="small"
                    danger
                    disabled={busy || m.enabled}
                    title={
                      m.enabled
                        ? "请先禁用模型再删除"
                        : undefined
                    }
                  >
                    删除
                  </Button>
                </Popconfirm>
              </Space>
            ),
          },
        ]}
      />
    </>
  );
}

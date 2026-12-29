import type { ReactNode } from "react";
import { Button, Modal, Popconfirm, Space, Table, Tag } from "antd";
import {
  keyInput,
  newResourceId,
  type Change,
  type KeyRow,
  type Registry,
} from "./model-settings-api";
import { modelsOnlyOn } from "./model-deletion";
import type { Editor } from "./ResourceEditor";

export type Lease = {
  run_id: string;
  attempt: number;
  model_id: string;
  state: string;
};

/** The API Key tab: shared concurrency per Key and the models bound to it. */
export function KeyTable({
  registry,
  busy,
  edit,
  applyResource,
  showLeases,
  modelName,
  state,
}: {
  registry: Registry;
  busy: boolean;
  edit: (kind: Editor["kind"], initial: Record<string, unknown>, fresh?: boolean) => void;
  applyResource: (payload: Change) => Promise<boolean>;
  showLeases: (key: KeyRow) => Promise<void>;
  modelName: (id: string) => string;
  state: (row: { enabled: boolean }) => ReactNode;
}) {
  const deletionDescription = (k: KeyRow) => {
    const orphaned = modelsOnlyOn(registry, k.key_id).map(modelName);
    return orphaned.length ? `受影响模型：${orphaned.join("、")}` : undefined;
  };
  return (
    <>
      <div className="model-settings-toolbar">
        <h2>API Key</h2>
        <Button
          type="primary"
          onClick={() =>
            edit(
              "keys",
              {
                key_id: newResourceId("key"),
                enabled: true,
                concurrency_limit: 2,
              },
              true,
            )
          }
        >
          新增 Key
        </Button>
      </div>
      <Table<KeyRow>
        rowKey="key_id"
        dataSource={registry.keys}
        scroll={{ x: 900 }}
        columns={[
          {
            title: "名称",
            dataIndex: "display_name",
          },
          {
            title: "网关",
            dataIndex: "base_url",
            ellipsis: true,
          },
          {
            title: "支持模型",
            render: (_, k) =>
              registry.bindings
                .filter(
                  (b) => b.key_id === k.key_id && b.enabled,
                )
                .map((b) => (
                  <Tag key={b.model_id}>
                    {modelName(b.model_id)}
                  </Tag>
                )),
          },
          {
            title: "占用 / 共享上限",
            render: (_, k) => (
              <Button
                type="link"
                onClick={() => void showLeases(k)}
              >
                {k.in_use} / {k.concurrency_limit}
              </Button>
            ),
          },
          { title: "状态", render: (_, k) => state(k) },
          {
            title: "操作",
            render: (_, k) => (
              <Space>
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() => edit("keys", keyInput(k))}
                >
                  编辑
                </Button>
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() =>
                    void applyResource({
                      expected_version: registry.version,
                      keys: [
                        {
                          ...keyInput(k),
                          enabled: !k.enabled,
                        },
                      ],
                    })
                  }
                >
                  {k.enabled ? "禁用" : "启用"}
                </Button>
                <Popconfirm
                  title={`删除 Key「${k.display_name}」？`}
                  description={deletionDescription(k)}
                  okText="删除"
                  cancelText="取消"
                  okButtonProps={{ danger: true }}
                  disabled={busy || k.enabled}
                  onConfirm={() =>
                    applyResource({
                      expected_version: registry.version,
                      delete_keys: [k.key_id],
                    })
                  }
                >
                  <Button
                    size="small"
                    danger
                    disabled={busy || k.enabled}
                    title={k.enabled ? "请先禁用 Key 再删除" : undefined}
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

/** Runs currently holding a Key's shared concurrency. */
export function LeasesModal({
  leases,
  onClose,
  modelName,
}: {
  leases: { name: string; rows: Lease[] } | undefined;
  onClose: () => void;
  modelName: (id: string) => string;
}) {
  return (
    <Modal
      title={`Key 使用详情：${leases?.name || ""}`}
      open={!!leases}
      onCancel={onClose}
      footer={null}
      width={800}
    >
      <Table<Lease>
        rowKey={(r) => `${r.run_id}:${r.attempt}`}
        dataSource={leases?.rows}
        columns={[
          { title: "Run", dataIndex: "run_id" },
          { title: "尝试", dataIndex: "attempt" },
          { title: "模型", render: (_, r) => modelName(r.model_id) },
          { title: "状态", dataIndex: "state" },
        ]}
      />
    </Modal>
  );
}

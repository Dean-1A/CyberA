import type { ReactNode } from "react";
import { Alert, Button, Popconfirm, Space, Table, Tag, Typography } from "antd";
import {
  bindingInput,
  type BindingFault,
  type BindingRow,
  type Change,
  type Registry,
} from "./model-settings-api";
import type { Editor } from "./ResourceEditor";

/** Key–model bindings with their provider quota fault state. */
export function BindingTable({
  registry,
  bindingFaults,
  busy,
  edit,
  applyResource,
  clearBindingFault,
  bindingFault,
  modelName,
  keyName,
  state,
}: {
  registry: Registry;
  bindingFaults: BindingFault[] | undefined;
  busy: boolean;
  edit: (kind: Editor["kind"], initial: Record<string, unknown>, fresh?: boolean) => void;
  applyResource: (payload: Change) => Promise<boolean>;
  clearBindingFault: (fault: BindingFault) => Promise<void>;
  bindingFault: (binding: BindingRow) => BindingFault | undefined;
  modelName: (id: string) => string;
  keyName: (id: string) => string;
  state: (row: { enabled: boolean }) => ReactNode;
}) {
  return (
    <>
      <div className="model-settings-toolbar">
        <h2>Key–模型绑定</h2>
        <Button
          disabled={
            !registry.keys.length || !registry.models.length
          }
          onClick={() =>
            edit("bindings", { enabled: true }, true)
          }
        >
          新增绑定
        </Button>
      </div>
      {bindingFaults === undefined && (
        <Alert
          type="warning"
          showIcon
          message="故障状态读取失败"
        />
      )}
      <Table<BindingRow>
        rowKey={(b) =>
          JSON.stringify([b.key_id, b.model_id])
        }
        dataSource={registry.bindings}
        scroll={{ x: 750 }}
        columns={[
          {
            title: "Key",
            render: (_, b) => keyName(b.key_id),
          },
          {
            title: "模型",
            render: (_, b) => modelName(b.model_id),
          },
          {
            title: "实际请求模型名",
            dataIndex: "upstream_model",
          },
          { title: "配置状态", render: (_, b) => state(b) },
          {
            title: "供应商额度",
            render: (_, b) => {
              const fault = bindingFault(b);
              if (bindingFaults === undefined)
                return <Tag>未知</Tag>;
              if (
                !fault ||
                fault.state !== "quota_exhausted"
              )
                return (
                  <Tag>
                    {fault?.cleared_at ? "已清除" : "正常"}
                  </Tag>
                );
              return (
                <Space direction="vertical" size={2}>
                  <Tag color="error">quota_exhausted</Tag>
                  <Typography.Text type="secondary">
                    {fault.fault.message}
                  </Typography.Text>
                  <Typography.Text type="secondary">
                    {fault.updated_at} UTC
                    {fault.fault.http_status
                      ? ` · HTTP ${fault.fault.http_status}`
                      : ""}
                  </Typography.Text>
                  {fault.fault.retry_after && (
                    <Typography.Text type="secondary">
                      Retry-After: {fault.fault.retry_after}
                    </Typography.Text>
                  )}
                  <Popconfirm
                    title="清除故障标记？"
                    onConfirm={() =>
                      clearBindingFault(fault)
                    }
                  >
                    <Button size="small" disabled={busy}>
                      清除故障
                    </Button>
                  </Popconfirm>
                </Space>
              );
            },
          },
          {
            title: "操作",
            render: (_, b) => (
              <Space>
                <Button
                  size="small"
                  disabled={busy}
                  onClick={() =>
                    edit("bindings", bindingInput(b))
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
                      bindings: [
                        {
                          ...bindingInput(b),
                          enabled: !b.enabled,
                        },
                      ],
                    })
                  }
                >
                  {b.enabled ? "禁用" : "启用"}
                </Button>
                <Popconfirm
                  title="删除此绑定？"
                  onConfirm={() =>
                    applyResource({
                      expected_version: registry.version,
                      delete_bindings: [
                        {
                          key_id: b.key_id,
                          model_id: b.model_id,
                        },
                      ],
                    })
                  }
                >
                  <Button
                    size="small"
                    danger
                    disabled={busy || b.enabled}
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

import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  Button,
  Collapse,
  Form,
  Input,
  Modal,
  Segmented,
  Select,
  Switch,
  Upload,
} from "antd";
import { PlusOutlined, UploadOutlined } from "@ant-design/icons";
import DefaultContactsButton from "../../credentials/DefaultContactsButton";
import EgressHeadersFields from "../../investigation/EgressHeadersFields";
import { EGRESS_PACING_OPTIONS } from "../../investigation/ProjectSettingsButton";
import { useResource } from "../../lib/api";
import type { Project } from "../../lib/types";
import {
  createDastProject,
  proxyHostChoices,
  validateDastMaterial,
  type DastCreateValues,
} from "./dast-create";

interface RuntimeProfilesView {
  profiles: string[];
  default: string | null;
}

export default function DASTLaunch({
  disabled,
  onCreated,
}: {
  disabled: boolean;
  onCreated: (project: Project) => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [material, setMaterial] = useState<File>();
  const [form] = Form.useForm<DastCreateValues>();
  const queries = useQueryClient();
  const entryUrl = Form.useWatch("entry_url", form);
  const accountMode = Form.useWatch("account_mode", form);
  const withAccounts = accountMode === "single" || accountMode === "dual";
  const hostChoices = proxyHostChoices(entryUrl);

  const profiles = useResource<RuntimeProfilesView>(
    "/projects/runtime-profiles",
    false,
    open,
  );
  const profileOptions = (profiles.data?.profiles ?? []).map((p) => ({
    value: p,
    label: p === profiles.data?.default ? `${p}（默认）` : p,
  }));
  return (
    <div className="dast-launch">
      <Button
        type="primary"
        icon={<PlusOutlined />}
        disabled={disabled}
        onClick={() => {
          form.resetFields();
          setMaterial(undefined);
          setError("");
          setOpen(true);
        }}
      >
        新建 DAST
      </Button>
      <Modal
        title="新建 DAST 项目"
        open={open && !disabled}
        onCancel={() => !busy && setOpen(false)}
        onOk={() => form.submit()}
        okText={busy ? (material ? "上传中…" : "创建中…") : "创建"}
        cancelText="取消"
        confirmLoading={busy}
        cancelButtonProps={{ disabled: busy }}
        closable={!busy}
        maskClosable={!busy}
        destroyOnHidden
      >
        <Form<DastCreateValues>
          form={form}
          layout="vertical"
          disabled={busy}
          onFinish={async (values) => {
            if (disabled || busy) return;
            setBusy(true);
            setError("");
            try {
              const result = await createDastProject(values, material);
              setOpen(false);
              void queries.invalidateQueries();
              onCreated(result.project);
            } catch (e) {
              setError((e as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Form.Item
            name="title"
            label="项目名称"
            rules={[
              { required: true, whitespace: true, message: "请填写此项" },
            ]}
          >
            <Input />
          </Form.Item>
          <Form.Item
            name="entry_url"
            label="入口 URL"
            rules={[
              { required: true, whitespace: true, message: "请填写此项" },
            ]}
          >
            <Input placeholder="https://target.example.com" />
          </Form.Item>
          <Form.Item
            name="scope_note"
            label="授权说明"
            initialValue="测试范围限于上述授权入口 URL 及其直接支撑的网关与后端服务，切勿横向移动"
          >
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item
            name="account_mode"
            label="账号模式"
            initialValue="none"
          >
            <Segmented
              options={[
                { value: "none", label: "无账号" },
                { value: "single", label: "单账号" },
                { value: "dual", label: "双账号" },
              ]}
            />
          </Form.Item>
          {withAccounts && (
            <Form.Item label="默认账号">
              <DefaultContactsButton />
            </Form.Item>
          )}
          <Form.Item
            name="operator_attended"
            label="有人值守"
            valuePropName="checked"
            initialValue={false}
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="decide_quiet_mode"
            label="Decide 静默模式"
            valuePropName="checked"
            initialValue={false}
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="egress_pacing"
            label="出口限速"
            initialValue="off"
          >
            <Select options={EGRESS_PACING_OPTIONS} />
          </Form.Item>
          <EgressHeadersFields hostSuggestions={hostChoices.options} />
          <Form.Item name="hint" label="初始 Hint">
            <Input.TextArea rows={2} />
          </Form.Item>
          <Form.Item label="ZIP 素材包">
            <Upload
              accept=".zip,application/zip"
              maxCount={1}
              disabled={busy}
              fileList={
                material
                  ? [
                      {
                        uid: "material",
                        name: material.name,
                        status: "done",
                        size: material.size,
                      },
                    ]
                  : []
              }
              beforeUpload={(file) => {
                const message = validateDastMaterial(file);
                if (message) {
                  setError(message);
                  return Upload.LIST_IGNORE;
                }
                setError("");
                setMaterial(file);
                return false;
              }}
              onRemove={() => {
                setMaterial(undefined);
                return true;
              }}
            >
              <Button icon={<UploadOutlined />} disabled={busy}>
                选择 ZIP
              </Button>
            </Upload>
          </Form.Item>
          <Form.Item name="preferred_worker" label="Worker profile">
            <Input />
          </Form.Item>
          <Collapse
            ghost
            size="small"
            items={[
              {
                key: "runtime",
                label: "高级选项",
                children: (
                  <Form.Item name="runtime_profile" label="Runtime profile">
                    <Select
                      allowClear
                      showSearch
                      loading={profiles.isLoading}
                      options={profileOptions}
                      placeholder="默认"
                    />
                  </Form.Item>
                ),
              },
            ]}
          />
          {error && <Alert type="error" showIcon message={error} />}
        </Form>
      </Modal>
    </div>
  );
}

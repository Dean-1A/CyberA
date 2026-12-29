import { useState } from "react";
import { Alert, Button, Form, Modal, Select, Switch, Tag } from "antd";
import { SettingOutlined } from "@ant-design/icons";
import { send } from "../lib/api";
import type { EgressPacing, ProjectSettings } from "../lib/types";
import EgressHeadersFields, {
  fromEgressHeadersForm,
  isEgressHeadersActive,
  toEgressHeadersForm,
  type EgressHeadersFormValue,
} from "./EgressHeadersFields";

export const EGRESS_PACING_OPTIONS: { value: EgressPacing; label: string }[] = [
  { value: "off", label: "全速" },
  { value: "quiet", label: "低速 (2 req/s)" },
  { value: "balanced", label: "均衡 (5 req/s)" },
];

export function AttendedTag({ attended }: { attended: boolean }) {
  return (
    <Tag color={attended ? "green" : "default"}>
      {attended ? "有人值守" : "无人值守"}
    </Tag>
  );
}

/** The settings a project's capabilities offer (detail.settings) in one modal. */
export default function ProjectSettingsButton({
  projectId,
  settings,
  disabled = false,
  onSaved,
}: {
  projectId: string;
  settings: ProjectSettings;
  disabled?: boolean;
  onSaved: () => void;
}) {
  const [open, setOpen] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  type SettingsFormValues = Omit<ProjectSettings, "egress_headers"> & {
    egress_headers?: EgressHeadersFormValue;
  };
  const [form] = Form.useForm<SettingsFormValues>();
  const { egress_headers: rawEgressHeaders, ...otherSettings } = settings;
  const initialValues: SettingsFormValues = {
    ...otherSettings,
    ...(rawEgressHeaders !== undefined
      ? { egress_headers: toEgressHeadersForm(rawEgressHeaders) }
      : {}),
  };
  const show = () => {
    setError("");
    setOpen(true);
  };
  const save = async () => {
    setBusy(true);
    setError("");
    try {
      const values = await form.validateFields();
      const payload: ProjectSettings = {
        ...(values.operator_attended !== undefined
          ? { operator_attended: values.operator_attended }
          : {}),
        ...(values.decide_quiet_mode !== undefined
          ? { decide_quiet_mode: values.decide_quiet_mode }
          : {}),
        ...(values.egress_pacing !== undefined
          ? { egress_pacing: values.egress_pacing }
          : {}),
        ...(settings.egress_headers !== undefined
          ? { egress_headers: fromEgressHeadersForm(values.egress_headers) }
          : {}),
      };
      await send(
        `/projects/${encodeURIComponent(projectId)}/settings`,
        "PUT",
        payload,
      );
      setOpen(false);
      onSaved();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button icon={<SettingOutlined />} disabled={disabled} onClick={show}>
        项目设置
      </Button>
      <Modal
        title="项目设置"
        open={open}
        onCancel={() => !busy && setOpen(false)}
        onOk={() => void save()}
        confirmLoading={busy}
        okText="保存"
        cancelText="取消"
        destroyOnHidden
        transitionName=""
        maskTransitionName=""
      >
        <Form form={form} layout="vertical" disabled={busy} initialValues={initialValues}>
          {settings.operator_attended !== undefined && (
            <Form.Item
              name="operator_attended"
              label="有人值守"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
          )}
          {settings.decide_quiet_mode !== undefined && (
            <Form.Item
              name="decide_quiet_mode"
              label="Decide 静默模式"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
          )}
          {settings.egress_pacing !== undefined && (
            <Form.Item name="egress_pacing" label="出口限速">
              <Select options={EGRESS_PACING_OPTIONS} />
            </Form.Item>
          )}
          {settings.egress_headers !== undefined && (
            <EgressHeadersFields
              defaultOpen={isEgressHeadersActive(settings.egress_headers)}
            />
          )}
          {error && <Alert type="error" showIcon message={error} />}
        </Form>
      </Modal>
    </>
  );
}

import { useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Form, Input, Modal, Select, Switch } from "antd";
import { send } from "../lib/api";

export type FormValues = Record<string, string | boolean>;

export interface FormField {
  name: string;
  label: string;
  value?: string | boolean;
  required?: boolean;
  multiline?: boolean;
  /** Renders a Switch; the value arrives as a boolean, off by default. */
  switch?: boolean;
  /** Help shown under the field. */
  extra?: string;
  options?: { value: string; label: string }[];
}
export function ActionForm({
  label,
  title = label,
  path,
  method = "POST",
  fields,
  body,
  onSuccess,
  danger = false,
  primary = false,
  disabled = false,
  icon,
  buttonClassName,
}: {
  label: string;
  title?: string;
  path: string;
  method?: string;
  fields: FormField[];
  body?: (v: FormValues) => unknown;
  onSuccess?: (result: unknown) => void;
  danger?: boolean;
  primary?: boolean;
  disabled?: boolean;
  icon?: ReactNode;
  buttonClassName?: string;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [form] = Form.useForm();
  const queries = useQueryClient();
  return (
    <>
      <Button
        type={primary ? "primary" : "default"}
        danger={danger}
        disabled={disabled}
        className={buttonClassName}
        icon={icon}
        title={label || title}
        aria-label={icon ? label || title : undefined}
        onClick={() => {
          setError("");
          form.resetFields();
          setOpen(true);
        }}
      >
        {label}
      </Button>
      <Modal
        title={title}
        open={open && !disabled}
        onCancel={() => setOpen(false)}
        onOk={() => form.submit()}
        okText={label || "确定"}
        cancelText="取消"
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={Object.fromEntries(
            fields.map((f) => [f.name, f.value ?? (f.switch ? false : "")]),
          )}
          onFinish={async (values) => {
            if (disabled) return;
            setBusy(true);
            setError("");
            try {
              const result = await send(
                path,
                method,
                body ? body(values) : values,
              );
              setOpen(false);
              void queries.invalidateQueries();
              onSuccess?.(result);
            } catch (e) {
              setError((e as Error).message);
            } finally {
              setBusy(false);
            }
          }}
        >
          {fields.map((f) => (
            <Form.Item
              key={f.name}
              name={f.name}
              label={f.label}
              extra={f.extra}
              valuePropName={f.switch ? "checked" : undefined}
              rules={
                f.required
                  ? [
                      {
                        required: true,
                        whitespace: true,
                        message: "请填写此项",
                      },
                    ]
                  : []
              }
            >
              {f.switch ? (
                <Switch />
              ) : f.options ? (
                <Select
                  options={f.options}
                  showSearch
                  optionFilterProp="label"
                  placeholder="请选择"
                />
              ) : f.multiline ? (
                <Input.TextArea rows={4} />
              ) : (
                <Input />
              )}
            </Form.Item>
          ))}
          {error && <Alert type="error" showIcon message={error} />}
        </Form>
      </Modal>
    </>
  );
}
export function ConfirmAction({
  label,
  path,
  method = "POST",
  body,
  description,
  onSuccess,
  danger = false,
  disabled = false,
}: {
  label: string;
  path: string;
  method?: string;
  body?: unknown;
  description: ReactNode;
  onSuccess?: () => void;
  danger?: boolean;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const queries = useQueryClient();
  return (
    <>
      <Button
        danger={danger}
        disabled={disabled}
        onClick={() => {
          setOpen(true);
          setError("");
        }}
      >
        {label}
      </Button>
      <Modal
        title={label}
        open={open && !disabled}
        onCancel={() => setOpen(false)}
        okText={label || "确定"}
        cancelText="取消"
        confirmLoading={busy}
        onOk={async () => {
          if (disabled) return;
          setBusy(true);
          try {
            await send(path, method, body);
            setOpen(false);
            void queries.invalidateQueries();
            onSuccess?.();
          } catch (e) {
            setError((e as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        {description}
        {error && <Alert type="error" message={error} />}
      </Modal>
    </>
  );
}

import { useState } from "react";
import {
  Alert,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Space,
  Switch,
} from "antd";
import { api, projectPath } from "../lib/api";

type Account = {
  configured: boolean;
  automatic_login: boolean;
  phone_masked: string;
  email_masked: string;
  allowed_sites: string[];
  password_sites?: string[];
};
export default function AccountSettingsButton({
  projectId,
  account,
  disabled = false,
}: {
  projectId: string;
  account: "A" | "B";
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const [current, setCurrent] = useState<Account>();
  const [form] = Form.useForm();
  const path = projectPath(projectId, `accounts/${account}`);
  const show = async () => {
    setOpen(true);
    setBusy(true);
    setError("");
    try {
      const value = await api<Account>(path, { cache: "no-store" });
      setCurrent(value);
      form.resetFields();
      form.setFieldsValue({
        automatic_login: value.configured ? value.automatic_login : true,
        sites: value.allowed_sites.join("\n"),
      });
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const save = async () => {
    setBusy(true);
    setError("");
    try {
      const value = await form.validateFields();
      await api(path, {
        method: "PUT",
        cache: "no-store",
        body: JSON.stringify({
          phone: value.phone || undefined,
          email: value.email || undefined,
          password: value.password || undefined,
          password_site: value.password_site || undefined,
          automatic_login: value.automatic_login,
          allowed_sites: (value.sites || "")
            .split(/\n/)
            .map((s: string) => s.trim())
            .filter(Boolean),
        }),
      });
      form.resetFields();
      setOpen(false);
    } catch (cause) {
      setError((cause as Error).message || "请检查输入");
    } finally {
      setBusy(false);
    }
  };
  const clear = async () => {
    setBusy(true);
    setError("");
    try {
      await api(path, { method: "DELETE" });
      form.resetFields();
      setOpen(false);
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button size="small" disabled={disabled} onClick={() => void show()}>
        自动登录 {account}
      </Button>
      <Modal
        title={`账号 ${account} · 自动登录`}
        open={open}
        onCancel={() => {
          form.resetFields();
          setOpen(false);
        }}
        onOk={() => void save()}
        confirmLoading={busy}
        okButtonProps={{ disabled: disabled }}
        okText="保存"
        cancelText="取消"
        destroyOnHidden
        transitionName=""
        maskTransitionName=""
      >
        <Form form={form} layout="vertical" disabled={busy || disabled}>
          <Form.Item label="手机号" name="phone">
            <Input
              autoComplete="off"
              placeholder={current?.phone_masked || "+86…"}
            />
          </Form.Item>
          <Form.Item label="邮箱" name="email">
            <Input
              autoComplete="off"
              placeholder={current?.email_masked || "user@example.com"}
            />
          </Form.Item>
          <Form.Item label="站点密码" name="password">
            <Input.Password
              autoComplete="new-password"
              placeholder={
                current?.password_sites?.length
                  ? current.password_sites.join("、")
                  : "留空保留"
              }
            />
          </Form.Item>
          <Form.Item label="密码适用站点" name="password_site">
            <Input placeholder="https://login.example.com" />
          </Form.Item>
          <Form.Item
            label="允许自动登录"
            name="automatic_login"
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item label="允许站点" name="sites">
            <Input.TextArea rows={3} placeholder="https://login.example.com" />
          </Form.Item>
        </Form>
        <Space>
          {current?.configured && (
            <Popconfirm
              title="清除该账号配置及密码？"
              onConfirm={() => void clear()}
            >
              <Button danger disabled={busy || disabled}>
                清除
              </Button>
            </Popconfirm>
          )}
        </Space>
        {error && <Alert type="error" message={error} showIcon />}
      </Modal>
    </>
  );
}

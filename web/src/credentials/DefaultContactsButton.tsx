import { useState } from "react";
import {
  Alert,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Space,
  Typography,
} from "antd";
import { api, useResource } from "../lib/api";

type Contacts = {
  configured: boolean;
  phone_masked: string;
  email_masked: string;
};
type Defaults = Record<"A" | "B", Contacts>;
const ACCOUNTS = ["A", "B"] as const;
const PATH = "/account-defaults";

const summary = (value?: Contacts) =>
  [value?.phone_masked, value?.email_masked].filter(Boolean).join(" / ") ||
  "未配置";

/** Workbench default contacts that every new DAST project starts A and B with. */
export default function DefaultContactsButton({
  compact = false,
}: {
  compact?: boolean;
} = {}) {
  const [open, setOpen] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  // The server marks this read no-store, so react-query keeps the only copy.
  const defaults = useResource<Defaults>(PATH, false, !compact || open);
  const current = defaults.data;
  const shownError = error || defaults.error?.message || "";
  const [form] = Form.useForm();
  const change = async (work: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    try {
      await work();
      await defaults.refetch();
      form.resetFields();
      setOpen(false);
    } catch (cause) {
      setError((cause as Error).message || "请检查输入");
    } finally {
      setBusy(false);
    }
  };
  const save = () =>
    change(async () => {
      const value = await form.validateFields();
      for (const account of ACCOUNTS) {
        const phone = value[`phone_${account}`] || undefined;
        const email = value[`email_${account}`] || undefined;
        if (phone || email)
          await api(`${PATH}/${account}`, {
            method: "PUT",
            cache: "no-store",
            body: JSON.stringify({ phone, email }),
          });
      }
    });
  const clear = () =>
    change(async () => {
      for (const account of ACCOUNTS)
        await api(`${PATH}/${account}`, { method: "DELETE" });
    });
  return (
    <>
      {compact ? (
        <Button onClick={() => setOpen(true)}>默认账号</Button>
      ) : (
        <Space wrap>
          {ACCOUNTS.map((account) => (
            <Typography.Text key={account}>
              账号 {account}：
              <Typography.Text type="secondary">
                {summary(current?.[account])}
              </Typography.Text>
            </Typography.Text>
          ))}
          <Button size="small" onClick={() => setOpen(true)}>
            设置默认账号
          </Button>
        </Space>
      )}
      {shownError && !open && !compact && (
        <Alert type="error" message={shownError} showIcon />
      )}
      <Modal
        title="默认账号"
        open={open}
        onCancel={() => {
          form.resetFields();
          setOpen(false);
        }}
        onOk={() => void save()}
        confirmLoading={busy}
        okText="保存"
        cancelText="取消"
        destroyOnHidden
        transitionName=""
        maskTransitionName=""
      >
        <Form form={form} layout="vertical" disabled={busy}>
          {ACCOUNTS.map((account) => (
            <div key={account} style={{ display: "flex", gap: 12 }}>
              <Form.Item
                style={{ flex: 1 }}
                label={`账号 ${account} 手机号`}
                name={`phone_${account}`}
              >
                <Input
                  autoComplete="off"
                  placeholder={current?.[account].phone_masked || "+86…"}
                />
              </Form.Item>
              <Form.Item
                style={{ flex: 1 }}
                label={`账号 ${account} 邮箱`}
                name={`email_${account}`}
              >
                <Input
                  autoComplete="off"
                  placeholder={current?.[account].email_masked || "user@example.com"}
                />
              </Form.Item>
            </div>
          ))}
        </Form>
        {ACCOUNTS.some((account) => current?.[account].configured) && (
          <Popconfirm
            title="清除账号 A、B 默认联系方式？"
            onConfirm={() => void clear()}
          >
            <Button danger disabled={busy}>
              清除
            </Button>
          </Popconfirm>
        )}
        {shownError && <Alert type="error" message={shownError} showIcon />}
      </Modal>
    </>
  );
}

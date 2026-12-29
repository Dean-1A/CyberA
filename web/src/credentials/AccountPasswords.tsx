import { useEffect, useRef, useState } from "react";
import { Alert, Button, Checkbox, Input, Modal, Space, Typography } from "antd";
import { api, projectPath } from "../lib/api";
type PasswordRecord = {
  site: string;
  source: string;
  historical: boolean;
  phone: string;
  email: string;
  password: string;
};
export default function AccountPasswords({
  projectId,
  account,
  disabled,
}: {
  projectId: string;
  account: "A" | "B";
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false),
    [token, setToken] = useState(""),
    [history, setHistory] = useState(false),
    [rows, setRows] = useState<PasswordRecord[]>([]),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const pending = useRef<AbortController | null>(null);
  const clear = () => {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
    setRows([]);
    setToken("");
    setError("");
    setHistory(false);
  };
  useEffect(() => {
    if (!rows.length) return;
    const timer = setTimeout(() => {
      setRows([]);
      setToken("");
    }, 60000);
    return () => clearTimeout(timer);
  }, [rows]);
  useEffect(() => {
    clear();
    setOpen(false);
    return () => pending.current?.abort();
  }, [projectId, account]);
  const read = async (exportFile = false) => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    try {
      const value = await api<{ passwords: PasswordRecord[] }>(
        projectPath(projectId, `accounts/${account}/passwords`),
        {
          method: "POST",
          cache: "no-store",
          redirect: "error",
          signal: controller.signal,
          headers: { Authorization: `Bearer ${token}` },
          body: JSON.stringify({
            confirmed: true,
            export: exportFile,
            include_history: history,
          }),
        },
      );
      if (controller.signal.aborted) return;
      if (exportFile) {
        const url = URL.createObjectURL(
          new Blob([JSON.stringify(value, null, 2)], {
            type: "application/json",
          }),
        );
        const link = document.createElement("a");
        link.href = url;
        link.download = `${projectId}-${account}-passwords.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        setRows([]);
        setToken("");
      } else setRows(value.passwords);
    } catch (cause) {
      if (!controller.signal.aborted) setError((cause as Error).message);
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  };
  return (
    <>
      <Button
        size="small"
        disabled={disabled}
        onClick={() => {
          clear();
          setOpen(true);
        }}
      >
        查看/导出密码 {account}
      </Button>
      <Modal
        title={`账号 ${account} · 密码查看与导出`}
        open={open}
        onCancel={() => {
          clear();
          setOpen(false);
        }}
        footer={null}
        destroyOnHidden
        transitionName=""
        maskTransitionName=""
      >
        <Space direction="vertical" style={{ width: "100%" }}>
          <Input.Password
            aria-label="管理员令牌"
            autoComplete="off"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            placeholder="管理员令牌"
          />
          <Checkbox
            checked={history}
            onChange={(event) => {
              setHistory(event.target.checked);
              setRows([]);
            }}
          >
            包含历史密码
          </Checkbox>
          <Space>
            <Button
              loading={busy}
              disabled={!token || busy}
              onClick={() => void read()}
            >
              查看密码
            </Button>
            <Button disabled={!token || busy} onClick={() => void read(true)}>
              导出 JSON
            </Button>
          </Space>
          {rows.map((row, index) => (
            <Space key={index} direction="vertical" style={{ width: "100%" }}>
              <Typography.Text>
                {row.site} ·{" "}
                {row.source === "generated" ? "自动生成" : "已有密码"}
                {row.historical ? " · 历史" : ""}
              </Typography.Text>
              <Typography.Text>{row.email || row.phone}</Typography.Text>
              <Input.Password
                aria-label={`站点密码 ${row.site}`}
                readOnly
                value={row.password}
              />
            </Space>
          ))}
          {error && <Alert type="error" showIcon message={error} />}
        </Space>
      </Modal>
    </>
  );
}

import { useState } from "react";
import { Alert, Button, Input, Modal, Select, Space } from "antd";
import type { Takeover } from "./useTakeoverSession";

/** Handback with an optional Hint; project logins can publish identity state first. */
export function HandbackModal({ takeover }: { takeover: Takeover }) {
  const {
    session,
    ended,
    connectionError,
    busy,
    disabled,
    handbackOpen,
    setHandbackOpen,
    handbackBusy,
    savedHint,
    hintError,
    identityReceipt,
    remote,
    handBack,
  } = takeover;
  const [hintDraft, setHintDraft] = useState("");
  const [baselineKind, setBaselineKind] = useState<
    "json_pointer" | "graphql_post" | "html_text"
  >("json_pointer");
  const [baselineUrl, setBaselineUrl] = useState("");
  const [baselinePointer, setBaselinePointer] = useState("");
  const [baselineQuery, setBaselineQuery] = useState("");
  const [baselineIdentity, setBaselineIdentity] = useState("");
  const [rolePointer, setRolePointer] = useState("");
  const [expectedRole, setExpectedRole] = useState("");
  const [bearerKey, setBearerKey] = useState("");
  const [bearerStorage, setBearerStorage] = useState("local");
  const needsPointer = baselineKind !== "html_text";
  const roleValid =
    !expectedRole && !rolePointer
      ? true
      : !!expectedRole && (!needsPointer || rolePointer.startsWith("/"));
  const canPublish =
    !disabled &&
    !!baselineUrl &&
    !!baselineIdentity &&
    (!needsPointer || baselinePointer.startsWith("/")) &&
    (baselineKind !== "graphql_post" || !!baselineQuery.trim()) &&
    roleValid;
  return (
    <Modal
      title="附带提示交还 AI"
      open={handbackOpen}
      cancelText="继续登录"
      confirmLoading={handbackBusy}
      okText={
        savedHint
          ? "重试交还 AI"
          : hintDraft.trim()
            ? "发送提示并交还 AI"
            : "直接交还 AI"
      }
      okButtonProps={{ disabled: !!ended || !!connectionError }}
      cancelButtonProps={{ disabled: handbackBusy }}
      closable={!handbackBusy}
      maskClosable={!handbackBusy}
      onCancel={() => setHandbackOpen(false)}
      onOk={() => void handBack(hintDraft)}
    >
      {session && (
        <Space
          direction="vertical"
          size={8}
          style={{ width: "100%", marginBottom: 14 }}
        >
          <Select
            aria-label="基线探针类型"
            value={baselineKind}
            onChange={setBaselineKind}
            options={[
              { value: "json_pointer", label: "GET JSON 接口" },
              { value: "graphql_post", label: "POST GraphQL 只读查询" },
              { value: "html_text", label: "GET HTML 页面特征文本" },
            ]}
            style={{ width: 220 }}
          />
          <Input
            aria-label="身份基线地址"
            placeholder="https://example.test/me"
            value={baselineUrl}
            onChange={(event) => setBaselineUrl(event.target.value)}
          />
          {baselineKind === "graphql_post" && (
            <Input.TextArea
              aria-label="GraphQL 查询"
              autoSize={{ minRows: 2, maxRows: 4 }}
              placeholder="query { me { id role } }"
              value={baselineQuery}
              onChange={(event) => setBaselineQuery(event.target.value)}
            />
          )}
          {needsPointer && (
            <Input
              aria-label="身份字段"
              placeholder="/user/id"
              value={baselinePointer}
              onChange={(event) => setBaselinePointer(event.target.value)}
            />
          )}
          <Input
            aria-label="预期身份"
            placeholder={`账号 ${session.account || "A"} 标识`}
            value={baselineIdentity}
            onChange={(event) => setBaselineIdentity(event.target.value)}
          />
          {needsPointer && (
            <Input
              aria-label="角色字段"
              placeholder="/user/role"
              value={rolePointer}
              onChange={(event) => setRolePointer(event.target.value)}
            />
          )}
          <Input
            aria-label="预期角色"
            placeholder="预期角色（可选）"
            value={expectedRole}
            onChange={(event) => setExpectedRole(event.target.value)}
          />
          <Input
            aria-label="Bearer 存储键"
            placeholder="Bearer storage key（可选）"
            value={bearerKey}
            onChange={(event) => setBearerKey(event.target.value)}
          />
          <Select
            aria-label="Bearer 存储位置"
            value={bearerStorage}
            onChange={setBearerStorage}
            options={[
              { value: "local", label: "localStorage" },
              { value: "session", label: "sessionStorage" },
            ]}
            style={{ width: 160 }}
          />
          <Button
            disabled={!canPublish}
            loading={busy}
            onClick={() =>
              void remote({
                action: "publish_identity",
                text: JSON.stringify({
                  ...(baselineKind !== "json_pointer"
                    ? { kind: baselineKind }
                    : {}),
                  url: baselineUrl,
                  ...(needsPointer ? { pointer: baselinePointer } : {}),
                  expected: baselineIdentity,
                  ...(baselineKind === "graphql_post"
                    ? { query: baselineQuery }
                    : {}),
                  ...(needsPointer && rolePointer
                    ? { role_pointer: rolePointer }
                    : {}),
                  ...(expectedRole ? { expected_role: expectedRole } : {}),
                  ...(bearerKey
                    ? { bearer: { storage: bearerStorage, key: bearerKey } }
                    : {}),
                }),
              })
            }
          >
            发布身份状态
          </Button>
          {identityReceipt && (
            <Alert type="success" message={identityReceipt} showIcon />
          )}
        </Space>
      )}
      <label htmlFor="login-handoff-hint">Hint（可选）</label>
      <Input.TextArea
        id="login-handoff-hint"
        autoSize={{ minRows: 3, maxRows: 6 }}
        maxLength={2000}
        showCount
        value={hintDraft}
        disabled={!!savedHint || handbackBusy}
        onChange={(event) => setHintDraft(event.target.value)}
        style={{ marginTop: 8, marginBottom: 16 }}
      />
      {hintError && (
        <Alert
          type="warning"
          showIcon
          message={hintError}
          style={{ marginTop: 12 }}
        />
      )}
    </Modal>
  );
}

/** Confirms that this site has no usable account and skips its login. */
export function SkipModal({ takeover }: { takeover: Takeover }) {
  const { busy, confirmSkip, setConfirmSkip, remote } = takeover;
  return (
    <Modal
      title="此站点无可用账号？"
      open={confirmSkip}
      okText="跳过登录"
      cancelText="取消"
      confirmLoading={busy}
      onCancel={() => setConfirmSkip(false)}
      onOk={() =>
        void remote({ action: "no_account" }).then((sent) => {
          if (sent) setConfirmSkip(false);
        })
      }
    />
  );
}

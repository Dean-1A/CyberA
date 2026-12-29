import { DeleteOutlined, PlusOutlined } from "@ant-design/icons";
import { Button, Collapse, Form, Input, Select } from "antd";
import type { EgressHeaders, UaMode } from "../lib/types";

export interface HeaderRow {
  name?: string;
  value?: string;
}

export interface EgressHeadersFormValue {
  ua_mode?: UaMode;
  user_agent?: string;
  headers_rows?: HeaderRow[];
  hosts?: string[];
}

export const UA_MODE_OPTIONS: { value: UaMode; label: string }[] = [
  { value: "default", label: "默认" },
  { value: "append", label: "追加" },
  { value: "replace", label: "替换" },
];

export function toEgressHeadersForm(
  config?: EgressHeaders,
): EgressHeadersFormValue {
  const rows: HeaderRow[] = Object.entries(config?.headers ?? {}).map(
    ([name, value]) => ({ name, value }),
  );
  return {
    ua_mode: config?.ua_mode ?? "default",
    user_agent: config?.user_agent ?? "",
    headers_rows: rows,
    hosts: config?.hosts ?? [],
  };
}

export function fromEgressHeadersForm(
  value?: EgressHeadersFormValue,
): EgressHeaders {
  const uaMode: UaMode = value?.ua_mode ?? "default";
  const rawUa = (value?.user_agent ?? "").trim();
  const headers: Record<string, string> = {};
  for (const row of value?.headers_rows ?? []) {
    const name = (row?.name ?? "").trim();
    const val = (row?.value ?? "").trim();
    if (name || val) headers[name] = val;
  }
  const hosts = (value?.hosts ?? [])
    .map((item) => item.trim())
    .filter(Boolean);
  return {
    ua_mode: uaMode,
    user_agent: uaMode === "default" ? null : rawUa || null,
    headers,
    hosts,
  };
}

export function isEgressHeadersActive(config?: EgressHeaders): boolean {
  if (!config) return false;
  return (
    config.ua_mode !== "default" ||
    Boolean(config.user_agent) ||
    Object.keys(config.headers ?? {}).length > 0
  );
}

/** Shared collapsible fields for DAST per-project custom User-Agent and headers. */
export default function EgressHeadersFields({
  hostSuggestions = [],
  defaultOpen = false,
}: {
  hostSuggestions?: string[];
  defaultOpen?: boolean;
}) {
  const form = Form.useFormInstance();
  const uaMode: UaMode =
    Form.useWatch(["egress_headers", "ua_mode"], form) ?? "default";
  const needsUa = uaMode === "append" || uaMode === "replace";

  return (
    <Collapse
      ghost
      size="small"
      defaultActiveKey={defaultOpen ? ["egress_headers"] : []}
      items={[
        {
          key: "egress_headers",
          label: "自定义 User-Agent 与请求头",
          forceRender: true,
          children: (
            <>
              <Form.Item
                name={["egress_headers", "ua_mode"]}
                label="User-Agent 规则"
                initialValue="default"
              >
                <Select options={UA_MODE_OPTIONS} />
              </Form.Item>
              {needsUa && (
                <Form.Item
                  name={["egress_headers", "user_agent"]}
                  label="User-Agent 内容"
                  rules={[
                    {
                      required: true,
                      whitespace: true,
                      message: "请填写此项",
                    },
                  ]}
                >
                  <Input
                    placeholder={
                      uaMode === "append"
                        ? "researcher-handle"
                        : "Mozilla/5.0 ..."
                    }
                  />
                </Form.Item>
              )}
              <Form.Item label="自定义请求头">
                <Form.List name={["egress_headers", "headers_rows"]}>
                  {(fields, { add, remove }) => (
                    <div
                      style={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 8,
                      }}
                    >
                      {fields.map(({ key, name, ...restField }) => (
                        <div
                          key={key}
                          style={{
                            display: "flex",
                            gap: 8,
                            alignItems: "flex-start",
                          }}
                        >
                          <Form.Item
                            {...restField}
                            name={[name, "name"]}
                            style={{ flex: 1, marginBottom: 0 }}
                            rules={[
                              {
                                required: true,
                                whitespace: true,
                                message: "填写 Header 名",
                              },
                            ]}
                          >
                            <Input placeholder="X-Bug-Bounty" />
                          </Form.Item>
                          <Form.Item
                            {...restField}
                            name={[name, "value"]}
                            style={{ flex: 1, marginBottom: 0 }}
                            rules={[
                              {
                                required: true,
                                whitespace: true,
                                message: "填写 Header 值",
                              },
                            ]}
                          >
                            <Input placeholder="researcher-handle" />
                          </Form.Item>
                          <Button
                            type="text"
                            icon={<DeleteOutlined />}
                            aria-label="删除请求头"
                            onClick={() => remove(name)}
                          />
                        </div>
                      ))}
                      {fields.length < 16 && (
                        <Button
                          type="dashed"
                          block
                          icon={<PlusOutlined />}
                          onClick={() => add({ name: "", value: "" })}
                        >
                          添加请求头
                        </Button>
                      )}
                    </div>
                  )}
                </Form.List>
              </Form.Item>
              <Form.Item
                name={["egress_headers", "hosts"]}
                label="生效域名"
              >
                <Select
                  mode="tags"
                  tokenSeparators={[",", " ", "，"]}
                  options={hostSuggestions.map((value) => ({ value }))}
                  placeholder="example.com / *.example.com"
                />
              </Form.Item>
            </>
          ),
        },
      ]}
    />
  );
}

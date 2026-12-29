import { useState } from "react";
import { Alert, Button, Space, Tag } from "antd";
import { projectPath, send, useResource } from "../lib/api";
import { ActionForm } from "../shared/Actions";
import { QueryState } from "../shared/components";
import { formatDateTime } from "../shared/lib/time";

export type OperatorRequest = {
  request_id: string;
  project_id: string;
  step_id: string;
  run_id: string;
  attempt: number;
  kind: "otp" | "decision";
  question: string;
  status: string;
  pending: boolean;
  created_at: number;
};

const KIND_LABELS: Record<OperatorRequest["kind"], { label: string; color: string }> = {
  otp: { label: "OTP / 验证码", color: "gold" },
  decision: { label: "人工决策", color: "blue" },
};

export default function OperatorRequestsPanel({
  projectId,
  poll,
  readOnly = false,
  showEmpty = false,
}: {
  projectId: string;
  poll: boolean;
  readOnly?: boolean;
  showEmpty?: boolean;
}) {
  const path = (suffix: string) => projectPath(projectId, suffix);
  const query = useResource<{ requests: OperatorRequest[] }>(
    path("operator-requests?pending_only=true"),
    poll,
    true,
  );
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const pending = (query.data?.requests || []).filter((item) => item.pending);

  if (query.isPending && !query.data) {
    if (!showEmpty) return null;
    return (
      <section aria-label="人工协作提问">
        <QueryState loading />
      </section>
    );
  }

  if (!pending.length && !error && !query.error) {
    if (!showEmpty) return null;
    return (
      <section aria-label="人工协作提问" className="approval-empty">
        <h2>暂无待回复提问</h2>
      </section>
    );
  }

  async function cancelRequest(requestId: string) {
    if (readOnly || busyId) return;
    setBusyId(requestId);
    setError("");
    try {
      await send(path(`operator-requests/${encodeURIComponent(requestId)}/cancel`), "POST", {
        reason: "operator_cancelled",
      });
      await query.refetch();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section aria-label="人工协作提问">
      <QueryState error={query.error} retry={() => void query.refetch()} />
      {error && <Alert type="error" showIcon message={error} />}
      {pending.map((item) => {
        const badge = KIND_LABELS[item.kind] || { label: item.kind, color: "default" };
        return (
          <Alert
            key={item.request_id}
            type="warning"
            showIcon
            message={
              <Space wrap size="small">
                <Tag color={badge.color}>{badge.label}</Tag>
                <span>Step {item.step_id} 等待操作员回复</span>
                <span className="product-muted">
                  {formatDateTime(new Date(item.created_at * 1000).toISOString())}
                </span>
              </Space>
            }
            description={
              <Space direction="vertical" size="small" style={{ width: "100%" }}>
                <p className="prose" style={{ margin: 0 }}>{item.question}</p>
                {!readOnly && (
                  <Space wrap size="small">
                    <ActionForm
                      label="回复"
                      title={`回复 Step ${item.step_id}`}
                      path={path(`operator-requests/${encodeURIComponent(item.request_id)}/answer`)}
                      method="POST"
                      primary
                      fields={[
                        {
                          name: "answer",
                          label: "回复内容（验证码或决策结论）",
                          required: true,
                          multiline: true,
                        },
                      ]}
                      body={(v) => ({ answer: v.answer })}
                      onSuccess={() => void query.refetch()}
                    />
                    <Button
                      size="small"
                      disabled={busyId === item.request_id}
                      onClick={() => void cancelRequest(item.request_id)}
                    >
                      取消提问
                    </Button>
                  </Space>
                )}
              </Space>
            }
          />
        );
      })}
    </section>
  );
}

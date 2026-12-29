import { useState } from "react";
import { Button, Select, Tag } from "antd";
import { ReloadOutlined } from "@ant-design/icons";
import { projectPath, useResource } from "../lib/api";
import { formatDateTime } from "../shared/lib/time";
import type { Approval } from "../lib/types";
import { QueryState } from "../shared/components";
import { Pager } from "../shared/Pager";
import { PageHeading } from "../shared/PageHeading";

type Record = Approval & { decided_by: string };
const states = {
  pending: { label: "待审批", color: "default" },
  approved: { label: "已批准", color: "green" },
  consumed: { label: "已使用授权", color: "green" },
  denied: { label: "已拒绝", color: "red" },
  expired: { label: "已失效", color: "default" },
  cancelled: { label: "已取消", color: "default" },
};

export default function ApprovalHistory({
  id,
  active,
}: {
  id: string;
  active: boolean;
}) {
  const [filter, setFilter] = useState("all");
  const [offset, setOffset] = useState(0);
  const query = useResource<{ items: Record[]; has_more: boolean }>(
    projectPath(
      id,
      `approvals/history?status=${filter}&offset=${offset}&limit=20`,
    ),
    active && offset === 0,
  );
  const rows = query.data?.items || [];
  return (
    <div className="approvals-page">
      <div className="approvals-content">
        <PageHeading
          title="审批历史"
          actions={
            <Button
              icon={<ReloadOutlined />}
              loading={query.isFetching}
              onClick={() => void query.refetch()}
            >
              刷新
            </Button>
          }
        />
        <div className="approval-history-filter">
          <label htmlFor="approval-history-status">处理结果</label>
          <Select
            virtual={false}
            transitionName=""
            id="approval-history-status"
            value={filter}
            onChange={(value) => {
              setFilter(value);
              setOffset(0);
            }}
            options={[
              { value: "all", label: "全部结果" },
              { value: "approved", label: "已批准 / 已使用授权" },
              { value: "denied", label: "已拒绝" },
              { value: "expired", label: "已失效" },
              { value: "cancelled", label: "已取消" },
            ]}
          />
        </div>
        <QueryState
          loading={query.isPending}
          error={query.error}
          retry={() => void query.refetch()}
        />
        <div className="approval-queue">
          {rows.map((item) => (
            <article
              key={item.id}
              className="approval-history-card"
              aria-label={`${states[item.status].label}的命令`}
            >
              <div className="approval-history-heading">
                <Tag color={states[item.status].color}>
                  {states[item.status].label}
                </Tag>
                <code>{item.tool}</code>
                <time dateTime={item.created_at}>
                  {formatDateTime(item.created_at)}
                </time>
              </div>
              <pre tabIndex={0} aria-label="历史命令">
                <code>{item.command}</code>
              </pre>
              <div className="approval-history-audit">
                <span>审批人：{item.decided_by || "未记录"}</span>
                <span>
                  处理时间：
                  {item.decided_at ? formatDateTime(item.decided_at) : "未记录"}
                </span>
              </div>
              {item.note && (
                <p className="approval-history-note">备注：{item.note}</p>
              )}
              <details className="approval-metadata">
                <summary>查看审批详情</summary>
                <dl>
                  <dt>Run</dt>
                  <dd>{item.run_id}</dd>
                  <dt>Attempt</dt>
                  <dd>{item.attempt}</dd>
                  <dt>审批 ID</dt>
                  <dd>{item.id}</dd>
                  <dt>触发原因</dt>
                  <dd>{item.audit_reason || "未记录"}</dd>
                  <dt>Agent 说明</dt>
                  <dd>{item.rationale || "未记录"}</dd>
                  <dt>授权使用时间</dt>
                  <dd>
                    {item.consumed_at
                      ? formatDateTime(item.consumed_at)
                      : "未使用 / 未记录"}
                  </dd>
                </dl>
              </details>
            </article>
          ))}
        </div>
        {!query.isPending && !query.error && !rows.length && (
          <div className="approval-empty">
            <h2>暂无审批历史</h2>
          </div>
        )}
        {!query.error && (rows.length > 0 || offset > 0) && (
          <Pager
            summary={`第 ${offset / 20 + 1} 页`}
            back={{
              disabled: offset === 0 || query.isFetching,
              onClick: () => setOffset((value) => Math.max(0, value - 20)),
            }}
            forward={{
              disabled: !query.data?.has_more || query.isFetching,
              onClick: () => setOffset((value) => value + 20),
            }}
          />
        )}
      </div>
    </div>
  );
}

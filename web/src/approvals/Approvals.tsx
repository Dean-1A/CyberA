import { useEffect, useId, useRef, useState } from "react";
import {
  Alert,
  Button,
  Input,
  Modal,
  Segmented,
  Space,
  Typography,
  message,
} from "antd";
import ApprovalHistory from "./ApprovalHistory";
import { useNavigate } from "react-router-dom";
import { useUrlParams } from "../shared/lib/useUrlParams";
import { HeadingCount, PageHeading } from "../shared/PageHeading";
import {
  CheckOutlined,
  ClockCircleOutlined,
  CodeOutlined,
  ReloadOutlined,
} from "@ant-design/icons";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { projectPath, send, useResource } from "../lib/api";
import { formatDateTime } from "../shared/lib/time";
import type { Approval } from "../lib/types";
import { QueryState } from "../shared/components";
import ProjectLoginPanel from "../credentials/ProjectLoginPanel";
import OperatorRequestsPanel, {
  type OperatorRequest,
} from "../credentials/OperatorRequestsPanel";
import { loginProjectId } from "../credentials/login-browser";
import { projectLoginOptions } from "../credentials/project-login";
import "./approvals.css";

export type HitlTab = "pending" | "history" | "login" | "questions";

export function useHitlPendingSummary(
  id: string,
  {
    poll = false,
    hasApprovals = false,
    hasOperatorQuestions = false,
    hasLogin = false,
  }: {
    poll?: boolean;
    hasApprovals?: boolean;
    hasOperatorQuestions?: boolean;
    hasLogin?: boolean;
  },
) {
  const approvalsQuery = useResource<Approval[]>(
    projectPath(id, "approvals"),
    poll && hasApprovals,
    hasApprovals,
  );
  const questionsQuery = useResource<{ requests: OperatorRequest[] }>(
    projectPath(id, "operator-requests?pending_only=true"),
    poll && hasOperatorQuestions,
    hasOperatorQuestions,
  );
  const loginQuery = useQuery({
    ...projectLoginOptions(id, poll),
    enabled: hasLogin,
  });

  const approvalsCount = hasApprovals ? (approvalsQuery.data?.length ?? 0) : 0;
  const questionsCount = hasOperatorQuestions
    ? (questionsQuery.data?.requests || []).filter((item) => item.pending)
        .length
    : 0;
  const loginCount = hasLogin
    ? (loginQuery.data?.sessions || []).filter(
        (session) => loginProjectId(session) === id && session.human,
      ).length
    : 0;
  const total = approvalsCount + questionsCount + loginCount;
  const error =
    (hasApprovals && !!approvalsQuery.error) ||
    (hasOperatorQuestions && !!questionsQuery.error) ||
    (hasLogin && !!loginQuery.error);
  const recommendedTab: HitlTab =
    approvalsCount > 0
      ? "pending"
      : questionsCount > 0
        ? "questions"
        : loginCount > 0
          ? "login"
          : hasApprovals
            ? "pending"
            : hasLogin
              ? "login"
              : hasOperatorQuestions
                ? "questions"
                : "pending";

  return {
    approvalsCount,
    questionsCount,
    loginCount,
    total,
    error,
    recommendedTab,
  };
}

function ApprovalCard({
  item,
  now,
  blocked,
  busy,
  onDecide,
}: {
  item: Approval;
  now: number;
  blocked: boolean;
  busy: boolean;
  onDecide: (approved: boolean, note: string) => Promise<void>;
}) {
  const [confirming, setConfirming] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const noteId = useId();
  const headingId = useId();
  const remaining =
    Math.max(0, Math.ceil((Date.parse(item.expires_at) - now) / 1000)) || 0;
  const expired = remaining === 0 || item.status !== "pending";
  const unavailable = blocked || expired;
  useEffect(() => {
    if (unavailable) setConfirming(false);
  }, [unavailable]);

  async function decide(approved: boolean) {
    if (unavailable || busy || Date.parse(item.expires_at) <= Date.now())
      return;
    setError("");
    try {
      await onDecide(approved, note.trim());
      setConfirming(false);
    } catch (reason) {
      setConfirming(false);
      const text = reason instanceof Error ? reason.message : "";
      setError(
        text.includes("refresh the list")
          ? "申请已失效或已处理，请刷新。"
          : text && text !== "Failed to fetch"
            ? text
            : "处理失败，请刷新重试。",
      );
    }
  }

  return (
    <article
      className={`approval-card${expired ? " is-expired" : ""}`}
      aria-labelledby={headingId}
    >
      <div className="approval-card-heading">
        <h2 id={headingId}>
          <CodeOutlined /> <span>{item.tool}</span>
          <span className="approval-command-label mono">{item.id}</span>
        </h2>
        <span
          className={`approval-deadline${remaining <= 60 ? " is-urgent" : ""}`}
          title={formatDateTime(item.expires_at)}
        >
          <ClockCircleOutlined />{" "}
          {expired
            ? "已失效"
            : `${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, "0")}`}
        </span>
      </div>
      <div className="approval-code">
        <div className="approval-code-caption">
          <span>命令</span>
          <Typography.Text
            copyable={{ text: item.command, tooltips: ["复制", "已复制"] }}
          >
            复制
          </Typography.Text>
        </div>
        <pre tabIndex={0} aria-label="待执行命令">
          <code>{item.command}</code>
        </pre>
      </div>
      {(item.audit_reason || item.rationale) && (
        <div className="approval-context">
          {item.audit_reason && (
            <div>
              <h3>审计分析</h3>
              <p>{item.audit_reason}</p>
            </div>
          )}
          {item.rationale && (
            <div>
              <h3>Agent 说明</h3>
              <p>{item.rationale}</p>
            </div>
          )}
        </div>
      )}
      <details className="approval-metadata">
        <summary>运行信息</summary>
        <dl>
          <dt>Run</dt>
          <dd>{item.run_id}</dd>
          <dt>Attempt</dt>
          <dd>{item.attempt}</dd>
          <dt>申请时间</dt>
          <dd>{formatDateTime(item.created_at)}</dd>
          <dt>审批 ID</dt>
          <dd>{item.id}</dd>
        </dl>
      </details>
      <div className="approval-card-footer">
        {error && <Alert type="error" showIcon message={error} />}
        {expired ? (
          <p className="approval-expired-hint">已失效</p>
        ) : (
          <div
            className={`approval-decision${confirming ? " is-confirming" : ""}`}
          >
            <Input
              id={noteId}
              aria-label="备注"
              value={note}
              onChange={(event) => setNote(event.target.value)}
              maxLength={2048}
              disabled={busy}
              placeholder="备注（选填）"
              style={{ flex: 1, minWidth: 160 }}
            />
            <div className="approval-buttons">
              {confirming ? (
                <>
                  <Button
                    type="primary"
                    icon={<CheckOutlined />}
                    disabled={unavailable}
                    loading={busy}
                    onClick={() => void decide(true)}
                  >
                    确认批准
                  </Button>
                  <Button disabled={busy} onClick={() => setConfirming(false)}>
                    取消
                  </Button>
                </>
              ) : (
                <>
                  <Button
                    danger
                    loading={busy}
                    disabled={unavailable || busy}
                    onClick={() => void decide(false)}
                  >
                    拒绝
                  </Button>
                  <Button
                    type="primary"
                    disabled={unavailable || busy}
                    onClick={() => setConfirming(true)}
                  >
                    批准一次
                  </Button>
                </>
              )}
            </div>
          </div>
        )}
      </div>
    </article>
  );
}

export function ApprovalPrompt({
  id,
  active,
  enabled,
}: {
  id: string;
  active: boolean;
  enabled: boolean;
}) {
  const query = useResource<Approval[]>(
    projectPath(id, "approvals"),
    enabled && active,
    enabled,
  );
  const navigate = useNavigate();
  const [notices, noticeHolder] = message.useMessage();
  const [selected, setSelected] = useState<string>();
  const [dismissed, setDismissed] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const rows = query.data || [];
  const pending = rows.filter(
    (item) =>
      item.status === "pending" && Date.parse(item.expires_at) > Date.now(),
  );
  useEffect(() => {
    if (!enabled || !active || query.error || busy) return;
    if (selected && !rows.some((item) => item.id === selected)) {
      setDismissed((previous) => [
        ...new Set([...previous, selected, ...rows.map((item) => item.id)]),
      ]);
      setSelected(undefined);
    } else if (!selected) {
      const next = rows.find(
        (item) =>
          !dismissed.includes(item.id) &&
          item.status === "pending" &&
          Date.parse(item.expires_at) > Date.now(),
      );
      if (next) setSelected(next.id);
    }
  }, [enabled, active, query.error, query.data, selected, dismissed, busy]);

  function defer() {
    setDismissed((previous) => [
      ...new Set([
        ...previous,
        ...rows.map((item) => item.id),
        ...(selected ? [selected] : []),
      ]),
    ]);
    setSelected(undefined);
  }

  return (
    <>
      {noticeHolder}
      <Modal
        className="approval-prompt"
        title="命令审批"
        open={enabled && active && !!selected}
        width={820}
        footer={null}
        destroyOnHidden
        transitionName=""
        maskTransitionName=""
        maskClosable={false}
        closable={!busy}
        keyboard={!busy}
        onCancel={() => {
          if (!busy) defer();
        }}
      >
        <div className="approval-prompt-intro">
          <span />
          <Button
            type="link"
            disabled={busy}
            onClick={() => {
              defer();
              navigate(`/projects/${id}/approvals`);
            }}
          >
            全部审批（{pending.length}）
          </Button>
        </div>
        {selected && (
          <ApprovalInbox
            key={selected}
            id={id}
            active={active}
            poll={enabled && active}
            itemId={selected}
            onBusyChange={setBusy}
            onResolved={(approved) => {
              defer();
              void notices.success(approved ? "已批准" : "已拒绝", 4);
            }}
          />
        )}
      </Modal>
    </>
  );
}

export default function Approvals({
  id,
  active,
  readOnly = false,
  poll = false,
  hasApprovals = true,
  hasOperatorQuestions = true,
  hasLogin = true,
  embedded = false,
  initialTab,
}: {
  id: string;
  active: boolean;
  readOnly?: boolean;
  poll?: boolean;
  hasApprovals?: boolean;
  hasOperatorQuestions?: boolean;
  hasLogin?: boolean;
  embedded?: boolean;
  initialTab?: HitlTab;
}) {
  const [params, setUrl] = useUrlParams();
  const fallbackTab: HitlTab = hasApprovals
    ? "pending"
    : hasLogin
      ? "login"
      : hasOperatorQuestions
        ? "questions"
        : "pending";
  const [localTab, setLocalTab] = useState<HitlTab>(initialTab || fallbackTab);
  useEffect(() => {
    if (embedded && initialTab) setLocalTab(initialTab);
  }, [embedded, initialTab]);
  const rawTab = embedded ? localTab : params.get("tab");
  const section: HitlTab =
    rawTab === "login"
      ? hasLogin
        ? "login"
        : fallbackTab
      : rawTab === "questions"
        ? hasOperatorQuestions
          ? "questions"
          : fallbackTab
        : rawTab === "history"
          ? hasApprovals
            ? "history"
            : fallbackTab
          : rawTab === "pending"
            ? hasApprovals
              ? "pending"
              : fallbackTab
            : fallbackTab;
  const topSection =
    section === "login" || section === "questions" ? section : "approvals";
  const setSection = (next: HitlTab) => {
    if (embedded) setLocalTab(next);
    else setUrl({ tab: next });
  };
  const shouldPoll = poll && !readOnly;

  return (
    <div className={`approvals-workspace${embedded ? " is-embedded" : ""}`}>
      <nav className="approvals-tabs" aria-label="人工协同视图">
        <Space wrap size={12}>
          <Segmented
            value={topSection}
            options={[
              ...(hasApprovals ? [{ value: "approvals", label: "命令审批" }] : []),
              ...(hasLogin ? [{ value: "login", label: "登录接管" }] : []),
              ...(hasOperatorQuestions
                ? [{ value: "questions", label: "人工提问" }]
                : []),
            ]}
            onChange={(value) =>
              setSection(
                value === "approvals" ? "pending" : (String(value) as HitlTab),
              )
            }
          />
          {topSection === "approvals" && (
            <Segmented
              size="small"
              value={section === "history" ? "history" : "pending"}
              options={[
                { value: "pending", label: "待审批" },
                { value: "history", label: "审批历史" },
              ]}
              onChange={(value) => setSection(String(value) as HitlTab)}
            />
          )}
        </Space>
      </nav>
      {section === "login" ? (
        <div className="approvals-page">
          <div className="approvals-content">
            <ProjectLoginPanel
              projectId={id}
              readOnly={readOnly}
              poll={shouldPoll}
              showEmpty
            />
          </div>
        </div>
      ) : section === "questions" ? (
        <div className="approvals-page">
          <div className="approvals-content">
            <OperatorRequestsPanel
              projectId={id}
              poll={shouldPoll}
              readOnly={readOnly}
              showEmpty
            />
          </div>
        </div>
      ) : section === "history" ? (
        <ApprovalHistory key={id} id={id} active={active} />
      ) : (
        <ApprovalInbox key={id} id={id} active={active} poll={shouldPoll} />
      )}
    </div>
  );
}

function ApprovalInbox({
  id,
  active,
  poll = true,
  itemId,
  onResolved,
  onBusyChange,
}: {
  id: string;
  active: boolean;
  poll?: boolean;
  itemId?: string;
  onResolved?: (approved: boolean) => void;
  onBusyChange?: (busy: boolean) => void;
}) {
  const path = projectPath(id, "approvals");
  const query = useResource<Approval[]>(path, poll);
  const cache = useQueryClient();
  const [operator, setOperator] = useState("");
  const operatorId = useId();
  const [busyId, setBusyId] = useState<string>();
  const submitting = useRef(false);
  const [resolved, setResolved] = useState<string[]>([]);
  const [receipt, setReceipt] = useState<{
    approved: boolean;
    command: string;
  }>();
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const rows = (query.data || []).filter(
    (item) => !resolved.includes(item.id) && (!itemId || item.id === itemId),
  );
  const pending = rows.filter(
    (item) => item.status === "pending" && Date.parse(item.expires_at) > now,
  ).length;

  async function decide(item: Approval, approved: boolean, note: string) {
    if (
      submitting.current ||
      !active ||
      query.error ||
      item.status !== "pending" ||
      !(Date.parse(item.expires_at) > Date.now())
    )
      return;
    submitting.current = true;
    setBusyId(item.id);
    onBusyChange?.(true);
    try {
      await send<Approval>(
        projectPath(id, `approvals/${encodeURIComponent(item.id)}/decision`),
        "POST",
        { approved, decided_by: operator.trim() || "未填写", note },
      );
      setResolved((previous) => [...previous, item.id]);
      setReceipt({ approved, command: item.command });
      onResolved?.(approved);
    } finally {
      await cache.invalidateQueries({
        predicate: ({ queryKey }) =>
          typeof queryKey[0] === "string" &&
          queryKey[0].startsWith(projectPath(id) + "/"),
      });
      submitting.current = false;
      setBusyId(undefined);
      onBusyChange?.(false);
    }
  }

  return (
    <div className="approvals-page">
      <div className="approvals-content">
        {!itemId && (
          <PageHeading
            title={
              <>
                命令审批 <HeadingCount>{pending}</HeadingCount>
              </>
            }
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
        )}
        {receipt && (
          <div
            className={`approval-receipt${receipt.approved ? "" : " is-denied"}`}
            role="status"
          >
            <CheckOutlined />
            <div>
              <strong>{receipt.approved ? "已批准" : "已拒绝"}</strong>
              <code>{receipt.command}</code>
            </div>
            <Button
              type="text"
              aria-label="关闭操作回执"
              onClick={() => setReceipt(undefined)}
            >
              关闭
            </Button>
          </div>
        )}
        <QueryState
          loading={query.isPending}
          error={query.error}
          retry={() => void query.refetch()}
        />
        {!active && <Alert type="info" showIcon message="项目未运行" />}
        {query.error && rows.length > 0 && (
          <Alert type="warning" showIcon message="列表同步失败，请刷新" />
        )}
        {rows.length > 0 && (
          <>
            <div className="approval-reviewer">
              <div>
                <label htmlFor={operatorId}>审批人</label>
                <Input
                  id={operatorId}
                  value={operator}
                  onChange={(event) => setOperator(event.target.value)}
                  maxLength={256}
                  disabled={!!busyId}
                  placeholder="选填"
                  autoComplete="off"
                />
              </div>
            </div>
            <div className="approval-queue">
              {rows.map((item) => (
                <ApprovalCard
                  key={`${id}:${item.id}:${item.run_id}:${item.attempt}:${item.command}:${item.expires_at}`}
                  item={item}
                  now={now}
                  blocked={
                    !active || !!query.error || (!!busyId && busyId !== item.id)
                  }
                  busy={busyId === item.id}
                  onDecide={(approved, note) => decide(item, approved, note)}
                />
              ))}
            </div>
          </>
        )}
        {!query.isPending && !query.error && rows.length === 0 && (
          <section className="approval-empty">
            <h2>暂无待审批命令</h2>
          </section>
        )}
      </div>
    </div>
  );
}

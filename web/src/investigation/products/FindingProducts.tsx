import { useEffect, useState, type ReactNode } from "react";
import { Alert, Button, Empty, Grid, Input, Select, Space, Tag } from "antd";
import { SearchOutlined } from "@ant-design/icons";
import { useQueryClient } from "@tanstack/react-query";
import { api, projectPath, send, useResource } from "../../lib/api";
import { severityLabels } from "../../domain/status";
import { DownloadButton, QueryState, Row, Rows } from "../../shared/components";
import { formatDateTime } from "../../shared/lib/time";
import { NumberedPager } from "../../shared/Pager";
import { DataTable } from "../../shared/DataTable";
import { ListToolbar } from "../../shared/PageHeading";
import { InspectorHead, InspectorSection } from "../../shared/InspectorParts";
import type {
  FindingDetail,
  FindingHumanReview,
  FindingTraffic,
  HumanReviewStatus,
  Occurrence,
  PoeLevel,
  ProductFinding,
  ProjectOutcome,
  VerificationStatus,
} from "./types";
import { urlQuery, type ProductContext } from "./productParts";

const TRAFFIC_ROLES: Record<FindingTraffic["role"], string> = {
  baseline: "正常对照",
  proof: "漏洞证明",
  verification: "补充验证",
  supporting: "辅助证据",
};
const VERIFICATION_STATUS: Record<
  VerificationStatus,
  { label: string; color?: string }
> = {
  verified: { label: "已验证", color: "green" },
  unverified: { label: "未验证", color: "gold" },
  blocked: { label: "验证受阻", color: "orange" },
  not_assessed: { label: "未评估" },
  false_positive: { label: "误报" },
};
const HUMAN_REVIEW_META: Record<
  HumanReviewStatus,
  { label: string; color?: string }
> = {
  pending: { label: "待复核", color: "gold" },
  confirmed: { label: "已确认", color: "green" },
  rejected: { label: "已驳回", color: "red" },
  needs_more_evidence: { label: "需补证", color: "orange" },
};
const POE_LEVELS: Record<PoeLevel, string> = {
  0: "无实证",
  1: "报错、时序或响应差异",
  2: "结构化操纵（布尔、UNION、解析差异等）",
  3: "取出真实数据",
  4: "严重影响（管理员凭据、RCE 等）",
};
const verificationTag = (status: VerificationStatus) => (
  <Tag color={VERIFICATION_STATUS[status].color}>
    {VERIFICATION_STATUS[status].label}
  </Tag>
);

export function humanReviewTag(status?: HumanReviewStatus) {
  const key: HumanReviewStatus = status && status in HUMAN_REVIEW_META ? status : "pending";
  const meta = HUMAN_REVIEW_META[key];
  return <Tag color={meta.color}>{meta.label}</Tag>;
}

export function latestFindingReview(
  outcomes: ProjectOutcome[] | undefined,
  findingId: number | string,
): FindingHumanReview | undefined {
  if (!outcomes?.length) return undefined;
  const latest = outcomes[outcomes.length - 1];
  return latest?.finding_reviews?.[String(findingId)]?.human_review;
}

export async function markFindingEvidenceViewed(
  projectId: string,
  findingId: number,
  viewer = "operator",
) {
  return send<ProjectOutcome>(
    projectPath(projectId, "outcomes/evidence-viewed"),
    "POST",
    { finding_id: findingId, viewer },
  );
}

export async function submitFindingHumanReview(
  projectId: string,
  findingId: number,
  status: Exclude<HumanReviewStatus, "pending">,
  options: {
    note?: string;
    reviewer?: string;
  } = {},
) {
  const reviewer = options.reviewer || "operator";
  return send<ProjectOutcome>(
    projectPath(projectId, "outcomes/human-review"),
    "POST",
    {
      finding_id: findingId,
      reviewer,
      status,
      note: options.note?.trim() || "",
      require_evidence_first: true,
    },
  );
}

export function FindingHumanReviewControls({
  projectId,
  findingId,
  review,
  hasOutcome,
  outcomesError,
  onRetryOutcomes,
  readOnly = false,
  onUpdated,
}: {
  projectId: string;
  findingId: number;
  review?: FindingHumanReview;
  hasOutcome: boolean;
  outcomesError?: Error | null;
  onRetryOutcomes?: () => void;
  readOnly?: boolean;
  onUpdated: () => void;
}) {
  const [note, setNote] = useState(review?.note || "");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    setNote(review?.note || "");
    setError("");
  }, [findingId, review?.decided_at, review?.note]);

  const baseDisabled = readOnly || !!busy || !hasOutcome || !!outcomesError;
  const evidenceViewed = Boolean(review?.evidence_viewed_first);
  const decisionDisabled = baseDisabled || !evidenceViewed;

  const markViewed = async () => {
    if (baseDisabled) return;
    setBusy("evidence");
    setError("");
    try {
      await markFindingEvidenceViewed(projectId, findingId);
      onUpdated();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const submit = async (status: Exclude<HumanReviewStatus, "pending">) => {
    if (decisionDisabled) return;
    setBusy(status);
    setError("");
    try {
      await submitFindingHumanReview(projectId, findingId, status, {
        note,
      });
      onUpdated();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <InspectorSection
      title="人工复核"
      extra={
        <Space size={4}>
          {evidenceViewed && <Tag color="blue">已阅证据</Tag>}
          {humanReviewTag(review?.status)}
        </Space>
      }
    >
      <Space direction="vertical" size={8} style={{ width: "100%" }}>
        <QueryState error={outcomesError} retry={onRetryOutcomes} />
        {review?.decided_at && (
          <Rows>
            <Row label="复核人">{review.reviewer || "operator"}</Row>
            <Row label="时间">{formatDateTime(review.decided_at)}</Row>
          </Rows>
        )}
        <Input
          aria-label="复核备注"
          placeholder="备注（选填）"
          value={note}
          disabled={baseDisabled}
          onChange={(event) => setNote(event.target.value)}
        />
        <Space wrap size={6}>
          {!evidenceViewed && (
            <Button
              size="small"
              loading={busy === "evidence"}
              disabled={baseDisabled}
              onClick={() => void markViewed()}
            >
              已阅证据
            </Button>
          )}
          <Button
            size="small"
            type="primary"
            loading={busy === "confirmed"}
            disabled={decisionDisabled}
            title={!evidenceViewed ? "请先点击「已阅证据」" : undefined}
            onClick={() => void submit("confirmed")}
          >
            确认
          </Button>
          <Button
            size="small"
            danger
            loading={busy === "rejected"}
            disabled={decisionDisabled}
            title={!evidenceViewed ? "请先点击「已阅证据」" : undefined}
            onClick={() => void submit("rejected")}
          >
            驳回
          </Button>
          <Button
            size="small"
            loading={busy === "needs_more_evidence"}
            disabled={decisionDisabled}
            title={!evidenceViewed ? "请先点击「已阅证据」" : undefined}
            onClick={() => void submit("needs_more_evidence")}
          >
            补证
          </Button>
        </Space>
        {error && <Alert type="error" showIcon message={error} />}
      </Space>
    </InspectorSection>
  );
}

function FindingProof({ finding }: { finding: ProductFinding }) {
  return (
    <>
      {verificationTag(finding.verification_status)}
      <span className="product-muted">L{finding.poe_level}</span>
    </>
  );
}

/** The findings view: report list canvas and the selected finding's evidence. */
export function useFindingProducts(
  ctx: ProductContext,
  findingMode: boolean,
  poll: boolean,
  assetLink: (asset: string) => ReactNode,
  readOnly = false,
) {
  const { id, params, update, reveal, stepLink, factLink } = ctx;
  const queries = useQueryClient();
  const query = params.get("query") || "";
  const phone = Grid.useBreakpoint().md === false;
  const path = (suffix: string) => projectPath(id, suffix);
  const severity = params.get("severity") || undefined;
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const findingFilter = urlQuery({ query, severity });
  const findingPage = useResource<ProductFinding[]>(
    path(`findings?${findingFilter}&offset=${offset}&limit=25`),
    poll,
    findingMode,
  );
  const findingTotal = useResource<{ total: number }>(
    path(`findings/summary?${findingFilter}`),
    poll,
    findingMode,
  );
  const outcomesQuery = useResource<{ items: ProjectOutcome[] }>(
    path("outcomes"),
    poll,
    findingMode,
  );
  const outcomes = outcomesQuery.data?.items;
  const hasOutcome = Boolean(outcomes && outcomes.length > 0);
  const findingId = params.get("finding") || findingPage.data?.[0]?.id;
  const findingQuery = useResource<FindingDetail>(
    path(`findings/${encodeURIComponent(findingId || "")}`),
    poll,
    findingMode && !!findingId,
  );
  const occurrenceQuery = useResource<{
    items: Occurrence[];
    next_offset: number | null;
  }>(
    path(`findings/${encodeURIComponent(findingId || "")}/occurrences`),
    poll,
    findingMode && !!findingId,
  );

  const reports = (
    <section className="product-list product-reports surface-panel">
      <ListToolbar title="发现" count={findingTotal.data?.total}>
        <Input
          aria-label="搜索发现"
          allowClear
          prefix={<SearchOutlined />}
          placeholder="搜索漏洞"
          value={query}
          onChange={(e) =>
            update({ query: e.target.value, offset: undefined }, true)
          }
        />
        <Select
          aria-label="严重度"
          value={severity || "all"}
          onChange={(value) =>
            update({
              severity: value === "all" ? undefined : value,
              offset: undefined,
            })
          }
          options={[
            { value: "all", label: "全部级别" },
            ...["critical", "high", "medium", "low"].map((value) => ({
              value,
              label: severityLabels[value],
            })),
          ]}
        />
      </ListToolbar>
      <QueryState
        loading={findingPage.isPending}
        error={findingPage.error || findingTotal.error}
        retry={() => {
          void findingPage.refetch();
          void findingTotal.refetch();
        }}
      />
      <QueryState
        error={outcomesQuery.error}
        retry={() => void outcomesQuery.refetch()}
      />
      {findingPage.data && !findingPage.error && (
        <DataTable<ProductFinding>
          rowKey="id"
          selectedKey={findingId}
          dataSource={findingPage.data}
          onRow={(f) => ({
            onClick: () => reveal({ finding: String(f.id) }),
          })}
          locale={{ emptyText: "暂无发现" }}
          columns={[
            {
              title: "级别",
              key: "severity",
              width: phone ? 76 : 84,
              render: (_, f) => (
                <Tag
                  color={
                    f.severity === "critical" || f.severity === "high"
                      ? "red"
                      : "orange"
                  }
                >
                  {severityLabels[f.severity] || f.severity}
                </Tag>
              ),
            },
            {
              title: "标题",
              key: "title",
              render: (_, f) => (
                <button
                  className="product-row-link"
                  onClick={() => reveal({ finding: String(f.id) })}
                >
                  <b>{f.title}</b>
                  <small>
                    #{f.id} · {f.threat_class}
                  </small>
                  {phone && (
                    <span className="product-row-meta">
                      <FindingProof finding={f} />
                      {hasOutcome &&
                        humanReviewTag(latestFindingReview(outcomes, f.id)?.status)}
                    </span>
                  )}
                </button>
              ),
            },
            ...(phone
              ? []
              : [
                  {
                    title: "实证",
                    key: "verification",
                    width: 110,
                    render: (_: unknown, f: ProductFinding) => (
                      <FindingProof finding={f} />
                    ),
                  },
                  {
                    title: "复核",
                    key: "review",
                    width: 88,
                    render: (_: unknown, f: ProductFinding) =>
                      humanReviewTag(latestFindingReview(outcomes, f.id)?.status),
                  },
                ]),
          ]}
        />
      )}
      <NumberedPager
        summary=""
        offset={offset}
        pageSize={25}
        total={findingTotal.data?.total}
        onOffset={(next) => update({ offset: String(next) })}
      />
    </section>
  );

  const finding = findingQuery.data;
  const context = finding?.investigation_context;
  const selectedReview = finding
    ? latestFindingReview(outcomes, finding.id)
    : undefined;
  const inspect = (
    <>
      <QueryState
        loading={!!findingId && findingQuery.isPending}
        error={findingQuery.error}
        retry={() => void findingQuery.refetch()}
      />
      {!findingId && (
        <Empty description="未选择发现" image={Empty.PRESENTED_IMAGE_SIMPLE} />
      )}
      {finding && context && !findingQuery.error && (
        <>
          <InspectorHead
            tags={
              <>
                <span className="fact-id-badge">Finding #{finding.id}</span>
                {verificationTag(context.verification_status)}
                <Tag>poe L{context.poe_level}</Tag>
                {humanReviewTag(selectedReview?.status)}
              </>
            }
            title={finding.title}
          />
          <FindingHumanReviewControls
            projectId={id}
            findingId={finding.id}
            review={selectedReview}
            hasOutcome={hasOutcome}
            outcomesError={outcomesQuery.error}
            onRetryOutcomes={() => void outcomesQuery.refetch()}
            readOnly={readOnly}
            onUpdated={() => {
              void outcomesQuery.refetch();
              void queries.invalidateQueries({
                queryKey: [projectPath(id)],
                exact: true,
              });
            }}
          />
          <InspectorSection title="基本信息">
            <Rows>
              <Row label="威胁类型">{finding.threat_class}</Row>
              <Row label="严重度">
                {severityLabels[finding.severity] || finding.severity}
              </Row>
              <Row label="CWE" mono>
                {context.cwe_ids.join(" · ") || "—"}
              </Row>
              <Row label="位置" mono>
                {context.location}
              </Row>
              <Row label="目标版本" mono>
                {context.target_revision}
              </Row>
            </Rows>
          </InspectorSection>
          <InspectorSection title="机理">
            <p>{context.mechanism}</p>
          </InspectorSection>
          <InspectorSection title="前提">
            <p>{context.preconditions}</p>
          </InspectorSection>
          <InspectorSection title="实证">
            <p>
              L{context.poe_level} · {POE_LEVELS[context.poe_level]}
            </p>
            {context.verification_downgrade && (
              <Alert
                type="warning"
                showIcon
                message="平台已降级为未验证"
                description={context.verification_downgrade}
              />
            )}
            {context.verification_note && <p>{context.verification_note}</p>}
            {context.evidence_quotes.map((quote, i) => (
              <div key={i} className="product-evidence">
                <b>
                  {quote.source === "fact" ? (
                    factLink(quote.ref)
                  ) : (
                    <span className="mono">{quote.ref}</span>
                  )}
                  {!quote.matched && (
                    <span className="product-muted"> · 未逐字命中所引证据</span>
                  )}
                </b>
                <pre>{quote.quote}</pre>
              </div>
            ))}
          </InspectorSection>
          <InspectorSection title="受影响资产">
            {context.asset_ids.length ? (
              context.asset_ids.map(assetLink)
            ) : (
              <span className="product-muted">—</span>
            )}
          </InspectorSection>
          <InspectorSection title="复现步骤">
            <ol>
              {context.reproduction_steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </InspectorSection>
          <InspectorSection title="证据快照">
            {context.evidence.map((fact) => (
              <div key={fact.id} className="product-evidence">
                <b>{fact.claim}</b>
                {factLink(fact.id)}
                <pre>{fact.evidence}</pre>
              </div>
            ))}
          </InspectorSection>
          {!!finding.traffic_evidence?.length && (
            <InspectorSection title="相关流量">
              {finding.traffic_evidence.map((item) => (
                <div key={item.traffic_id} className="product-evidence">
                  <b>
                    {item.position}. <Tag>{TRAFFIC_ROLES[item.role]}</Tag>
                    {item.method} {item.url} · {item.status || "无响应"}
                  </b>
                  {item.note && <p>{item.note}</p>}
                  {item.error ? (
                    <p className="product-muted">{item.error}</p>
                  ) : (
                    <>
                      <pre>
                        {item.request}
                        {item.request_truncated && "\n…（完整内容见报告导出）"}
                      </pre>
                      <pre>
                        {item.response}
                        {item.response_truncated && "\n…（完整内容见报告导出）"}
                      </pre>
                    </>
                  )}
                </div>
              ))}
            </InspectorSection>
          )}
          {!!finding.followup_steps?.length && (
            <InspectorSection title="后续验证">
              {finding.followup_steps.map((step) => (
                <div key={step.step_id}>
                  {stepLink(step.step_id, step.step_id)} · {step.question}
                  <p>
                    {step.conclusion || (step.closed ? "已结束" : "等待中")}
                  </p>
                  {step.fact_ids.map((fid) => (
                    <span key={fid}>{factLink(fid)} </span>
                  ))}
                </div>
              ))}
            </InspectorSection>
          )}
          <InspectorSection title="来源">
            {stepLink(
              context.intent_id,
              `Step ${context.intent_id} · 执行轨迹`,
            )}
            <p className="product-muted">
              {context.run_id} · attempt {context.attempt}
            </p>
            <QueryState error={occurrenceQuery.error} />
            {occurrenceQuery.data?.items.map((item) => (
              <p className="product-muted" key={item.id}>
                {formatDateTime(item.created_at)} · {stepLink(item.intent_id)} ·
                attempt {item.attempt}
              </p>
            ))}
          </InspectorSection>
          <DownloadButton
            filename={`finding-${finding.id}.md`}
            load={() => api<string>(path(`findings/${finding.id}/report`))}
          >
            导出 MD
          </DownloadButton>
        </>
      )}
    </>
  );
  return {
    reports,
    inspect,
    requests: [
      findingPage,
      findingTotal,
      outcomesQuery,
      findingQuery,
      occurrenceQuery,
    ],
  };
}

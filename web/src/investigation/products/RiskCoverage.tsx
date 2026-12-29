import { Link } from "react-router-dom";
import { Button } from "antd";
import type { Detail, RiskCoverageCounts } from "../../lib/types";
import { activeGoal } from "../../domain/logic";
import { Row, Rows } from "../../shared/components";
import { InspectorSection } from "../../shared/InspectorParts";
import { formatDateTime } from "../../shared/lib/time";
import type { RiskCoverageEntry } from "./types";

export const riskAreaLabels: Record<string, string> = {
  injection: "注入",
  access_control: "越权",
  authn: "认证",
  ssrf: "SSRF",
  file_upload: "文件上传",
  xss: "XSS",
  csrf: "CSRF",
  open_redirect: "开放重定向",
  info_disclosure: "信息泄露",
  business_logic: "业务逻辑",
  deserialization: "反序列化",
  path_traversal: "路径穿越",
  crypto_weakness: "密码与签名",
  memory_corruption: "内存破坏",
};
const outcomeLabels: Record<string, string> = {
  reported: "已报告",
  no_issue_found: "未发现",
  ruled_out: "已排除",
  not_applicable: "不适用",
  needs_followup: "待跟进",
};
const gapLabels: Record<string, string> = {
  no_evidence: "未发现但缺少依据",
  no_reason: "排除或不适用但缺少理由",
};
export const riskFilters = {
  recorded: "已登记",
  gaps: "有缺口",
};

const areaLabel = (area: string) => riskAreaLabels[area] || area;
/** The open item an entry leaves, matching the server's gap count. */
const entryGap = (entry: RiskCoverageEntry) =>
  entry.gap
    ? gapLabels[entry.gap] || entry.gap
    : entry.outcome === "needs_followup"
      ? entry.reason || "待跟进"
      : null;

export function RiskCell({ entries }: { entries?: RiskCoverageEntry[] }) {
  if (!entries?.length) return <span className="product-muted">未登记</span>;
  const gaps = entries.filter(entryGap);
  return (
    <div className="ledger-review-cell">
      <span
        className={`ledger-reason ${gaps.length ? "is-open" : "is-mapped"}`}
      >
        {entries.length} 类{gaps.length ? `，${gaps.length} 项缺口` : ""}
      </span>
      {gaps.length > 0 && (
        <span
          className="ledger-gap-line"
          title={gaps.map((entry) => areaLabel(entry.risk_area)).join("、")}
        >
          {gaps.map((entry) => areaLabel(entry.risk_area)).join("、")}
        </span>
      )}
    </div>
  );
}

export function RiskCoverageDetails({
  entries,
  data,
}: {
  entries?: RiskCoverageEntry[];
  data: Detail;
}) {
  const projectId = data.project.id;
  const gaps = (entries || []).filter(entryGap);
  return (
    <>
      <InspectorSection title="风险覆盖">
        {entries?.length ? (
          <Rows>
            {entries.map((entry) => (
              <Row key={entry.risk_area} label={areaLabel(entry.risk_area)}>
                <span
                  className={`ledger-reason ${entryGap(entry) ? "is-open" : "is-mapped"}`}
                >
                  {outcomeLabels[entry.outcome] || entry.outcome}
                </span>{" "}
                {entry.evidence || entry.reason ? (
                  <span className="prose">
                    {entry.evidence || entry.reason}
                  </span>
                ) : null}{" "}
                <Link
                  className="ledger-fact-link"
                  to={`/projects/${projectId}/investigation?node=intent:${encodeURIComponent(entry.intent_id)}`}
                  title={formatDateTime(entry.created_at)}
                >
                  {entry.intent_id}
                </Link>
              </Row>
            ))}
          </Rows>
        ) : (
          <span className="product-muted">未登记</span>
        )}
      </InspectorSection>
      {gaps.length > 0 && (
        <InspectorSection title="缺口" className="ledger-review-gap">
          <Rows>
            {gaps.map((entry) => (
              <Row key={entry.risk_area} label={areaLabel(entry.risk_area)}>
                {entryGap(entry)}
              </Row>
            ))}
          </Rows>
        </InspectorSection>
      )}
    </>
  );
}

/** One line on how the project concluded and what is still uncovered. */
export function CompletionSummary({
  data,
  live,
  onShowGaps,
}: {
  data: Detail;
  /** Current ledger counts; the completion snapshot is as of completion. */
  live?: RiskCoverageCounts;
  onShowGaps: () => void;
}) {
  const completionId = activeGoal(data)?.achieved_via_intent_id;
  const snapshot = completionId
    ? data.intents?.find((intent) => intent.id === completionId)?.execution
        ?.completion?.risk_coverage
    : undefined;
  const status = data.project.status;
  const statusLabel =
    status === "completed"
      ? "已完成"
      : status === "timed_out"
        ? "已超时"
        : status === "failed"
          ? "未完成"
          : completionId
            ? "已提交结项"
            : "尚未结项";
  const counts = snapshot || live;
  const completeness = snapshot?.completeness;
  return (
    <section className="ledger-completion" aria-label="结项摘要">
      <div className="ledger-completion-head">
        <strong>结项摘要</strong>
        <span className="ledger-completion-status">{statusLabel}</span>
        {completeness && (
          <span
            className={
              completeness.complete ? "product-muted" : "ledger-mode-warning"
            }
          >
            {completeness.complete ? "完整" : "不完整"}（{completeness.label}）
          </span>
        )}
        {counts ? (
          <span
            className={counts.gaps ? "ledger-mode-warning" : "product-muted"}
          >
            {snapshot ? "" : "当前 "}
            {counts.gaps} 项风险覆盖缺口
          </span>
        ) : (
          <span className="product-muted">缺口尚未汇总</span>
        )}
        {snapshot && live && live.pk_max > snapshot.pk_max && (
          <span className="product-muted">结项后有新记录</span>
        )}
        {!!live?.gaps && (
          <Button type="link" size="small" onClick={onShowGaps}>
            查看缺口
          </Button>
        )}
      </div>
    </section>
  );
}

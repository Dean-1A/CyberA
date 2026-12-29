import { Alert, Button, Descriptions, Drawer, Space, Tag, Typography } from "antd";
import { ArrowRightOutlined } from "@ant-design/icons";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { api, projectPath } from "../../lib/api";
import type { EvidenceCard } from "../../lib/types";
import { QueryState } from "../../shared/components";

export interface EvidenceRef {
  kind: "finding" | "fact";
  id: string;
}

const VERIFICATION_LABELS: Record<string, { label: string; color: string }> = {
  verified: { label: "已验证", color: "green" },
  unverified: { label: "未验证", color: "gold" },
  blocked: { label: "验证受阻", color: "orange" },
  not_assessed: { label: "未评估", color: "default" },
  false_positive: { label: "已撤回（误报）", color: "red" },
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "magenta",
  high: "red",
  medium: "orange",
  low: "blue",
  info: "default",
};

const SEVERITY_LABELS: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

function renderArtifact(artifact: unknown, index: number) {
  if (typeof artifact === "string") {
    return (
      <div
        key={`${index}-${artifact}`}
        style={{
          padding: "6px 10px",
          border: "1px solid var(--line, #e5e7eb)",
          borderRadius: 6,
          wordBreak: "break-all",
        }}
      >
        <Typography.Text code>{artifact}</Typography.Text>
      </div>
    );
  }
  if (artifact && typeof artifact === "object" && !Array.isArray(artifact)) {
    const rec = artifact as Record<string, unknown>;
    const str = (v: unknown) =>
      typeof v === "string" && v.trim() ? v.trim() : undefined;
    const label = str(rec.label) || str(rec.name) || str(rec.title);
    const path = str(rec.path) || str(rec.file) || str(rec.url);
    const kind = str(rec.kind) || str(rec.type);
    const note = str(rec.description) || str(rec.note) || str(rec.summary);
    if (label || path || kind || note) {
      return (
        <div
          key={`${index}-${path || label || kind || "artifact"}`}
          style={{
            padding: "8px 10px",
            border: "1px solid var(--line, #e5e7eb)",
            borderRadius: 6,
          }}
        >
          <Space size={6} wrap>
            {kind && <Tag>{kind}</Tag>}
            {label && <Typography.Text strong>{label}</Typography.Text>}
            {path && (
              <Typography.Text code style={{ wordBreak: "break-all" }}>
                {path}
              </Typography.Text>
            )}
          </Space>
          {note && (
            <div style={{ marginTop: 4, color: "var(--muted)" }}>{note}</div>
          )}
        </div>
      );
    }
  }
  const fallback =
    artifact && typeof artifact === "object"
      ? JSON.stringify(artifact)
      : String(artifact);
  return (
    <div
      key={index}
      style={{
        padding: "6px 10px",
        border: "1px solid var(--line, #e5e7eb)",
        borderRadius: 6,
        wordBreak: "break-all",
      }}
    >
      <Typography.Text code>{fallback}</Typography.Text>
    </div>
  );
}

const PRE_STYLE: React.CSSProperties = {
  margin: "6px 0 0",
  padding: "10px 12px",
  borderRadius: 4,
  border: "1px solid var(--line, #e5e7eb)",
  background: "var(--bg-subtle, #f7f9fc)",
  fontSize: 12,
  lineHeight: 1.5,
  overflowX: "auto",
  whiteSpace: "pre-wrap",
  wordBreak: "break-word",
};

export function EvidenceCardContent({
  card,
  onJump,
}: {
  card: EvidenceCard;
  onJump: (path: string) => void;
}) {
  if (card.kind === "finding") {
    const verification = VERIFICATION_LABELS[card.verification_status] || {
      label: card.verification_status,
      color: "default",
    };
    const severityKey = card.severity.toLowerCase();
    return (
      <Space direction="vertical" size="middle" style={{ width: "100%" }}>
        <div>
          <Typography.Title level={5} style={{ margin: "0 0 8px" }}>
            Finding #{card.finding_id} · {card.title}
          </Typography.Title>
          <Space size={[6, 6]} wrap>
            <Tag color={SEVERITY_COLORS[severityKey] || "default"}>
              {SEVERITY_LABELS[severityKey] || card.severity.toUpperCase()}
            </Tag>
            <Tag>{card.threat_class}</Tag>
            <Tag>PoE L{card.poe_level}</Tag>
            <Tag color={verification.color}>{verification.label}</Tag>
            <Tag color={card.machine_reproduced ? "green" : "gold"}>
              {card.machine_reproduced ? "机器复现通过" : "未机器复现"}
            </Tag>
            {card.human_review_status === "confirmed" && (
              <Tag color="blue">人工已确认</Tag>
            )}
            {card.truncated && <Tag color="orange">内容已截断</Tag>}
            {card.missing_reason && <Tag color="red">存在证据缺失</Tag>}
          </Space>
        </div>

        {card.missing_reason && (
          <Alert
            type="warning"
            showIcon
            message="证据完整性提示"
            description={card.missing_reason}
          />
        )}

        <Descriptions column={1} size="small" bordered>
          {card.location && (
            <Descriptions.Item label="位置">{card.location}</Descriptions.Item>
          )}
          {card.risk_summary && (
            <Descriptions.Item label="风险摘要">{card.risk_summary}</Descriptions.Item>
          )}
          {card.mechanism && (
            <Descriptions.Item label="成因机制">{card.mechanism}</Descriptions.Item>
          )}
          {card.verification_note && (
            <Descriptions.Item label="验证说明">
              {card.verification_note}
            </Descriptions.Item>
          )}
          {card.cwe_ids.length > 0 && (
            <Descriptions.Item label="CWE">
              {card.cwe_ids.join("、")}
            </Descriptions.Item>
          )}
          {card.asset_ids.length > 0 && (
            <Descriptions.Item label="关联资产">
              {card.asset_ids.join("、")}
            </Descriptions.Item>
          )}
        </Descriptions>

        <section aria-label="关联事实证据">
          <Typography.Text strong>
            支撑事实（{card.facts.length}）
          </Typography.Text>
          {card.facts.length === 0 ? (
            <p className="product-muted">未关联支撑事实。</p>
          ) : (
            <Space direction="vertical" size="small" style={{ width: "100%", marginTop: 8 }}>
              {card.facts.map((fact) => (
                <div
                  key={fact.fact_id}
                  style={{
                    padding: 10,
                    border: "1px solid var(--line, #e5e7eb)",
                    borderRadius: 6,
                  }}
                >
                  <Space size={6} wrap>
                    <Typography.Text strong>{fact.fact_id}</Typography.Text>
                    {fact.withdrawn && <Tag color="red">已撤回</Tag>}
                    {fact.truncated && <Tag color="orange">已截断</Tag>}
                    {fact.missing_reason && (
                      <Tag color="red">{fact.missing_reason}</Tag>
                    )}
                  </Space>
                  {fact.claim && (
                    <div style={{ marginTop: 4 }}>{fact.claim}</div>
                  )}
                  {fact.withdrawn_reason && (
                    <div style={{ marginTop: 4, color: "var(--muted)" }}>
                      撤回原因：{fact.withdrawn_reason}
                    </div>
                  )}
                  {fact.evidence && <pre style={PRE_STYLE}>{fact.evidence}</pre>}
                </div>
              ))}
            </Space>
          )}
        </section>

        <section aria-label="绑定流量快照">
          <Typography.Text strong>
            录制流量快照（{card.traffic_snapshots.length}）
          </Typography.Text>
          {card.traffic_snapshots.length === 0 ? (
            <p className="product-muted">未绑定录制流量快照。</p>
          ) : (
            <Space direction="vertical" size="small" style={{ width: "100%", marginTop: 8 }}>
              {card.traffic_snapshots.map((snap) => (
                <div
                  key={snap.traffic_id}
                  style={{
                    padding: 10,
                    border: "1px solid var(--line, #e5e7eb)",
                    borderRadius: 6,
                  }}
                >
                  <Space size={6} wrap>
                    <Tag>{snap.role}</Tag>
                    <Typography.Text code>{snap.traffic_id}</Typography.Text>
                    <Typography.Text strong>
                      {snap.method} {snap.status}
                    </Typography.Text>
                    {snap.truncated && <Tag color="orange">快照已截断</Tag>}
                    {snap.missing_reason && (
                      <Tag color="red">缺失：{snap.missing_reason}</Tag>
                    )}
                  </Space>
                  <div style={{ marginTop: 4, wordBreak: "break-all" }}>
                    {snap.url}
                  </div>
                  {snap.note && (
                    <div style={{ marginTop: 4, color: "var(--muted)" }}>
                      说明：{snap.note}
                    </div>
                  )}
                  {(snap.request_preview || snap.request_head) && (
                    <details style={{ marginTop: 6 }}>
                      <summary>
                        请求头部/预览
                        {snap.request_truncated ? "（已截断）" : ""}
                      </summary>
                      <pre style={PRE_STYLE}>
                        {snap.request_preview || snap.request_head}
                      </pre>
                    </details>
                  )}
                  {(snap.response_preview || snap.response_head) && (
                    <details style={{ marginTop: 6 }}>
                      <summary>
                        响应头部/预览
                        {snap.response_truncated ? "（已截断）" : ""}
                      </summary>
                      <pre style={PRE_STYLE}>
                        {snap.response_preview || snap.response_head}
                      </pre>
                    </details>
                  )}
                </div>
              ))}
            </Space>
          )}
        </section>

        <div>
          <Button
            type="primary"
            icon={<ArrowRightOutlined />}
            onClick={() => onJump(card.source_target.path)}
          >
            定位到 Finding #{card.finding_id}
          </Button>
        </div>
      </Space>
    );
  }

  return (
    <Space direction="vertical" size="middle" style={{ width: "100%" }}>
      <div>
        <Typography.Title level={5} style={{ margin: "0 0 8px" }}>
          Fact {card.fact_id}
        </Typography.Title>
        <Space size={[6, 6]} wrap>
          <Tag color={card.withdrawn ? "red" : "blue"}>
            {card.withdrawn ? "已撤回" : "有效事实"}
          </Tag>
          {card.truncated && <Tag color="orange">证据已截断</Tag>}
          {card.missing_reason && <Tag color="red">存在证据缺失</Tag>}
        </Space>
      </div>

      {card.withdrawn && (
        <Alert
          type="warning"
          showIcon
          message="该事实已被撤回"
          description={card.withdrawn_reason || "未提供撤回说明"}
        />
      )}

      {card.missing_reason && (
        <Alert
          type="info"
          showIcon
          message="证据缺口提示"
          description={card.missing_reason}
        />
      )}

      <Descriptions column={1} size="small" bordered>
        <Descriptions.Item label="结论声明">{card.claim}</Descriptions.Item>
        {card.asset_ids.length > 0 && (
          <Descriptions.Item label="关联资产">
            {card.asset_ids.join("、")}
          </Descriptions.Item>
        )}
        {card.linked_finding_ids.length > 0 && (
          <Descriptions.Item label="关联发现">
            {card.linked_finding_ids.map((id) => `Finding #${id}`).join("、")}
          </Descriptions.Item>
        )}
      </Descriptions>

      {card.evidence && (
        <section aria-label="原始证据">
          <Typography.Text strong>证据内容</Typography.Text>
          <pre style={PRE_STYLE}>{card.evidence}</pre>
        </section>
      )}

      {card.artifacts.length > 0 && (
        <section aria-label="关联附件">
          <Typography.Text strong>
            附件（{card.artifacts.length}）
          </Typography.Text>
          <Space
            direction="vertical"
            size="small"
            style={{ width: "100%", marginTop: 8 }}
          >
            {card.artifacts.map((artifact, idx) =>
              renderArtifact(artifact, idx),
            )}
          </Space>
        </section>
      )}

      <div>
        <Button
          type="primary"
          icon={<ArrowRightOutlined />}
          onClick={() => onJump(card.source_target.path)}
        >
          定位到图谱节点 {card.fact_id}
        </Button>
      </div>
    </Space>
  );
}

export function EvidenceCardDrawer({
  projectId,
  evidenceRef,
  onClose,
}: {
  projectId: string;
  evidenceRef: EvidenceRef | null;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: [
      "report-evidence-card",
      projectId,
      evidenceRef?.kind,
      evidenceRef?.id,
    ],
    queryFn: ({ signal }) =>
      api<EvidenceCard>(
        projectPath(
          projectId,
          `report/evidence-card?kind=${encodeURIComponent(evidenceRef!.kind)}&id=${encodeURIComponent(evidenceRef!.id)}`,
        ),
        { signal },
      ),
    enabled: !!evidenceRef,
    retry: false,
  });

  const title = evidenceRef
    ? evidenceRef.kind === "finding"
      ? `证据卡片 · Finding #${evidenceRef.id}`
      : `证据卡片 · Fact ${evidenceRef.id}`
    : "证据卡片";

  return (
    <Drawer
      open={!!evidenceRef}
      onClose={onClose}
      title={title}
      width={560}
      destroyOnHidden
    >
      <QueryState
        loading={query.isPending}
        error={query.error}
        retry={() => void query.refetch()}
      />
      {query.data && (
        <EvidenceCardContent
          card={query.data}
          onJump={(path) => {
            onClose();
            navigate(path);
          }}
        />
      )}
    </Drawer>
  );
}

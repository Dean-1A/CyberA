import type { ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Button, Collapse, Empty, Space } from "antd";
import { ArrowRightOutlined } from "@ant-design/icons";
import type { UseQueryResult } from "@tanstack/react-query";
import { projectPath } from "../../lib/api";
import { ActionForm } from "../../shared/Actions";
import { Json, QueryState, Row, Rows } from "../../shared/components";
import { formatDateTime } from "../../shared/lib/time";
import { InspectorHead, InspectorSection } from "../../shared/InspectorParts";
import { assetKindLabel, assetName, assetScopeLabels } from "../../domain/assets";
import type { AssetDetail, AssetRelation } from "./types";
import {
  roleLabels,
  scopeTag,
  sourceLabel,
  urlQuery,
  type ProductContext,
} from "./productParts";

/** Inspect content for the assets and topology views: a relation or an asset. */
export default function AssetInspector({
  ctx,
  intelCap,
  assetId,
  assetQuery,
  selectedRelation,
  assetLink,
  openAsset,
  readOnly = false,
}: {
  ctx: ProductContext;
  intelCap: boolean;
  assetId: string | undefined;
  assetQuery: UseQueryResult<AssetDetail>;
  selectedRelation: AssetRelation | undefined;
  assetLink: (asset: string) => ReactNode;
  openAsset: (asset: string, target?: string) => void;
  readOnly?: boolean;
}) {
  const { id, stepLink, factLink } = ctx;
  const navigate = useNavigate();
  const path = (suffix: string) => projectPath(id, suffix);
  const asset = assetQuery.data;
  return selectedRelation ? (
    <InspectorSection title="资产关系">
      <h3>{selectedRelation.kind}</h3>
      <Rows>
        <Row label="来源">{assetLink(selectedRelation.src_asset_id)}</Row>
        <Row label="目标">{assetLink(selectedRelation.dst_asset_id)}</Row>
        <Row label="依据">{selectedRelation.basis}</Row>
      </Rows>
    </InspectorSection>
  ) : (
    <>
      <QueryState
        loading={!!assetId && assetQuery.isPending}
        error={assetQuery.error}
        retry={() => void assetQuery.refetch()}
      />
      {!assetId && (
        <Empty description="未选择资产" image={Empty.PRESENTED_IMAGE_SIMPLE} />
      )}
      {asset && !assetQuery.error && (
        <>
          <InspectorHead
            tags={
              <>
                <span className="fact-id-badge product-asset-kind">
                  {assetKindLabel(asset.kind)}
                </span>
                {scopeTag(asset)}
              </>
            }
            title={assetName(asset)}
          />
          <InspectorSection title="资产信息">
            <Rows>
              {asset.observations[0]?.attributes.descriptor && (
                <Row label="用途">
                  {asset.observations[0].attributes.descriptor}
                </Row>
              )}
              <Row label="身份" mono>
                {asset.id}
              </Row>
              <Row label="环境" mono>
                {asset.realm_id}
              </Row>
              <Row label="来源">
                {asset.role === "derived" ? "身份派生" : sourceLabel(asset)}
              </Row>
              <Row label="首次登记">
                {formatDateTime(asset.first_seen_at)}
              </Row>
              <Row label="最近登记">{formatDateTime(asset.last_seen_at)}</Row>
              {intelCap && (
                <Row label="覆盖记录">
                  <Link to={`/projects/${id}/coverage?ledger_view=history&asset_id=${encodeURIComponent(asset.id)}`}>
                    排除历史
                  </Link>
                </Row>
              )}
            </Rows>
          </InspectorSection>
          {!readOnly && (
            <InspectorSection title="范围">
              <ActionForm
                label="调整范围"
                title={`调整范围 · ${assetName(asset)}`}
                path={path(`assets/${encodeURIComponent(asset.id)}/scope`)}
                method="PUT"
                disabled={readOnly}
                fields={[
                  {
                    name: "status",
                    label: "范围状态",
                    value: asset.scope_status,
                    required: true,
                    options: Object.entries(assetScopeLabels).map(
                      ([value, label]) => ({ value, label }),
                    ),
                  },
                  {
                    name: "reason",
                    label: "调整依据",
                    required: true,
                    multiline: true,
                  },
                ]}
                body={(v) => ({ status: v.status, reason: v.reason })}
              />
            </InspectorSection>
          )}
          <InspectorSection title="观察记录">
            {asset.observations.length ? (
              asset.observations.map((observation) => (
                <article className="product-observation" key={observation.id}>
                  <p>{observation.summary}</p>
                  <small>
                    {formatDateTime(observation.created_at)} ·{" "}
                    {stepLink(observation.intent_id)} · attempt{" "}
                    {observation.attempt}
                  </small>
                </article>
              ))
            ) : (
              <span className="product-muted">暂无记录</span>
            )}
          </InspectorSection>
          <InspectorSection title="相关工作与事实">
            <Space direction="vertical">
              {asset.steps.map((s) => (
                <span key={`${s.intent_id}:${s.role}`}>
                  {stepLink(s.intent_id)} · {roleLabels[s.role] || s.role}
                </span>
              ))}
              {asset.facts.map((f) => (
                <span key={f.fact_id}>{factLink(f.fact_id)}</span>
              ))}
            </Space>
            {!asset.steps.length && !asset.facts.length && (
              <span className="product-muted">—</span>
            )}
          </InspectorSection>
          <InspectorSection title="关联发现">
            {asset.findings.map((f) => (
              <p key={f.finding_id}>
                <Link to={`/projects/${id}/findings?finding=${f.finding_id}`}>
                  Finding #{f.finding_id} <ArrowRightOutlined />
                </Link>
              </p>
            ))}
            {!asset.findings.length && (
              <span className="product-muted">暂无</span>
            )}
          </InspectorSection>
          <Space wrap>
            <Button onClick={() => openAsset(asset.id, "topology")}>
              在拓扑中定位
            </Button>
            {asset.kind === "domain" && (
              <Button
                onClick={() =>
                  navigate(
                    `/projects/${id}/assets?${urlQuery({ group: asset.id, dimension: asset.domain_level === "root" ? "subdomain" : "endpoint" })}`,
                  )
                }
              >
                查看{asset.domain_level === "root" ? "子域" : "接口"}
              </Button>
            )}
          </Space>
          <Collapse
            ghost
            size="small"
            items={[
              {
                key: "identity",
                label: "规范化身份",
                children: <Json value={asset.identity} />,
              },
            ]}
          />
        </>
      )}
    </>
  );
}

import { Link } from "react-router-dom";
import { assetKindLabel, assetScopeLabels } from "../../domain/assets";
import { severityLabels } from "../../domain/status";
import { Row, Rows } from "../../shared/components";
import { InspectorSection } from "../../shared/InspectorParts";
import { formatDateTime } from "../../shared/lib/time";
import type { ReactNode } from "react";
import type { Asset, MaterialRef, RiskCoverageEntry } from "./types";

/** How a ledger row is covered, summarised by the server for the visible page. */
export type CoverageBasis = {
  facts: {
    count: number;
    latest: {
      id: string;
      claim: string;
      created_at: string;
      intent_id: string | null;
    };
  } | null;
  exclusion: {
    observation_id: string;
    intent_id: string | null;
    reason_code: string | null;
    rationale: string;
    created_at: string;
  } | null;
  findings: {
    count: number;
    top: { id: number; title: string; severity: string };
  } | null;
  material?: {
    observation_id: string;
    intent_id: string | null;
    summary: string;
    material_ref?: MaterialRef | null;
    created_at: string;
  } | null;
};

export const exclusionReasons: Record<string, string> = {
  recon_only: "仅测绘面",
  requires_credential_unavailable: "所需凭据不可用",
  out_of_scope_pivot: "范围外跳转",
  duplicate_of_asset: "重复资产",
  no_attack_surface: "无可测攻击面",
  dead_upstream: "上游持续故障",
  waf_blocked: "WAF 阻断无绕过",
};

export type CoverageAsset = Asset & {
  has_verification_fact: boolean;
  has_valid_exclusion: boolean;
  has_exclusion_record: boolean;
  coverage_basis?: CoverageBasis;
  /** DAST only: the newest risk-coverage entry per risk area. */
  risk_coverage?: RiskCoverageEntry[];
};

export function AssetCoverageStatus({ asset }: { asset: CoverageAsset }) {
  const pending = !asset.has_verification_fact && !asset.has_valid_exclusion;
  return (
    <span className="ledger-asset-status">
      {asset.has_verification_fact && (
        <span className="is-verified">已验证</span>
      )}
      {(asset.has_exclusion_record || asset.has_valid_exclusion) && (
        <span className="has-exclusion">有排除记录</span>
      )}
      {pending && (
        <span className="is-pending">
          {asset.scope_status === "in_scope"
            ? asset.role === "material"
              ? "材料待核实"
              : "待覆盖"
            : assetScopeLabels[asset.scope_status]}
        </span>
      )}
    </span>
  );
}

const severe = (severity: string) =>
  severity === "critical" || severity === "high";

/**
 * The ledger's answer to "how was this covered": the Step and claim that
 * verified it, why it was excluded, and the worst issue found on it.
 */
export function CoverageBasisCell({ asset }: { asset: CoverageAsset }) {
  const basis = asset.coverage_basis;
  if (!basis?.facts && !basis?.exclusion && !basis?.findings && !basis?.material)
    return <span className="product-muted">—</span>;
  return (
    <div className="ledger-basis">
      {basis?.facts && (
        <p className="ledger-basis-line">
          {basis.facts.latest.intent_id && (
            <span className="ledger-basis-ref">
              {basis.facts.latest.intent_id}
            </span>
          )}
          {basis.facts.latest.claim}
          {basis.facts.count > 1 && (
            <span className="ledger-basis-more">等 {basis.facts.count} 条</span>
          )}
        </p>
      )}
      {basis?.exclusion && (
        <p className="ledger-basis-line">
          <span className="ledger-basis-ref">
            {exclusionReasons[basis.exclusion.reason_code ?? ""] || "排除"}
          </span>
          {basis.exclusion.rationale}
        </p>
      )}
      {basis?.findings && (
        <p
          className={`ledger-basis-line is-finding${severe(basis.findings.top.severity) ? " is-severe" : ""}`}
        >
          <span className="ledger-basis-ref">
            {severityLabels[basis.findings.top.severity] ||
              basis.findings.top.severity}
          </span>
          {basis.findings.top.title}
          {basis.findings.count > 1 && (
            <span className="ledger-basis-more">
              等 {basis.findings.count} 个漏洞
            </span>
          )}
        </p>
      )}
      {!basis?.facts && !basis?.exclusion && !basis?.findings && basis?.material && (
        <p className="ledger-basis-line">
          <span className="ledger-basis-ref">材料逆向</span>
          {basis.material.material_ref?.path
            ? `${basis.material.material_ref.path}${basis.material.material_ref.symbol ? ` · ${basis.material.material_ref.symbol}` : ""}`
            : basis.material.summary}
        </p>
      )}
    </div>
  );
}

export function CoverageAssetDetails({
  asset,
  projectId,
  children,
}: {
  asset: CoverageAsset;
  projectId: string;
  /** Further per-asset evidence, shown before the asset's own record. */
  children?: ReactNode;
}) {
  const basis = asset.coverage_basis;
  const facts = basis?.facts;
  const exclusion = basis?.exclusion;
  const findings = basis?.findings;
  const material = basis?.material;
  return (
    <>
      {material && (
        <InspectorSection title="材料逆向来源">
          <p className="prose">{material.summary}</p>
          {material.material_ref && (
            <Rows>
              <Row label="材料路径" mono>
                {material.material_ref.path}
              </Row>
              {material.material_ref.symbol && (
                <Row label="代码符号" mono>
                  {material.material_ref.symbol}
                </Row>
              )}
              {material.material_ref.evidence_id && (
                <Row label="REA 证据" mono>
                  {material.material_ref.evidence_id}
                </Row>
              )}
            </Rows>
          )}
          <p className="ledger-basis-meta">
            {material.intent_id && (
              <Link
                to={`/projects/${projectId}/investigation?node=${encodeURIComponent(`intent:${material.intent_id}`)}`}
              >
                由 {material.intent_id} 逆向登记
              </Link>
            )}
            <time dateTime={material.created_at}>
              {formatDateTime(material.created_at)}
            </time>
          </p>
        </InspectorSection>
      )}
      {facts && (
        <InspectorSection title="验证记录" count={facts.count}>
          <p className="prose">{facts.latest.claim}</p>
          <p className="ledger-basis-meta">
            {facts.latest.intent_id ? (
              <Link
                to={`/projects/${projectId}/investigation?node=${encodeURIComponent(`intent:${facts.latest.intent_id}`)}`}
              >
                由 {facts.latest.intent_id} 验证
              </Link>
            ) : (
              <span>事实 {facts.latest.id}</span>
            )}
            <time dateTime={facts.latest.created_at}>
              {formatDateTime(facts.latest.created_at)}
            </time>
            {facts.count > 1 && (
              <span>另有 {facts.count - 1} 条较早的记录</span>
            )}
          </p>
        </InspectorSection>
      )}
      {exclusion && (
        <InspectorSection title="排除依据">
          <p>
            <strong>
              {exclusionReasons[exclusion.reason_code ?? ""] || "排除"}
            </strong>
          </p>
          <p className="prose">{exclusion.rationale}</p>
          <p className="ledger-basis-meta">
            {exclusion.intent_id && <span>由 {exclusion.intent_id} 记录</span>}
            <time dateTime={exclusion.created_at}>
              {formatDateTime(exclusion.created_at)}
            </time>
          </p>
        </InspectorSection>
      )}
      {findings && (
        <InspectorSection title="发现的问题" count={findings.count}>
          <p
            className={
              severe(findings.top.severity) ? "ledger-basis-severe" : undefined
            }
          >
            <strong>
              {severityLabels[findings.top.severity] || findings.top.severity}
            </strong>{" "}
            {findings.top.title}
          </p>
          <p className="ledger-basis-meta">
            <Link
              to={`/projects/${projectId}/findings?finding=${findings.top.id}`}
            >
              查看 Finding #{findings.top.id}
            </Link>
          </p>
        </InspectorSection>
      )}
      <InspectorSection title="覆盖结论">
        {!facts && !exclusion && asset.has_verification_fact && (
          <p>本项目已有与该资产关联的有效验证记录。</p>
        )}
        {!exclusion && asset.has_valid_exclusion && (
          <p>本项目已有具备探测依据的排除记录。</p>
        )}
        {asset.has_exclusion_record && !asset.has_valid_exclusion && (
          <p>排除记录的依据待核对，尚未计入覆盖。</p>
        )}
        {!asset.has_verification_fact &&
          !asset.has_valid_exclusion &&
          !asset.has_exclusion_record && <p>本项目尚无验证依据或排除记录。</p>}
        {(facts || exclusion) && asset.scope_status === "in_scope" && (
          <p>已计入范围内覆盖率。</p>
        )}
        {asset.scope_status !== "in_scope" && <p>该资产未计入范围内覆盖率。</p>}
        {asset.has_exclusion_record && (
          <Link
            to={`/projects/${projectId}/coverage?ledger_view=history&asset_id=${encodeURIComponent(asset.id)}`}
          >
            查看该资产排除历史
          </Link>
        )}
      </InspectorSection>
      {children}
      <InspectorSection title="资产信息">
        <Rows>
          <Row label="资产类型">{assetKindLabel(asset.kind)}</Row>
          <Row label="授权范围">{assetScopeLabels[asset.scope_status]}</Row>
          <Row label="首次登记">{formatDateTime(asset.first_seen_at)}</Row>
          <Row label="最近登记">{formatDateTime(asset.last_seen_at)}</Row>
        </Rows>
        <p>
          <Link
            to={`/projects/${projectId}/assets?dimension=all&asset=${encodeURIComponent(asset.id)}`}
          >
            查看资产详情与依据
          </Link>
        </p>
      </InspectorSection>
    </>
  );
}

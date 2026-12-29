import { Link, useNavigate } from "react-router-dom";
import { Collapse, Segmented, Space, Tabs } from "antd";
import {
  ApartmentOutlined,
  ArrowRightOutlined,
  BugOutlined,
  FileTextOutlined,
  NodeIndexOutlined,
} from "@ant-design/icons";
import { projectPath, useResource } from "../../lib/api";
import { shouldPollProject } from "../../domain/logic";
import type { Detail } from "../../lib/types";
import { QueryState } from "../../shared/components";
import { useUrlParams, type UrlParamValues } from "../../shared/lib/useUrlParams";
import { PageHeading, StatList, type Stat } from "../../shared/PageHeading";
import type { AssetPage, ProductFinding } from "./types";
import { useCoverageLedger } from "./CoverageLedger";
import { useAssetProducts } from "./AssetProducts";
import { useFindingProducts } from "./FindingProducts";
import { productLinks, type ProductContext } from "./productParts";
import { assetName } from "../../domain/assets";
import "./products.css";

const ASSET_VIEWS = new Set(["assets", "coverage", "topology"]);

export function InvestigationProductTabs({ data, view }: { data: Detail; view?: string }) {
  const navigate = useNavigate();
  const capabilities = data.project.capabilities;
  const findingCount =
    data.completion_summary?.reported_count ?? data.project.finding_count ?? 0;
  const items = [
    { key: "investigation", label: <><NodeIndexOutlined /> 调查图</> },
    ...(capabilities.includes("findings")
      ? [
          {
            key: "findings",
            label: (
              <>
                <BugOutlined /> 发现
                {findingCount > 0 && (
                  <span className="tab-count">{findingCount}</span>
                )}
              </>
            ),
          },
        ]
      : []),
    ...(capabilities.includes("asset_inventory")
      ? [{ key: "assets", label: <><ApartmentOutlined /> 资产</> }]
      : []),
    { key: "report", label: <><FileTextOutlined /> 报告</> },
  ];
  const activeKey =
    view === "approvals"
      ? ""
      : ASSET_VIEWS.has(view || "")
        ? "assets"
        : view || "investigation";
  return (
    <nav className="investigation-product-tabs" aria-label="调查项目视图">
      <Tabs
        activeKey={activeKey}
        items={items}
        onChange={(key) => navigate(`/projects/${data.project.id}/${key}`)}
      />
    </nav>
  );
}

/** Product views replace the canvas and show only Inspect content.
 * The investigation view keeps Inspector tabs, hints, ask, logs and trajectory. */
export function useInvestigationProducts(
  data: Detail,
  view: string | undefined,
  onInspect: () => void,
  /** A row or graph item the user picked: phones switch to the details pane. */
  onReveal: () => void = () => {},
) {
  const id = data.project.id;
  const navigate = useNavigate();
  const capabilities = data.project.capabilities;
  const active = ["assets", "topology", "findings", "coverage"].includes(view || "");
  const coverageMode = view === "coverage";
  const assetsMode = view === "assets";
  const topologyMode = view === "topology";
  const findingMode = view === "findings";
  const readOnly = !!data.project.read_only;
  const poll = shouldPollProject(data.project.status);
  const [params, setUrl] = useUrlParams();
  function update(values: UrlParamValues, replace = false) {
    setUrl(values, { replace });
    onInspect();
  }
  function reveal(values: UrlParamValues) {
    update(values);
    onReveal();
  }

  const assetViewSwitch = ASSET_VIEWS.has(view || "") ? (
    <Segmented
      size="small"
      aria-label="资产视图"
      value={view || "assets"}
      options={[
        { value: "assets", label: "资产" },
        ...(capabilities.includes("asset_intel")
          ? [{ value: "coverage", label: "覆盖" }]
          : []),
        { value: "topology", label: "拓扑" },
      ]}
      onChange={(next) => navigate(`/projects/${id}/${String(next)}`)}
    />
  ) : null;

  const ledger = useCoverageLedger(data, coverageMode, onReveal, assetViewSwitch);
  const ctx: ProductContext = { id, params, update, reveal, ...productLinks(id) };
  const assets = useAssetProducts(ctx, data, assetsMode, topologyMode, poll, readOnly);
  const findings = useFindingProducts(ctx, findingMode, poll, assets.assetLink, readOnly);

  const headerStats: Stat[] = assetsMode ? assets.stats : [];

  const header =
    assetsMode || topologyMode ? (
      <PageHeading
        className="product-page-heading"
        title={topologyMode ? "拓扑" : "资产"}
        actions={assetViewSwitch}
        meta={
          headerStats.length > 0 && (
            <StatList label="资产概览" items={headerStats} />
          )
        }
      />
    ) : findingMode ? (
      <PageHeading className="product-page-heading" title="发现" />
    ) : null;

  if (coverageMode) return { active, ...ledger };
  return {
    active,
    header,
    canvas: assetsMode ? assets.inventory : topologyMode ? assets.topology : findings.reports,
    inspect: findingMode ? findings.inspect : assets.inspect,
    refresh: () => {
      for (const request of [...assets.requests, ...findings.requests]) {
        if (request.isFetched) void request.refetch();
      }
    },
  };
}

export function InvestigationProductLinks({
  projectId,
  capabilities,
  kind,
  id,
  poll,
}: {
  projectId: string;
  capabilities: string[];
  kind: "fact" | "intent";
  id: string;
  poll: boolean;
}) {
  const base = projectPath(projectId);
  const hasAssets = capabilities.includes("asset_inventory");
  const hasFindings = capabilities.includes("findings");
  const assetPage = useResource<AssetPage>(
    `${base}/${kind}s/${encodeURIComponent(id)}/assets?limit=8`,
    poll && hasAssets,
    hasAssets,
  );
  const findings = useResource<ProductFinding[]>(
    `${base}/findings?${kind}_id=${encodeURIComponent(id)}&limit=8`,
    poll && hasFindings,
    hasFindings,
  );
  const assetsData = hasAssets ? assetPage.data : undefined;
  const findingsData = hasFindings ? findings.data : undefined;
  const assetsError = hasAssets ? assetPage.error : null;
  const findingsError = hasFindings ? findings.error : null;
  if (!assetsData?.total && !findingsData?.length && !assetsError && !findingsError)
    return null;
  const labels = [hasAssets && "关联资产", hasFindings && "发现"].filter(Boolean);
  const counts = [
    hasAssets && (assetsError ? "加载失败" : assetsData?.total ?? 0),
    hasFindings && (findingsError ? "加载失败" : findingsData?.length ?? 0),
  ].filter((value) => value !== false);
  return (
    <Collapse
      className="context-metadata"
      ghost
      size="small"
      items={[
        {
          key: "products",
          label: `${labels.join(" / ")} · ${counts.join(" / ")}`,
          children: (
            <>
              <QueryState
                error={assetsError || findingsError}
                retry={() => {
                  if (hasAssets) void assetPage.refetch();
                  if (hasFindings) void findings.refetch();
                }}
              />
              <Space direction="vertical">
                {assetsData?.items.map((asset) => (
                  <Link key={asset.id} to={`/projects/${projectId}/assets?asset=${encodeURIComponent(asset.id)}&dimension=all`}>
                    {assetName(asset)} <ArrowRightOutlined />
                  </Link>
                ))}
                {findingsData?.map((f) => (
                  <Link
                    key={f.id}
                    to={`/projects/${projectId}/findings?finding=${f.id}`}
                  >
                    #{f.id} · {f.title} <ArrowRightOutlined />
                  </Link>
                ))}
              </Space>
            </>
          ),
        },
      ]}
    />
  );
}

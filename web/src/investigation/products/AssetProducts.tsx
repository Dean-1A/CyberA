import { useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Button, Tooltip } from "antd";
import { AimOutlined, ArrowRightOutlined } from "@ant-design/icons";
import Graph, { type GraphApi } from "../../graph/Graph";
import LayoutDirectionToggle from "../../graph/LayoutDirectionToggle";
import { projectPath, useResource } from "../../lib/api";
import type { Detail, GraphData } from "../../lib/types";
import { QueryState } from "../../shared/components";
import type { Stat } from "../../shared/PageHeading";
import { assetKindLabel, assetName, assetScopeLabels } from "../../domain/assets";
import type {
  AssetDetail,
  AssetGraph,
  AssetPage,
  AssetSummary,
  CoverageSummary,
} from "./types";
import AssetInventory from "./AssetInventory";
import AssetInspector from "./AssetInspector";
import { urlQuery, type ProductContext } from "./productParts";

/** Assets and topology views: their queries, header figures, canvases and Inspect. */
export function useAssetProducts(
  ctx: ProductContext,
  data: Detail,
  assetsMode: boolean,
  topologyMode: boolean,
  poll: boolean,
  readOnly = false,
) {
  const { id, params, update, reveal } = ctx;
  const intelCap = data.project.capabilities.includes("asset_intel");
  const navigate = useNavigate();
  const dimension = params.get("dimension") || "all";
  const group = params.get("group") || undefined;
  const query = params.get("query") || "";
  const scope = params.get("scope") || undefined;
  const cursor = Math.max(0, Number(params.get("cursor")) || 0);
  const [direction, setDirection] = useState<"RIGHT" | "DOWN">("RIGHT");
  const graphApi = useRef<GraphApi | undefined>(undefined);
  const path = (suffix: string) => projectPath(id, suffix);
  const assetPage = useResource<AssetPage>(
    path(
      `assets?${urlQuery({ dimension: dimension === "all" ? undefined : dimension, group_id: group, query, scope_status: scope, cursor, limit: 25 })}`,
    ),
    poll,
    assetsMode,
  );
  const stats = useResource<AssetSummary>(
    path("assets/summary"),
    poll,
    assetsMode || topologyMode,
  );
  const coverage = useResource<CoverageSummary>(
    path("assets/coverage"),
    poll,
    (assetsMode || topologyMode) && intelCap,
  );
  const domainPage = useResource<AssetPage>(
    path("assets?kind=domain&limit=50"),
    poll,
    assetsMode,
  );
  const graphQuery = useResource<AssetGraph>(
    path(
      `asset-graph?${urlQuery({ center: params.get("center") || undefined, depth: params.get("depth") || "1", limit: 200 })}`,
    ),
    poll,
    topologyMode,
  );
  const selectedRelation = params.get("relation")
    ? graphQuery.data?.edges.find((e) => e.id === params.get("relation"))
    : undefined;
  const assetId =
    params.get("asset") ||
    (assetsMode ? assetPage.data?.items[0]?.id : graphQuery.data?.nodes[0]?.id);
  const assetQuery = useResource<AssetDetail>(
    path(`assets/${encodeURIComponent(assetId || "")}`),
    poll,
    (assetsMode || topologyMode) && !!assetId && !selectedRelation,
  );
  const graph = useMemo<GraphData>(
    () => ({
      nodes: (graphQuery.data?.nodes || []).map((asset) => ({
        id: asset.id,
        kind: asset.kind,
        label: assetName(asset),
        description: `${assetKindLabel(asset.kind)} · ${assetScopeLabels[asset.scope_status]}`,
        state: asset.scope_status,
      })),
      edges: (graphQuery.data?.edges || []).map((edge) => ({
        id: edge.id,
        source: edge.src_asset_id,
        target: edge.dst_asset_id,
        label: edge.kind,
      })),
    }),
    [graphQuery.data],
  );
  const openAsset = (asset: string, target = "assets") =>
    navigate(
      `/projects/${id}/${target}?${urlQuery({ asset, ...(target === "topology" ? { center: asset } : { dimension: "all" }) })}`,
    );
  const assetLink = (asset: string) => (
    <Button
      key={asset}
      type="link"
      size="small"
      onClick={() => openAsset(asset)}
    >
      {(graphQuery.data?.nodes || assetPage.data?.items || []).find(
        (a) => a.id === asset,
      )?.label || asset}{" "}
      <ArrowRightOutlined />
    </Button>
  );
  const counts: Record<string, number | undefined> = {
    ...stats.data?.by_kind,
    all: stats.data?.total,
    root_domain: stats.data?.root_domains,
    subdomain: stats.data?.subdomains,
  };

  // Header figures narrow the list below; "已覆盖" opens the ledger it counts.
  const scopeFigure = (label: string, value: number, key: string, tone?: "warn") => ({
    label,
    value,
    tone,
    active: scope === key,
    onClick: () =>
      update({ scope: scope === key ? undefined : key, cursor: undefined, asset: undefined }),
  });
  const assetStats: Stat[] = [
    ...(stats.data
      ? [{
          label: "全部资产",
          value: stats.data.total,
          active: dimension === "all" && !scope && !group,
          onClick: () =>
            update({ dimension: "all", scope: undefined, group: undefined, cursor: undefined, asset: undefined }),
        }]
      : []),
    ...(coverage.data
      ? [
          scopeFigure("范围内", coverage.data.total, "in_scope"),
          {
            label: "已覆盖",
            value: coverage.data.tested,
            onClick: () => navigate(`/projects/${id}/coverage`),
          },
          ...(coverage.data.unknown_total
            ? [scopeFigure("授权未明", coverage.data.unknown_total, "unknown", "warn")]
            : []),
          ...(coverage.data.out_of_scope_total
            ? [scopeFigure("范围外", coverage.data.out_of_scope_total, "out_of_scope")]
            : []),
        ]
      : []),
  ];

  const topology = (
    <div className="canvas-pane product-topology">
      <div className="graph-toolbar">
        <Tooltip title="适配资产图">
          <Button
            className="toolbar-button"
            aria-label="适配资产图"
            icon={<AimOutlined />}
            onClick={() => graphApi.current?.fit()}
          />
        </Tooltip>
        <LayoutDirectionToggle
          direction={direction}
          onChange={setDirection}
          ariaLabel="资产图布局方向"
        />
        {params.get("center") && (
          <Button
            onClick={() => update({ center: undefined, depth: undefined })}
          >
            项目概览
          </Button>
        )}
        {assetId && (
          <Button
            onClick={() => update({ center: assetId, depth: "2" })}
          >
            展开两跳
          </Button>
        )}
      </div>
      <QueryState
        loading={graphQuery.isPending}
        error={graphQuery.error}
        retry={() => void graphQuery.refetch()}
      />
      {graphQuery.data && !graphQuery.error && (
        <Graph
          data={graph}
          selected={
            selectedRelation
              ? { type: "edge", id: selectedRelation.id }
              : assetId
                ? { type: "node", id: assetId }
                : undefined
          }
          onSelect={(selection) =>
            selection &&
            reveal(
              selection.type === "node"
                ? { asset: selection.id, relation: undefined }
                : { relation: selection.id },
            )
          }
          direction={direction}
          onReady={(api) => {
            graphApi.current = api;
          }}
        />
      )}
      <footer className="product-graph-note">
        {graphQuery.data
          ? `${graph.nodes.length} / ${graphQuery.data.total_nodes} 个资产 · ${graph.edges.length} 条关系`
          : "拓扑"}
        {graphQuery.data?.truncated && " · 已截断"}
      </footer>
    </div>
  );

  return {
    stats: assetStats,
    inventory: (
      <AssetInventory
        ctx={ctx}
        dimension={dimension}
        group={group}
        query={query}
        scope={scope}
        cursor={cursor}
        counts={counts}
        assetId={assetId}
        assetPage={assetPage}
        domainPage={domainPage}
        stats={stats}
        readOnly={readOnly}
      />
    ),
    topology,
    inspect: (
      <AssetInspector
        ctx={ctx}
        intelCap={intelCap}
        assetId={assetId}
        assetQuery={assetQuery}
        selectedRelation={selectedRelation}
        assetLink={assetLink}
        openAsset={openAsset}
        readOnly={readOnly}
      />
    ),
    assetLink,
    requests: [assetPage, stats, domainPage, graphQuery, assetQuery],
  };
}

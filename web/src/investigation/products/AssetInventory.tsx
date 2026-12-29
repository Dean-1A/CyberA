import { useState } from "react";
import { Alert, Button, Empty, Grid, Input, Select } from "antd";
import {
  ApartmentOutlined,
  CodeOutlined,
  GlobalOutlined,
  HddOutlined,
  SearchOutlined,
} from "@ant-design/icons";
import { useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { projectPath, send } from "../../lib/api";
import { QueryState } from "../../shared/components";
import { Pager } from "../../shared/Pager";
import { DataTable } from "../../shared/DataTable";
import { ListToolbar } from "../../shared/PageHeading";
import { DirectoryCaption, DirectoryItem } from "../../shared/Directory";
import { assetKindLabel, assetName, assetScopeLabels } from "../../domain/assets";
import type { Asset, AssetPage, AssetSummary } from "./types";
import { scopeTag, sourceLabel, type ProductContext } from "./productParts";

const dimensions = [
  { id: "all", label: "全部资产", icon: <ApartmentOutlined /> },
  { id: "root_domain", label: "根域名", icon: <GlobalOutlined /> },
  { id: "subdomain", label: "域名 / 子域名", icon: <GlobalOutlined /> },
  { id: "ip", label: "IP 地址", icon: <HddOutlined /> },
  { id: "service", label: "服务 / 端口", icon: <HddOutlined /> },
  { id: "web_origin", label: "Web 站点", icon: <GlobalOutlined /> },
  { id: "endpoint", label: "API 接口", icon: <CodeOutlined /> },
];
const assetDescriptor = (asset: Asset) =>
  asset.latest_observation?.attributes_json.descriptor;

/** The assets view canvas: dimension directory, domain groups and the asset list. */
export default function AssetInventory({
  ctx,
  dimension,
  group,
  query,
  scope,
  cursor,
  counts,
  assetId,
  assetPage,
  domainPage,
  stats,
  readOnly = false,
}: {
  ctx: ProductContext;
  dimension: string;
  group: string | undefined;
  query: string;
  scope: string | undefined;
  cursor: number;
  counts: Record<string, number | undefined>;
  assetId: string | undefined;
  assetPage: UseQueryResult<AssetPage>;
  domainPage: UseQueryResult<AssetPage>;
  stats: UseQueryResult<AssetSummary>;
  readOnly?: boolean;
}) {
  const { id, update, reveal } = ctx;
  const queries = useQueryClient();
  const [busyScopeId, setBusyScopeId] = useState<string | null>(null);
  const [scopeError, setScopeError] = useState("");
  const phone = Grid.useBreakpoint().md === false;
  const changeScope = async (
    asset: Asset,
    nextStatus: Asset["scope_status"],
  ) => {
    if (readOnly || busyScopeId || nextStatus === asset.scope_status) return;
    setBusyScopeId(asset.id);
    setScopeError("");
    try {
      await send(
        projectPath(id, `assets/${encodeURIComponent(asset.id)}/scope`),
        "PUT",
        { status: nextStatus, reason: "operator_override" },
      );
      void queries.invalidateQueries({
        predicate: ({ queryKey }) =>
          typeof queryKey[0] === "string" &&
          queryKey[0].startsWith(projectPath(id) + "/"),
      });
    } catch (cause) {
      setScopeError((cause as Error).message || "调整范围失败");
    } finally {
      setBusyScopeId(null);
    }
  };
  const assetSource = (asset: Asset) =>
    dimension === "service" && asset.kind === "service" ? (
      `${asset.identity.port} / ${asset.identity.transport}`
    ) : dimension === "endpoint" && asset.kind === "endpoint" ? (
      <span className="product-muted">
        {asset.latest_observation?.attributes_json.parameters
          ?.map((p) => `${p.location}.${p.name}`)
          .join(" · ") || "无已登记参数"}
      </span>
    ) : (
      <span className="product-muted">{sourceLabel(asset)}</span>
    );
  return (
    <section className="product-inventory">
      <div className="product-inventory-layout">
        <aside className="product-directory surface-panel" aria-label="资产目录">
          <DirectoryCaption>资产维度</DirectoryCaption>
          {dimensions.map((item) => (
            <DirectoryItem
              key={item.id}
              icon={item.icon}
              label={item.label}
              count={counts[item.id] ?? "—"}
              active={dimension === item.id}
              onClick={() =>
                update({
                  dimension: item.id,
                  cursor: undefined,
                  group: undefined,
                  asset: undefined,
                })
              }
            />
          ))}
          <div className="product-domain-groups">
            <DirectoryCaption>域名空间</DirectoryCaption>
            <QueryState
              error={domainPage.error}
              retry={() => void domainPage.refetch()}
            />
            {domainPage.data?.items.map((domain) => (
              <DirectoryItem
                key={domain.id}
                icon={<GlobalOutlined />}
                label={domain.label}
                title={domain.label}
                active={group === domain.id}
                onClick={() =>
                  update({
                    group: domain.id,
                    dimension:
                      domain.domain_level === "root" ? "subdomain" : "endpoint",
                    cursor: undefined,
                    asset: undefined,
                  })
                }
              />
            ))}
          </div>
        </aside>
        <section className="product-list surface-panel">
          <ListToolbar
            title={dimensions.find((d) => d.id === dimension)?.label || "资产"}
            count={assetPage.data?.total}
            extra={
              group && (
                <Button
                  type="text"
                  size="small"
                  onClick={() =>
                    update({ group: undefined, cursor: undefined })
                  }
                >
                  清除域名筛选
                </Button>
              )
            }
          >
            <Input
              aria-label="搜索资产"
              allowClear
              prefix={<SearchOutlined />}
              placeholder="搜索域名、IP、方法或路径"
              value={query}
              onChange={(e) =>
                update({ query: e.target.value, cursor: undefined }, true)
              }
            />
            <Select
              aria-label="授权范围"
              value={scope || "all"}
              onChange={(value) =>
                update({
                  scope: value === "all" ? undefined : value,
                  cursor: undefined,
                })
              }
              options={[
                { value: "all", label: "全部范围" },
                ...Object.entries(assetScopeLabels).map(([value, label]) => ({
                  value,
                  label,
                })),
              ]}
            />
          </ListToolbar>
          {group && (
            <div className="product-filter-caption">
              当前域名：
              {domainPage.data?.items.find((a) => a.id === group)?.label ||
                group}
            </div>
          )}
          {scopeError && (
            <Alert
              type="error"
              showIcon
              closable
              message={scopeError}
              onClose={() => setScopeError("")}
              style={{ margin: "8px 16px 0" }}
            />
          )}
          <QueryState
            loading={assetPage.isPending}
            error={assetPage.error || stats.error}
            retry={() => {
              void assetPage.refetch();
              void stats.refetch();
            }}
          />
          {!assetPage.error && assetPage.data && (
              <DataTable<Asset>
                rowKey="id"
                selectedKey={assetId}
                dataSource={assetPage.data.items}
                onRow={(asset) => ({
                  onClick: () => reveal({ asset: asset.id }),
                })}
                locale={{
                  emptyText: (
                    <Empty
                      image={Empty.PRESENTED_IMAGE_SIMPLE}
                      description={
                        query || scope || group ? "无匹配资产" : "暂无资产"
                      }
                    />
                  ),
                }}
                columns={[
                  {
                    title:
                      dimension === "endpoint" ? "接口 / 方法" : "身份 / 标识",
                    key: "identity",
                    render: (_, asset) => (
                      <button
                        className="product-row-link product-asset-row"
                        onClick={() => reveal({ asset: asset.id })}
                      >
                        <b>{assetName(asset)}</b>
                        <small
                          className={
                            !assetDescriptor(asset) &&
                            asset.identity.origin?.host
                              ? "mono"
                              : undefined
                          }
                        >
                          {assetDescriptor(asset) ||
                            (asset.kind === "domain"
                              ? asset.domain_level === "root"
                                ? "根域名"
                                : "子域名"
                              : asset.identity.origin?.host ||
                                assetKindLabel(asset.kind))}
                        </small>
                        {/* Phones drop the source and scope columns; they follow the name. */}
                        {phone && (
                          <span className="product-row-meta">
                            {scopeTag(asset)}
                            {assetSource(asset)}
                          </span>
                        )}
                      </button>
                    ),
                  },
                  ...(phone
                    ? []
                    : [
                        {
                          title:
                            dimension === "service"
                              ? "端口 / 协议"
                              : dimension === "endpoint"
                                ? "参数定义"
                                : "来源",
                          key: "source",
                          render: (_: unknown, asset: Asset) => assetSource(asset),
                        },
                        {
                          title: "范围",
                          key: "scope",
                          width: 118,
                          render: (_: unknown, asset: Asset) =>
                            readOnly ? (
                              scopeTag(asset)
                            ) : (
                              <span onClick={(event) => event.stopPropagation()}>
                                <Select
                                  size="small"
                                  aria-label={`范围 ${assetName(asset)}`}
                                  value={asset.scope_status}
                                  loading={busyScopeId === asset.id}
                                  disabled={!!busyScopeId}
                                  style={{ width: 102 }}
                                  options={Object.entries(assetScopeLabels).map(
                                    ([value, label]) => ({ value, label }),
                                  )}
                                  onChange={(value) =>
                                    void changeScope(
                                      asset,
                                      value as Asset["scope_status"],
                                    )
                                  }
                                />
                              </span>
                            ),
                        },
                      ]),
                  {
                    title: "关联",
                    key: "links",
                    width: phone ? 96 : 105,
                    render: (_, asset) =>
                      asset.kind === "domain" ? (
                        <Button
                          size="small"
                          type="link"
                          className="product-row-action"
                          onClick={(event) => {
                            event.stopPropagation();
                            update({
                              group: asset.id,
                              dimension:
                                asset.domain_level === "root"
                                  ? "subdomain"
                                  : "endpoint",
                              cursor: undefined,
                              asset: undefined,
                            });
                          }}
                        >
                          查看{asset.domain_level === "root" ? "子域" : "接口"}
                        </Button>
                      ) : (
                        <span className="product-muted">
                          {asset.finding_count
                            ? `${asset.finding_count} 个 Finding`
                            : "—"}
                        </span>
                      ),
                  },
                ]}
              />
          )}
          <Pager
            summary={assetPage.data ? `匹配 ${assetPage.data.total} 项` : ""}
            back={{
              label: "首页",
              disabled: !cursor,
              onClick: () => update({ cursor: undefined }),
            }}
            forward={{
              disabled: !assetPage.data?.next_cursor,
              onClick: () =>
                update({ cursor: String(assetPage.data!.next_cursor) }),
            }}
          />
        </section>
      </div>
    </section>
  );
}

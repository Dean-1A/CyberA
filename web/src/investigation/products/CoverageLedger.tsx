import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Alert, Button, Grid, Tag } from "antd";
import { HistoryOutlined } from "@ant-design/icons";
import { projectPath, useResource } from "../../lib/api";
import type { Detail } from "../../lib/types";
import { shouldPollProject } from "../../domain/logic";
import { Json, QueryState, Row, Rows } from "../../shared/components";
import { formatDateTime, formatShortDateTime } from "../../shared/lib/time";
import {
  useUrlParams,
  type UrlParamValues,
} from "../../shared/lib/useUrlParams";
import { InspectorSection } from "../../shared/InspectorParts";
import type { CoverageSummary } from "./types";
import {
  assetKindLabel,
  assetParts,
  assetScopeLabels,
  type AssetLike,
} from "../../domain/assets";
import {
  AssetCoverageStatus,
  CoverageAssetDetails,
  CoverageBasisCell,
  exclusionReasons,
  type CoverageAsset,
} from "./CoverageAsset";
import {
  CompletionSummary,
  RiskCell,
  RiskCoverageDetails,
  riskFilters,
} from "./RiskCoverage";
import {
  LedgerRowButton,
  LedgerTargetCell,
  useCoverageLedgerView,
  useDebouncedSearch,
  type LedgerFilterSelect,
} from "./CoverageLedgerView";

const reasons = exclusionReasons;

// Only a missing credential can be lifted by the operator, so only it is
// marked as open; the rest close the asset or merely describe it.
const reasonTone: Record<string, string> = {
  requires_credential_unavailable: "is-open",
  recon_only: "is-mapped",
};

function ReasonMark({ code }: { code: string }) {
  return (
    <span className={`ledger-reason ${reasonTone[code] || ""}`}>
      {reasons[code] || code}
    </span>
  );
}

function AssetCell({ item }: { item: AssetLike }) {
  const asset = assetParts(item);
  return (
    <LedgerTargetCell
      badge={asset.method}
      title={asset.name}
      subtitle={asset.method ? asset.host : assetKindLabel(item.kind)}
      tooltip={item.label}
    />
  );
}

export interface CoverageEntry {
  observation_id: string;
  asset_id: string;
  kind: string;
  label: string;
  scope_status: string;
  run_id: string;
  attempt: number;
  intent_id: string;
  created_at: string;
  valid: boolean;
  reason_code: string;
  rationale: string;
  retest_when: string;
  probe_observation_id: string;
  probe_summary: string;
  probe_summary_truncated: boolean;
  probe_run_id?: string;
  probe_intent_id?: string;
}

interface LedgerPage<T> {
  items: T[];
  total: number;
  previous_cursor?: number | null;
  next_cursor: number | null;
  note?: string;
}

type LedgerRow = {
  key: string;
  asset: AssetLike;
  status: ReactNode;
  basis?: ReactNode;
  review?: ReactNode;
  context: ReactNode;
};

const coverageStates = {
  verified: "已验证",
  excluded: "有排除记录",
  pending: "待覆盖",
  material: "材料待核实",
};
// Before the inventory view existed, these unqualified links all opened history.
const historyParams = [
  "query",
  "reason_code",
  "cursor",
  "asset_id",
  "intent_id",
  "record",
  "raw",
];

export function useCoverageLedger(
  data: Detail,
  active: boolean,
  onReveal?: () => void,
  modeSwitch?: ReactNode,
) {
  const id = data.project.id;
  const [params, setUrl] = useUrlParams();
  // Phones: the scope column is hidden, so the asset takes the room status
  // does not need.
  const phone = Grid.useBreakpoint().md === false;
  const showRisk = data.project.project_type === "dast";
  const view = params.get("ledger_view");
  const historyMode =
    view === "history" ||
    (!view && historyParams.some((key) => params.has(key)));
  const inventoryMode = !historyMode;

  const poll = shouldPollProject(data.project.status);
  const filters = new URLSearchParams();
  for (const key of ["query", "reason_code", "cursor", "asset_id", "intent_id"])
    if (params.get(key)) filters.set(key, params.get(key)!);
  filters.set("limit", "25");
  const ledger = useResource<LedgerPage<CoverageEntry>>(
    projectPath(id, `coverage-ledger?${filters}`),
    poll,
    active && historyMode,
  );

  const assetFilters = new URLSearchParams({ limit: "25" });
  for (const [param, key] of [
    ["asset_query", "query"],
    ["asset_cursor", "cursor"],
    ["coverage_status", "status"],
    ...(showRisk ? [["risk_filter", "risk"]] : []),
  ]) {
    if (params.get(param)) assetFilters.set(key, params.get(param)!);
  }
  const inventory = useResource<LedgerPage<CoverageAsset>>(
    projectPath(id, `coverage-ledger/assets?${assetFilters}`),
    poll,
    active && inventoryMode,
  );
  const list = historyMode ? ledger : inventory;
  const coverage = useResource<CoverageSummary & { excluded_total: number }>(
    projectPath(id, "assets/coverage"),
    poll,
    active,
  );

  const selectedParam = historyMode ? "record" : "asset";
  const cursorParam = historyMode ? "cursor" : "asset_cursor";
  const queryParam = historyMode ? "query" : "asset_query";
  const requested = params.get(selectedParam);
  const entry = requested
    ? ledger.data?.items.find((item) => item.observation_id === requested)
    : ledger.data?.items[0];
  const asset = requested
    ? inventory.data?.items.find((item) => item.id === requested)
    : inventory.data?.items[0];
  const selection = historyMode ? entry : asset;
  const selectedKey = historyMode ? entry?.observation_id : asset?.id;

  const rawOpen = !!entry && params.get("raw") === entry.probe_observation_id;
  const raw = useResource<{ items: unknown[] }>(
    projectPath(
      id,
      `assets/${encodeURIComponent(entry?.asset_id || "")}/observations?observation_id=${encodeURIComponent(entry?.probe_observation_id || "")}&limit=1`,
    ),
    false,
    active && historyMode && !!entry?.probe_observation_id && rawOpen,
  );

  const update = (values: UrlParamValues, replace = false) =>
    setUrl(values, { replace });
  const updateList = (values: UrlParamValues, replace = false) =>
    setUrl(
      { ...values, ledger_view: historyMode ? "history" : undefined },
      { replace, clear: historyMode ? undefined : historyParams },
    );

  const search = useDebouncedSearch(
    params.get(queryParam) || "",
    (value) =>
      updateList(
        {
          [queryParam]: value,
          [cursorParam]: undefined,
          [selectedParam]: undefined,
          raw: undefined,
        },
        true,
      ),
    `${id}:${view}:${queryParam}:${active}`,
    300,
  );

  const refresh = () => {
    void list.refetch();
    void coverage.refetch();
  };

  const assetCoverage = coverage.data;
  const risk = showRisk ? assetCoverage?.risk_coverage : undefined;
  const merged = showRisk && !historyMode;
  const progress = assetCoverage?.total
    ? Math.min(
        100,
        Math.floor((assetCoverage.tested / assetCoverage.total) * 100),
      )
    : 0;
  const previousCursor = list.data?.previous_cursor;
  const listName = historyMode ? "排除历史" : "全部资产";

  const listRows: LedgerRow[] = historyMode
    ? (ledger.data?.items || []).map((item) => ({
        key: item.observation_id,
        asset: item,
        status: (
          <span className="ledger-reason-line">
            <ReasonMark code={item.reason_code} />
            {!item.valid && <Tag color="orange">依据待核对</Tag>}
          </span>
        ),
        context: (
          <span className="ledger-time" title={formatDateTime(item.created_at)}>
            {formatShortDateTime(item.created_at)}
          </span>
        ),
      }))
    : (inventory.data?.items || []).map((item) => ({
        key: item.id,
        asset: item,
        status: <AssetCoverageStatus asset={item} />,
        basis: <CoverageBasisCell asset={item} />,
        review: <RiskCell entries={item.risk_coverage} />,
        context: assetScopeLabels[item.scope_status],
      }));

  const figure = (
    label: string,
    value: number,
    param: "coverage_status" | "risk_filter",
    key: string,
    tone?: "warn" | "bad",
  ) => {
    const isActive = !historyMode && params.get(param) === key;
    return {
      label,
      value,
      tone: value ? tone : undefined,
      active: isActive,
      onClick: () =>
        setUrl(
          { [param]: isActive ? undefined : key },
          { clear: [...historyParams, "ledger_view", "asset_cursor", "asset"] },
        ),
    };
  };

  const filterSelects: LedgerFilterSelect[] = [
    {
      ariaLabel: historyMode ? "排除理由" : "覆盖状态",
      value:
        params.get(historyMode ? "reason_code" : "coverage_status") || "all",
      options: [
        { value: "all", label: historyMode ? "全部排除理由" : "全部状态" },
        ...Object.entries(historyMode ? reasons : coverageStates).map(
          ([value, label]) => ({ value, label }),
        ),
      ],
      onChange: (value) => {
        search.cancel();
        updateList({
          [queryParam]: search.draft,
          [historyMode ? "reason_code" : "coverage_status"]:
            value === "all" ? undefined : value,
          [cursorParam]: undefined,
          [selectedParam]: undefined,
          raw: undefined,
        });
      },
    },
    ...(merged
      ? [
          {
            ariaLabel: "风险覆盖",
            value: params.get("risk_filter") || "all",
            options: [
              { value: "all", label: "全部风险覆盖" },
              ...Object.entries(riskFilters).map(([value, label]) => ({
                value,
                label,
              })),
            ],
            onChange: (value: string) => {
              search.cancel();
              updateList({
                [queryParam]: search.draft,
                risk_filter: value === "all" ? undefined : value,
                [cursorParam]: undefined,
                [selectedParam]: undefined,
              });
            },
          },
        ]
      : []),
  ];

  const ledgerView = useCoverageLedgerView<LedgerRow>({
    onReveal,
    headerActions: (
      <>
        {showRisk && (
          <CompletionSummary
            data={data}
            live={risk}
            onShowGaps={() =>
              setUrl(
                { risk_filter: "gaps" },
                {
                  clear: [...historyParams, "ledger_view", "asset_cursor", "asset"],
                },
              )
            }
          />
        )}
        {modeSwitch}
      </>
    ),
    stats: assetCoverage
      ? [
          { label: "覆盖率", value: `${progress}%` },
          {
            label: "范围内已覆盖",
            value: `${assetCoverage.tested} / ${assetCoverage.total}`,
          },
          figure(
            "待覆盖",
            Math.max(0, assetCoverage.total - assetCoverage.tested),
            "coverage_status",
            "pending",
          ),
          ...(assetCoverage.material_unprobed_total
            ? [
                figure(
                  "材料待核实",
                  assetCoverage.material_unprobed_total,
                  "coverage_status",
                  "material",
                  "warn",
                ),
              ]
            : []),
          figure(
            "有效排除",
            assetCoverage.excluded_total,
            "coverage_status",
            "excluded",
          ),
          ...(risk
            ? [
                {
                  label: "风险覆盖",
                  value: `${risk.entries} 项 / ${risk.assets} 个资产`,
                },
                figure("已登记资产", risk.assets, "risk_filter", "recorded"),
                figure(
                  "风险覆盖缺口",
                  risk.gaps,
                  "risk_filter",
                  "gaps",
                  "warn",
                ),
              ]
            : []),
        ]
      : undefined,
    listTitle: listName,
    secondaryLink: {
      to: `/projects/${id}/coverage${historyMode ? "" : "?ledger_view=history"}`,
      label: historyMode ? (
        "返回全部资产"
      ) : (
        <>
          <HistoryOutlined aria-hidden /> 排除历史
        </>
      ),
    },
    search: {
      ariaLabel: "搜索覆盖资产",
      placeholder: "搜索域名、方法或路径",
      value: search.draft,
      onChange: search.onChange,
    },
    filters: filterSelects,
    toolbarExtra:
      historyMode && (params.get("asset_id") || params.get("intent_id")) ? (
        <Button
          onClick={() =>
            updateList({
              asset_id: undefined,
              intent_id: undefined,
              cursor: undefined,
              record: undefined,
              raw: undefined,
            })
          }
        >
          清除来源筛选
        </Button>
      ) : undefined,
    loading: list.isPending,
    error: list.error || coverage.error,
    onRefresh: refresh,
    rows: listRows,
    selectedKey,
    onSelectRow: (key) => updateList({ [selectedParam]: key, raw: undefined }),
    emptyText: historyMode ? "暂无排除记录" : "暂无匹配资产",
    columns: [
      {
        title: "资产",
        key: "asset",
        width: historyMode ? undefined : phone ? "44%" : merged ? "26%" : "32%",
        render: (_, item) => (
          <LedgerRowButton
            ariaLabel={item.asset.label}
            selected={item.key === selectedKey}
            onClick={() => ledgerView.selectRow(item.key)}
          >
            <AssetCell item={item.asset} />
          </LedgerRowButton>
        ),
      },
      {
        title: historyMode ? "排除理由" : "状态",
        key: "status",
        width: historyMode
          ? `var(--ledger-reason-width, ${merged ? "20%" : "26%"})`
          : phone
            ? 96
            : 164,
        render: (_, item) => item.status,
      },
      ...(historyMode
        ? []
        : [
            {
              title: "怎么覆盖的",
              key: "basis",
              className: "ledger-basis-col",
              render: (_: unknown, item: LedgerRow) => item.basis,
            },
          ]),
      ...(merged
        ? [
            {
              title: "风险覆盖",
              key: "review",
              className: "ledger-review-col",
              width: "20%",
              render: (_: unknown, item: LedgerRow) => item.review,
            },
          ]
        : []),
      {
        title: historyMode ? "记录时间" : "授权范围",
        key: "source",
        width: 112,
        className: "ledger-time-col",
        render: (_, item) => item.context,
      },
    ],
    pagerSummary: (
      <span className="ledger-page-summary">
        {list.data && (
          <span>
            本页 {listRows.length} {historyMode ? "条" : "项"} / 共{" "}
            {list.data.total} {historyMode ? "条" : "项资产"}
          </span>
        )}
        <Link to={`/projects/${id}/assets?dimension=all&scope=in_scope`}>
          查看范围内资产
        </Link>
      </span>
    ),
    pagerBack: {
      disabled: !params.get(cursorParam) || !list.data,
      onClick: () =>
        updateList({
          [cursorParam]: previousCursor ? String(previousCursor) : undefined,
          [selectedParam]: undefined,
          raw: undefined,
        }),
    },
    pagerForward: {
      disabled: !list.data?.next_cursor,
      onClick: () =>
        updateList({
          [cursorParam]: String(list.data?.next_cursor),
          [selectedParam]: undefined,
          raw: undefined,
        }),
    },
    inspector: selection
      ? {
          ariaLabel: historyMode ? "排除记录" : "资产覆盖详情",
          tags:
            historyMode && entry ? (
              <>
                <ReasonMark code={entry.reason_code} />
                <time dateTime={entry.created_at}>
                  {formatDateTime(entry.created_at)}
                </time>
              </>
            ) : (
              asset && <AssetCoverageStatus asset={asset} />
            ),
          title: <AssetCell item={selection} />,
          body:
            historyMode && entry ? (
              <>
                {!entry.valid && (
                  <Alert
                    type="warning"
                    showIcon
                    message="缺少可核对的本项目探测依据；此记录不能独立计入覆盖"
                  />
                )}
                <InspectorSection title="测试条件与理由">
                  <p className="prose">{entry.rationale}</p>
                </InspectorSection>
                <InspectorSection title="复测条件">
                  <p className="prose">{entry.retest_when}</p>
                </InspectorSection>
                <InspectorSection
                  title="原始探测依据"
                  className="ledger-evidence"
                >
                  <p className="prose">
                    {entry.probe_summary}
                    {entry.probe_summary_truncated &&
                      "…（摘要截断，完整内容见原始观察）"}
                  </p>
                  <p className="ledger-source-ids">
                    <span>{entry.probe_observation_id}</span>
                    <span>
                      {[entry.probe_intent_id, entry.probe_run_id]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                  </p>
                  <Button
                    disabled={!entry.probe_observation_id}
                    onClick={() => update({ raw: entry.probe_observation_id })}
                  >
                    查看原始观察
                  </Button>
                  {rawOpen && (
                    <>
                      <QueryState
                        loading={raw.isPending}
                        error={raw.error}
                        retry={() => void raw.refetch()}
                      />
                      {raw.data && (
                        <Json
                          value={
                            raw.data.items[0] || { missing: "原始观察不可用" }
                          }
                        />
                      )}
                    </>
                  )}
                </InspectorSection>
                <InspectorSection title="记录来源">
                  <Rows>
                    <Row label="资产">
                      <Link
                        to={`/projects/${id}/assets?dimension=all&asset=${encodeURIComponent(entry.asset_id)}`}
                      >
                        {entry.asset_id}
                      </Link>
                    </Row>
                    <Row label="记录">{entry.observation_id}</Row>
                    <Row label="发起 Step">
                      <Link
                        to={`/projects/${id}/investigation?node=intent:${encodeURIComponent(entry.intent_id)}`}
                      >
                        {entry.intent_id}
                      </Link>
                    </Row>
                    <Row label="Run">
                      {entry.run_id} · attempt {entry.attempt}
                    </Row>
                  </Rows>
                  <p>
                    <Link
                      to={`/projects/${id}/coverage?ledger_view=history&asset_id=${encodeURIComponent(entry.asset_id)}`}
                    >
                      查看该资产全部排除历史
                    </Link>
                  </p>
                </InspectorSection>
              </>
            ) : (
              asset && (
                <CoverageAssetDetails asset={asset} projectId={id}>
                  {showRisk && (
                    <RiskCoverageDetails
                      entries={asset.risk_coverage}
                      data={data}
                    />
                  )}
                </CoverageAssetDetails>
              )
            ),
        }
      : null,
    emptyInspectorDescription:
      requested && list.data
        ? "当前页无此记录"
        : historyMode
          ? "未选择记录"
          : "未选择资产",
    emptyInspectorAction:
      requested && list.data ? (
        <Button
          onClick={() =>
            updateList({ [selectedParam]: undefined, raw: undefined })
          }
        >
          清除选择
        </Button>
      ) : undefined,
  });

  return {
    header: ledgerView.header,
    canvas: ledgerView.canvas,
    inspect: ledgerView.inspect,
    refresh: ledgerView.refresh,
  };
}

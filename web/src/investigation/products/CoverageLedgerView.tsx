import {
  useEffect,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from "react";
import { Link } from "react-router-dom";
import {
  Button,
  ConfigProvider,
  Empty,
  Grid,
  Input,
  Select,
  type TableColumnsType,
} from "antd";
import { ReloadOutlined, SearchOutlined } from "@ant-design/icons";
import { QueryState, useWorkbenchPane } from "../../shared/components";
import { DataTable } from "../../shared/DataTable";
import { InspectorHead } from "../../shared/InspectorParts";
import {
  ListToolbar,
  PageHeading,
  StatList,
  type Stat,
} from "../../shared/PageHeading";
import { Pager, type PagerStep } from "../../shared/Pager";

export interface LedgerFilterSelect {
  ariaLabel: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
}

export function LedgerTargetCell({
  badge,
  title,
  subtitle,
  tooltip,
}: {
  badge?: ReactNode;
  title: ReactNode;
  subtitle?: ReactNode;
  tooltip?: string;
}) {
  return (
    <span className="ledger-asset" title={tooltip}>
      {badge && <span className="ledger-method">{badge}</span>}
      <span className="ledger-asset-target">
        <b>{title}</b>
        {subtitle && <small>{subtitle}</small>}
      </span>
    </span>
  );
}

export function LedgerRowButton({
  ariaLabel,
  selected,
  onClick,
  children,
}: {
  ariaLabel: string;
  selected: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      className="product-row-link"
      type="button"
      aria-label={ariaLabel}
      aria-pressed={selected}
      onClick={(event) => {
        event.stopPropagation();
        onClick();
      }}
    >
      {children}
    </button>
  );
}

export function useDebouncedSearch(
  urlQuery: string,
  onCommit: (value: string) => void,
  resetKey: string,
  delayMs = 260,
) {
  const [draft, setDraft] = useState(urlQuery);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => {
    setDraft(urlQuery);
    return () => clearTimeout(timer.current);
  }, [urlQuery, resetKey]);

  const cancel = () => clearTimeout(timer.current);
  const onChange = (value: string) => {
    setDraft(value);
    clearTimeout(timer.current);
    if (value !== urlQuery) {
      timer.current = setTimeout(() => onCommit(value), delayMs);
    }
  };
  return { draft, onChange, cancel };
}

/** Phones: the list lives in the other workbench pane, so show it before focusing. */
function LedgerReturn({
  listTitle,
}: {
  listTitle: RefObject<HTMLHeadingElement | null>;
}) {
  const showPane = useWorkbenchPane();
  return (
    <Button
      type="link"
      size="small"
      className="ledger-return"
      onClick={() => {
        showPane?.("canvas");
        listTitle.current?.focus({ preventScroll: true });
        listTitle.current?.scrollIntoView({ block: "start" });
      }}
    >
      返回列表
    </Button>
  );
}

export function useCoverageLedgerView<Row extends { key: string }>({
  headerActions,
  statsLabel = "覆盖概况",
  stats,
  listTitle,
  secondaryLink,
  search,
  filters = [],
  toolbarExtra,
  loading,
  error,
  onRefresh,
  rows,
  columns,
  selectedKey,
  onSelectRow,
  emptyText,
  pagerSummary,
  pagerBack,
  pagerForward,
  inspector,
  emptyInspectorDescription,
  emptyInspectorAction,
  onReveal,
}: {
  headerActions?: ReactNode;
  statsLabel?: string;
  stats?: Stat[];
  listTitle: string;
  secondaryLink?: { to: string; label: ReactNode };
  search?: {
    ariaLabel: string;
    placeholder: string;
    value: string;
    maxLength?: number;
    onChange: (value: string) => void;
  };
  filters?: LedgerFilterSelect[];
  toolbarExtra?: ReactNode;
  loading: boolean;
  error: Error | null;
  onRefresh: () => void;
  rows: Row[];
  columns: TableColumnsType<Row>;
  selectedKey?: string;
  onSelectRow: (key: string) => void;
  emptyText: string;
  pagerSummary: ReactNode;
  pagerBack: PagerStep;
  pagerForward: PagerStep;
  inspector: {
    ariaLabel: string;
    tags?: ReactNode;
    title: ReactNode;
    subtitle?: ReactNode;
    body: ReactNode;
  } | null;
  emptyInspectorDescription: string;
  emptyInspectorAction?: ReactNode;
  /** Phones: open the details pane after a row is picked. */
  onReveal?: () => void;
}) {
  const screens = Grid.useBreakpoint();
  const recordPanel = useRef<HTMLElement>(null);
  const focusRecord = useRef<string | null>(null);
  const listTitleRef = useRef<HTMLHeadingElement>(null);

  const selectRow = (key: string) => {
    focusRecord.current = screens.md === false ? key : null;
    onSelectRow(key);
    onReveal?.();
  };

  useEffect(() => {
    const panel = recordPanel.current;
    if (!panel || focusRecord.current !== selectedKey) return;
    panel.focus({ preventScroll: true });
    panel.scrollIntoView({ block: "start" });
    focusRecord.current = null;
  });

  return {
    selectRow,
    header: (
      <PageHeading
        className="ledger-masthead"
        title="覆盖"
        actions={headerActions}
        meta={stats && <StatList label={statsLabel} items={stats} />}
      />
    ),
    canvas: (
      <section className="product-list coverage-ledger asset-coverage surface-panel">
        <ListToolbar
          title={listTitle}
          headingRef={listTitleRef}
          extra={
            secondaryLink && (
              <Link className="ledger-history-link" to={secondaryLink.to}>
                {secondaryLink.label}
              </Link>
            )
          }
        >
          {search && (
            <Input
              aria-label={search.ariaLabel}
              prefix={<SearchOutlined />}
              allowClear
              placeholder={search.placeholder}
              value={search.value}
              maxLength={search.maxLength ?? 256}
              onChange={(event) => search.onChange(event.target.value)}
            />
          )}
          {filters.length > 0 && (
            <ConfigProvider theme={{ token: { motion: false } }}>
              {filters.map((filter) => (
                <Select
                  key={filter.ariaLabel}
                  aria-label={filter.ariaLabel}
                  value={filter.value}
                  options={filter.options}
                  onChange={filter.onChange}
                />
              ))}
            </ConfigProvider>
          )}
          <Button
            aria-label={"刷新" + listTitle}
            title="刷新"
            icon={<ReloadOutlined />}
            onClick={onRefresh}
          />
          {toolbarExtra}
        </ListToolbar>
        <QueryState loading={loading} error={error} retry={onRefresh} />
        <DataTable<Row>
          rowKey="key"
          selectedKey={selectedKey}
          tableLayout="fixed"
          dataSource={rows}
          onRow={(item) => ({ onClick: () => selectRow(item.key) })}
          locale={{
            emptyText: (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={emptyText}
              />
            ),
          }}
          columns={columns}
        />
        <Pager
          summary={pagerSummary}
          back={pagerBack}
          forward={pagerForward}
        />
      </section>
    ),
    inspect: inspector ? (
      <article
        ref={recordPanel}
        tabIndex={-1}
        className="ledger-record"
        aria-label={inspector.ariaLabel}
      >
        <InspectorHead
          tags={inspector.tags}
          action={<LedgerReturn listTitle={listTitleRef} />}
          title={inspector.title}
          subtitle={inspector.subtitle}
        />
        {inspector.body}
      </article>
    ) : (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={emptyInspectorDescription}
      >
        {emptyInspectorAction}
      </Empty>
    ),
    refresh: onRefresh,
  };
}

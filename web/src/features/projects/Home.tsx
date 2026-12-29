import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Button, ConfigProvider, Input, Pagination, Select, Space } from "antd";
import { EditOutlined, ReloadOutlined } from "@ant-design/icons";
import { useResource, projectPath, type ServerConfig } from "../../lib/api";
import type { Project } from "../../lib/types";
import { formatDate } from "../../shared/lib/time";
import { QueryState, StatusPill } from "../../shared/components";
import { StatList } from "../../shared/PageHeading";
import DefaultContactsButton from "../../credentials/DefaultContactsButton";
import DASTLaunch from "./DASTLaunch";
import { ActionForm, ConfirmAction } from "../../shared/Actions";
import {
  useProjectPage,
  useProjectSummary,
  type ScenarioCounts,
} from "./queries";
import { projectStatusFilters, projectStatusLabels } from "../../domain/status";
import {
  completionSummaryCounts,
  completionSummaryMeta,
} from "../../investigation/fgs-presentation";

// The only project type; the list and summary endpoints stay keyed by it.
const PROJECT_TYPE = "dast";

export default function Home() {
  const config = useResource<ServerConfig>("/config", false);
  const [search, setSearch] = useState("");
  const navigate = useNavigate();
  const openProject = (project: Project) => {
    window.open(
      `/projects/${project.id}/investigation`,
      "_blank",
      "noopener,noreferrer",
    );
  };
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [debouncedSearch, setDebouncedSearch] = useState("");
  useEffect(() => {
    if (search === debouncedSearch) return;
    const timer = setTimeout(() => {
      setDebouncedSearch(search);
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [search, debouncedSearch]);
  const [status, setStatus] = useState("");
  const selectStatus = (nextStatus: string) => {
    setStatus(nextStatus);
    setDebouncedSearch(search);
    setPage(1);
  };
  const pageQuery = useProjectPage(
    PROJECT_TYPE,
    debouncedSearch,
    page,
    pageSize,
    true,
    status,
  );
  const summary = useProjectSummary();
  const stats: ScenarioCounts =
    summary.data?.scenarios[PROJECT_TYPE] ||
    ({
      total: 0,
      active: 0,
      waiting: 0,
      completed: 0,
      failed: 0,
      paused: 0,
    } as ScenarioCounts);
  const rows = pageQuery.data?.rows ?? [];
  const total = pageQuery.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const currentPage = Math.min(page, pageCount);
  useEffect(() => setPage((value) => Math.min(value, pageCount)), [pageCount]);
  const decided = stats.completed + stats.failed + (stats.timed_out ?? 0);
  const successRate =
    decided > 0 ? `${((stats.completed / decided) * 100).toFixed(1)}%` : null;
  return (
    <main className="project-list-surface">
      <QueryState
        loading={config.isPending}
        error={config.error}
        retry={() => void config.refetch()}
      />
      <section className="project-stats">
        <StatList
          label="项目统计"
          items={[
            {
              label: "全部",
              value: stats.total,
              active: !status,
              onClick: () => selectStatus(""),
            },
            ...([
              ["completed", stats.completed],
              ["active", stats.active],
              ["waiting", stats.waiting ?? 0],
              ["paused", stats.paused ?? 0, "warn"],
              ["failed", stats.failed, "bad"],
              ["timed_out", stats.timed_out ?? 0, "warn"],
            ] as [string, number, ("bad" | "warn")?][]).map(([key, value, tone]) => ({
              label: projectStatusLabels[key],
              value,
              tone: value ? tone : undefined,
              active: status === key,
              onClick: () => selectStatus(status === key ? "" : key),
            })),
            ...(successRate ? [{ label: "成功率", value: successRate }] : []),
          ]}
        />
      </section>
      <section className="home-list">
        <div className="home-toolbar">
          <Space className="home-filters">
            <Input.Search
              aria-label="搜索项目"
              placeholder="搜索名称 / ID"
              onChange={(e) => setSearch(e.target.value)}
              onSearch={(value) => {
                setSearch(value);
                setDebouncedSearch(value);
                setPage(1);
              }}
              allowClear
            />
            <Select
              aria-label="项目状态"
              value={status}
              onChange={selectStatus}
              options={[
                { value: "", label: "全部状态" },
                ...projectStatusFilters.map((value) => ({
                  value,
                  label: projectStatusLabels[value],
                })),
              ]}
            />
          </Space>
          <div className="home-topbar-actions">
            <Button
              size="small"
              icon={<ReloadOutlined />}
              onClick={() => {
                void pageQuery.refetch();
                void summary.refetch();
              }}
            >
              刷新
            </Button>
            <DefaultContactsButton compact />
            <DASTLaunch
              disabled={!config.data}
              onCreated={(project) =>
                navigate(`/projects/${project.id}/investigation`)
              }
            />
          </div>
        </div>
        <QueryState
          loading={pageQuery.isPending || summary.isPending}
          error={pageQuery.error || summary.error}
          retry={() => {
            void pageQuery.refetch();
            void summary.refetch();
          }}
        />
        {rows.length > 0 && (
          <nav className="home-pagination" aria-label="项目分页">
            <ConfigProvider theme={{ token: { motion: false } }}>
              <Pagination
                size="small"
                current={currentPage}
                pageSize={pageSize}
                total={total}
                pageSizeOptions={[20, 50, 100]}
                showSizeChanger
                showQuickJumper
                showTotal={(total, range) =>
                  `${range[0]}–${range[1]} / ${total}`
                }
                onChange={(nextPage, nextPageSize) => {
                  setPage(nextPageSize === pageSize ? nextPage : 1);
                  setPageSize(nextPageSize);
                }}
              />
            </ConfigProvider>
          </nav>
        )}
        <div className="project-grid">
          {rows.map((p) => (
            <div
              className="project-card"
              key={p.id}
              role="link"
              tabIndex={0}
              onClick={() => openProject(p)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && e.target === e.currentTarget)
                  openProject(p);
              }}
            >
              <div className="project-card-meta">
                {(p.namespace || p.read_only) && (
                  <span className="project-card-scope">
                    {p.namespace}
                    {p.namespace && p.read_only ? " · " : ""}
                    {p.read_only ? "只读" : ""}
                  </span>
                )}
                <time>{formatDate(p.created_at)}</time>
              </div>
              <div className="project-card-main">
                <h3>{p.title}</h3>
                <span className="mono project-card-id" title={p.id}>
                  {p.id}
                </span>
              </div>
              <div className="project-card-status">
                <StatusPill status={p.status} />
                {p.completion_summary ? (
                  <>
                    {p.completion_summary.outcome_category !== "in_progress" && (
                      <span className="phase-chip">
                        {completionSummaryMeta(p.completion_summary).label}
                      </span>
                    )}
                    <span className="project-card-summary-counts">
                      {completionSummaryCounts(p.completion_summary)}
                    </span>
                  </>
                ) : (
                  p.status === "timed_out" && (
                    <span>{p.finding_count ?? 0} 条发现</span>
                  )
                )}
              </div>
              <div
                className="project-card-actions"
                onClick={(e) => e.stopPropagation()}
              >
                <ActionForm
                  label=""
                  buttonClassName="header-icon-button"
                  title="重命名项目"
                  disabled={p.read_only}
                  path={projectPath(p.id, "title")}
                  method="PUT"
                  fields={[
                    {
                      name: "title",
                      label: "名称",
                      value: p.title,
                      required: true,
                    },
                  ]}
                  icon={<EditOutlined />}
                />
                {!p.read_only &&
                  p.capabilities.includes("model_recovery") &&
                  p.status === "failed" && (
                    <ConfirmAction
                      label="恢复会话"
                      path={projectPath(p.id, "recover-model-failure")}
                      description={null}
                    />
                  )}
                <ConfirmAction
                  label="删除"
                  danger
                  disabled={p.read_only}
                  path={projectPath(p.id)}
                  method="DELETE"
                  description={<p>确认删除项目「{p.title}」？</p>}
                />
              </div>
            </div>
          ))}
        </div>
        {!pageQuery.isPending && !rows.length && (
          <div className="project-empty">
            <p className="project-empty-title">暂无项目</p>
          </div>
        )}
      </section>
    </main>
  );
}

import { Button, Checkbox, Select, Space, Tag } from "antd";
import { ReloadOutlined, SettingOutlined } from "@ant-design/icons";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, projectPath, requireOkResponse } from "../../lib/api";
import type { CompletionSummary } from "../../lib/types";
import {
  completionSummaryCounts,
  completionSummaryMeta,
} from "../fgs-presentation";
import {
  reportDocument,
  reportStages,
  type ReportVersionChoice,
  type SavedReport,
} from "./report-state";
import { useReportRun } from "./useReportRun";
import { DownloadButton, QueryState } from "../../shared/components";
import { formatDateTime } from "../../shared/lib/time";
import { ReportActivityDock } from "./ReportActivityDock";
import { ReportExecutionInspect } from "./ReportExecutionInspect";
import { ReportMarkdown as Markdown } from "../../../report-viewer/src/ReportMarkdown";
import "../../../report-viewer/src/reader.css";
import "./final-report.css";

type ReportModel = { llm_model_id: string; display_name: string; available: boolean };

export function FinalReport({ projectId, finished, readOnly = false, reproduction = false, completionSummary, onReference, onClearEvidence }: {
  projectId: string;
  /** Reports start only once the project is completed, timed out or failed. */
  finished: boolean;
  readOnly?: boolean;
  /** Whether this project type allows reproduction during the report. */
  reproduction?: boolean;
  completionSummary?: CompletionSummary;
  onReference?: (kind: "fact" | "finding", id: string) => void;
  onClearEvidence?: () => void;
}) {
  const [selectedModel, setSelectedModel] = useState("");
  const [profileId, setProfileId] = useState("src-generic");
  const profiles = useQuery({
    queryKey: ["report-profiles", projectId],
    queryFn: () => api<{ profiles: { id: string; name: string; version: string }[] }>(projectPath(projectId, "report/profiles")),
    enabled: !readOnly,
  });
  const [versionChoice, setVersionChoice] = useState<ReportVersionChoice>();
  const [allowReproduction, setAllowReproduction] = useState(true);
  const directory = useQuery({
    queryKey: ["/llm/models"],
    queryFn: () => api<{ models: ReportModel[] }>("/llm/models"),
    enabled: !readOnly,
  });
  const saved = useQuery({
    queryKey: ["report-saved", projectId],
    queryFn: async ({ signal }) => (await api<SavedReport | undefined>(projectPath(projectId, "report/final/saved"), { signal })) ?? null,
    retry: false,
  });
  // A model may have several worker/runtime combinations; show it only once.
  const byId = new Map<string, ReportModel>();
  for (const model of directory.data?.models || []) {
    const previous = byId.get(model.llm_model_id);
    byId.set(model.llm_model_id, { ...model, available: model.available || !!previous?.available });
  }
  const models = [...byId.values()];
  const modelId = selectedModel || models.find((model) => model.available)?.llm_model_id || models[0]?.llm_model_id || "";
  const canGenerate = !readOnly && finished && !!modelId && !!byId.get(modelId)?.available && !directory.error
    && !!profiles.data?.profiles.some(profile => profile.id === profileId) && !profiles.error;
  const report = useReportRun(projectId, modelId, canGenerate, profileId, reproduction && allowReproduction, !readOnly);
  useEffect(() => {
    if (!report.busy) {
      if (report.profileId) setProfileId(report.profileId);
      if (report.modelId) setSelectedModel(report.modelId);
    }
  }, [report.busy, report.profileId, report.modelId]);
  const scrollRef = useRef<HTMLDivElement>(null);
  const modelName = byId.get(report.execution.modelId)?.display_name || report.execution.modelId;
  const execution = useMemo(() => ({ ...report.execution, modelName }), [report.execution, modelName]);
  const generate = () => { onClearEvidence?.(); setVersionChoice(undefined); setSelectedModel(modelId); void report.generate(); };
  const selectVersion = (source: ReportVersionChoice["source"]) => {
    setVersionChoice({ source, generationId: report.generationId, phase: report.phase });
  };
  const { snapshot, markdown, draft, canSwitch, awaitingSnapshot } = reportDocument(
    report, saved.isPending ? undefined : saved.data ?? null, versionChoice,
  );
  const displayedId = draft ? `draft:${report.generationId}` : snapshot?.revision ?? report.generationId;
  const previousId = useRef(displayedId);
  useEffect(() => {
    if (previousId.current !== displayedId) onClearEvidence?.();
    previousId.current = displayedId;
  }, [displayedId, onClearEvidence]);
  const summary = snapshot?.completion_summary ?? (draft || awaitingSnapshot ? undefined : completionSummary);
  const summaryMeta = summary ? completionSummaryMeta(summary) : undefined;
  const liveSummary = !snapshot?.completion_summary || snapshot.completion_summary_source === "current_project";
  const displayModel = (id: string) => models.find(model => model.llm_model_id === id)?.display_name || id;
  const elapsed = `${Math.floor(report.elapsed / 60).toString().padStart(2, "0")}:${(report.elapsed % 60).toString().padStart(2, "0")}`;
  return (
    <div className="report-document-layout">
    <section className="report-reader" aria-label="项目报告">
      <div className="report-toolbar">
        <div className="report-toolbar-actions">
            {!readOnly && <Button
              type="primary"
              icon={<ReloadOutlined />}
              loading={report.busy}
              disabled={!canGenerate}
              title={!finished && !report.busy ? "项目结束后可生成报告" : undefined}
              onClick={generate}
            >
              {report.busy ? "生成中…" : report.phase !== "idle" ? "重新生成" : "生成报告"}
            </Button>}
            {report.busy && <Button danger onClick={report.stop}>停止</Button>}
            {!readOnly && (
              <details className="report-options-disclosure">
                <summary className="report-options-trigger">
                  <SettingOutlined aria-hidden="true" /> 生成选项
                </summary>
                <div className="report-options-panel">
                  <label className="report-option-field">
                    <span>报告规范</span>
                    <Select
                      aria-label="报告规范"
                      className="report-model-select"
                      value={report.busy ? report.profileId || profileId : profileId}
                      loading={profiles.isPending}
                      disabled={report.busy}
                      onChange={setProfileId}
                      options={profiles.data?.profiles.map(profile => ({ value: profile.id, label: profile.name }))}
                    />
                  </label>
                  <label className="report-option-field">
                    <span>报告模型</span>
                    <Select
                      aria-label="报告模型"
                      placeholder={
                        !directory.isPending && !directory.error && !models.length
                          ? "无可用报告模型"
                          : "选择报告模型"
                      }
                      className="report-model-select"
                      value={(report.busy ? report.execution.modelId : modelId) || undefined}
                      loading={directory.isPending}
                      disabled={report.busy || readOnly}
                      showSearch
                      optionFilterProp="label"
                      onChange={setSelectedModel}
                      options={models.map((model) => ({
                        value: model.llm_model_id,
                        label: `${model.display_name || model.llm_model_id}${model.available ? "" : "（暂无可用额度）"}`,
                      }))}
                    />
                  </label>
                  {reproduction && <Checkbox aria-label="允许复现" checked={report.busy ? !!report.allowReproduction : allowReproduction} disabled={report.busy}
                    onChange={event => setAllowReproduction(event.target.checked)}>
                    允许复现
                  </Checkbox>}
                </div>
              </details>
            )}
        </div>
        <div className="report-toolbar-export">
            {snapshot && <DownloadButton key={snapshot.revision} filename={`${projectId}-report-poc.zip`} load={async () => {
              const revision = encodeURIComponent(snapshot.revision);
              const response = await fetch(`/api${projectPath(projectId, "report/final/bundle")}?revision=${revision}`, { cache: "no-store" });
              await requireOkResponse(response);
              return response.blob();
            }}>导出 ZIP</DownloadButton>}
            {markdown && <DownloadButton
              key={`markdown:${displayedId}`}
              filename={`${projectId}-report${draft ? "-draft" : ""}.md`}
              load={async () => markdown}
            >
              {draft ? "导出草稿" : "导出 MD"}
            </DownloadButton>}
        </div>
      </div>
      {summary && summaryMeta && (
        <section
          className="report-completion-summary"
          aria-label="结项与覆盖摘要"
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px 16px",
            padding: "8px 20px",
            borderBottom: "1px solid var(--line)",
            background: "var(--bg-subtle)",
            fontSize: "var(--workbench-meta)",
          }}
        >
          <Space size={8} wrap>
            <Tag
              color={
                summaryMeta.tone === "ok"
                  ? "green"
                  : summaryMeta.tone === "warn"
                    ? "gold"
                    : summaryMeta.tone === "bad"
                      ? "red"
                      : "default"
              }
            >
              {summaryMeta.label}
            </Tag>
            <span>{completionSummaryCounts(summary)}</span>
          </Space>
          <span style={{ color: "var(--muted)" }}>
            {liveSummary ? "当前 · " : ""}{summary.denominator_scope.scope_label}
          </span>
        </section>
      )}
      {report.phase !== "idle" && <div className="report-progress" data-phase={report.phase}>
        <div className="report-progress-heading">
          <strong role="status">{reportStages[report.phase]}</strong>
          <span className="report-progress-metrics"><time>{elapsed}</time><span>{(report.phase === "done" ? markdown : report.text).length.toLocaleString()} 字符</span></span>
          {draft && report.busy && <Button size="small" onClick={() => scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight })}>最新输出</Button>}
        </div>
      </div>}
      <div className="report-scroll" ref={scrollRef} tabIndex={0} role="region" aria-label="报告正文">
      {!readOnly && <QueryState error={directory.error} retry={() => void directory.refetch()} />}
      {!readOnly && <QueryState error={profiles.error} retry={() => void profiles.refetch()} />}
      <QueryState error={saved.error} retry={() => void saved.refetch()} />
      {(saved.isPending || (awaitingSnapshot && saved.isFetching)) && <p role="status">读取中…</p>}
      {awaitingSnapshot && saved.isSuccess && !saved.isFetching && (
        <p className="report-review-note" role="status">
          <Button size="small" onClick={() => void saved.refetch()}>刷新已保存版本</Button>
        </p>
      )}
      {!markdown && !awaitingSnapshot && !saved.isPending && !saved.error && (
        <section className="report-empty" aria-label="报告正文状态">
          <h2>{report.busy ? "生成中…" : readOnly ? "无已保存报告" : "暂无报告"}</h2>
        </section>
      )}
      <QueryState error={report.error ? new Error(report.error) : undefined} retry={canGenerate ? generate : undefined} />
      {canSwitch && <div className="report-version-switch" role="group" aria-label="报告版本">
        <button type="button" aria-pressed={!snapshot} onClick={() => selectVersion("draft")}>本次生成</button>
        <button type="button" aria-pressed={!!snapshot} onClick={() => selectVersion("saved")}>已保存版本</button>
      </div>}
      {snapshot && <section className="report-document" aria-label="已保存的完整报告">
        <header className="report-document-meta"><span className="report-document-state">已保存</span><time>{formatDateTime(snapshot.saved_at)}</time></header>
        <Markdown text={markdown} onRef={onReference} />
        <footer className="report-document-footer"><span>{displayModel(snapshot.model_id)}{snapshot.report_profile ? ` · ${snapshot.report_profile.name} ${snapshot.report_profile.version}` : ""}</span></footer>
      </section>}
      {!snapshot && markdown && <section className="report-document" aria-label="本次报告正文">
        <header className="report-document-meta"><span className="report-document-state">{draft ? "草稿" : "已生成"}</span><span>{markdown.length.toLocaleString()} 字符</span></header>
        <Markdown text={markdown} onRef={onReference} />
      </section>}
      </div>
    </section>
    <ReportActivityDock execution={execution}>
      <ReportExecutionInspect execution={execution} />
    </ReportActivityDock>
    </div>
  );
}

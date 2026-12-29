import { useEffect, useMemo, useRef } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { eventCursor, mergeRunEvents } from "../../domain/logic";
import { api, projectPath } from "../../lib/api";
import type { RunEvent } from "../../lib/types";
import { isReportBusy as busy, reportSteps, type ReportExecution, type ReportPhase, type SavedReport } from "./report-state";

export type ReportRun = { id: string; run_id: string; model_id: string; profile_id?: string; status: string; elapsed: number; markdown: string; allow_reproduction?: boolean; error_message?: string | null };
export type ReportProgress = { phase: ReportPhase; text: string; elapsed: number; events: RunEvent[]; modelId?: string; profileId?: string; error?: string; eventsError?: string; allowReproduction?: boolean };
type History = { events: RunEvent[]; complete: boolean };
type Creation = { projectId: string; modelId: string; profileId: string; allowReproduction: boolean };

const BUSY_POLL_MS = 1500;
// Idle or finished: only watch for a newly started Run.
const IDLE_POLL_MS = 15_000;
const EVENT_PAGE = 200;
const runKey = (projectId: string) => ["report-run", projectId];
const historyKey = (projectId: string, runId: string) => ["report-run-events", projectId, runId];
const message = (error: unknown, fallback: string) => error instanceof Error && error.message ? error.message : fallback;

export const reportPhase = (run: ReportRun): ReportPhase => run.status === "succeeded" ? "done" : run.status === "cancelled" ? "stopped"
  : run.status === "failed" || run.status === "yielded" ? "error" : run.markdown ? "writing" : "waiting";

/** One snapshot of the attached Run; a creation failure outranks an older Run. */
export function reportProgress(run: ReportRun | null, { creating, createError, failure, events = [] }: {
  creating?: Creation; createError?: string; failure?: string; events?: RunEvent[];
}): ReportProgress {
  if (creating) return { phase: "collecting", text: "", elapsed: 0, events: [], profileId: creating.profileId, allowReproduction: creating.allowReproduction };
  if (!run) return { phase: createError ? "error" : "idle", text: "", elapsed: 0, events: [], error: createError || failure };
  const phase = reportPhase(run);
  return { phase: createError ? "error" : phase, text: run.markdown || "", elapsed: run.elapsed, events,
    modelId: run.model_id, profileId: run.profile_id, allowReproduction: run.allow_reproduction,
    error: createError || failure || (phase === "error" ? run.error_message || "报告任务未完成，可查看执行过程后重试。" : undefined) };
}

/** Read every event page after the cached durable cursor (never an event count). */
export async function fetchReportEvents(projectId: string, runId: string, previous: RunEvent[], signal?: AbortSignal) {
  let events = previous;
  for (;;) {
    const since = eventCursor(events.at(-1));
    const page = await api<{ events: RunEvent[] }>(
      projectPath(projectId, `runs/${encodeURIComponent(runId)}/events?since=${since}&limit=${EVENT_PAGE}`), { signal });
    // Most busy polls find nothing new: keep the cached history as is.
    if (!page.events.length) return events;
    events = mergeRunEvents(events, page.events);
    // A short page, or one that does not advance the cursor, ends this read.
    if (page.events.length < EVENT_PAGE || eventCursor(events.at(-1)) <= since) return events;
  }
}

/** Observe a durable Run. Leaving the page aborts reads, never the server job. */
export function useReportRun(projectId: string, modelId: string, canGenerate: boolean, profileId: string, allowReproduction = true, enabled = true) {
  const cache = useQueryClient();
  const pending = useRef<{ projectId: string; request: Promise<ReportRun> } | null>(null);
  const create = useMutation({
    // No AbortSignal: closing the page does not cancel creation or execution.
    mutationFn: (creation: Creation) => api<ReportRun>(projectPath(creation.projectId, "report/runs"), {
      method: "POST", body: JSON.stringify({ model_id: creation.modelId, profile_id: creation.profileId, allow_reproduction: creation.allowReproduction }) }),
    onSuccess: async (run, creation) => {
      // A read issued before creation must not replace the new Run.
      await cache.cancelQueries({ queryKey: runKey(creation.projectId), exact: true });
      cache.setQueryData(runKey(creation.projectId), run);
      // Refresh project status even after navigation.
      void cache.invalidateQueries({ queryKey: [projectPath(creation.projectId)], exact: true });
      void cache.invalidateQueries({ queryKey: ["projects"] });
    },
    onError: (_error, creation) => void cache.invalidateQueries({ queryKey: runKey(creation.projectId), exact: true }),
  });
  const cancel = useMutation({
    mutationFn: ({ projectId, runId }: { projectId: string; runId: string }) =>
      api(projectPath(projectId, `report/runs/${encodeURIComponent(runId)}/cancel`), { method: "POST" }),
    onSuccess: (_result, { projectId }) => void cache.invalidateQueries({ queryKey: runKey(projectId), exact: true }),
  });
  const creating = enabled && create.isPending && create.variables?.projectId === projectId ? create.variables : undefined;
  const latest = useQuery({
    queryKey: runKey(projectId),
    queryFn: async ({ signal }) => (await api<ReportRun | undefined>(projectPath(projectId, "report/runs/latest"), { signal })) ?? null,
    enabled,
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: query => creating ? false : query.state.data && busy(reportPhase(query.state.data)) ? BUSY_POLL_MS : IDLE_POLL_MS,
    refetchIntervalInBackground: true,
  });
  const run = enabled && !creating ? latest.data ?? null : null;
  const runId = run?.run_id ?? "";
  const history = useQuery({
    queryKey: historyKey(projectId, runId),
    enabled: !!runId,
    retry: false,
    staleTime: Infinity,
    queryFn: async ({ signal }): Promise<History> => {
      const previous = cache.getQueryData<History>(historyKey(projectId, runId))?.events ?? [];
      const current = cache.getQueryData<ReportRun | null>(runKey(projectId));
      // A finished Run's history is read once; later polls only watch for a new Run.
      const complete = current?.run_id === runId && !busy(reportPhase(current));
      return { events: await fetchReportEvents(projectId, runId, previous, signal), complete };
    },
  });
  // Event history follows status polls but never holds them back.
  useEffect(() => {
    if (runId && !history.isFetching && !history.data?.complete) void history.refetch({ cancelRefetch: false });
  }, [latest.dataUpdatedAt]);
  // A stop failure stays visible until the next status read.
  useEffect(() => { if (cancel.isError) cancel.reset(); }, [latest.dataUpdatedAt]);
  const succeeded = run?.status === "succeeded" ? run.id : "";
  useEffect(() => {
    if (!succeeded) return;
    const saved = { queryKey: ["report-saved", projectId], exact: true };
    if (cache.getQueryData<SavedReport | null>(saved.queryKey)?.revision === succeeded) return;
    // A first fetch without cached data can still return the previous revision.
    // Cancel it explicitly before requesting the newly committed snapshot.
    let disposed = false;
    void cache.cancelQueries(saved).then(() => {
      if (!disposed) void cache.invalidateQueries(saved);
    });
    return () => { disposed = true; };
  }, [cache, projectId, succeeded]);

  const createError = enabled && !creating && create.isError && create.variables?.projectId === projectId
    ? message(create.error, "报告任务启动失败。") : undefined;
  const failure = cancel.isError && cancel.variables?.projectId === projectId ? message(cancel.error, "停止报告任务失败，请重试。")
    : latest.isError ? message(latest.error, "暂时无法读取报告任务，请重试。") : undefined;
  const steps = useMemo(() => reportSteps(history.data?.events ?? []), [history.data]);
  const progress: ReportProgress = enabled ? {
    ...reportProgress(run, { creating, createError, failure, events: steps }),
    eventsError: run && history.isError ? message(history.error, "暂时无法读取报告执行过程。") : undefined,
  } : reportProgress(null, {});

  async function generate() {
    if (!enabled || !canGenerate || pending.current?.projectId === projectId || (run && busy(reportPhase(run)))) return;
    const request = create.mutateAsync({ projectId, modelId, profileId, allowReproduction });
    pending.current = { projectId, request };
    try {
      await request;
    } catch {
      // The mutation state carries the creation error.
    } finally {
      if (pending.current?.request === request) pending.current = null;
    }
  }

  async function stop() {
    if (!enabled) return;
    const target = pending.current?.projectId === projectId ? await pending.current.request.catch(() => null) : run;
    if (!target) return;
    await cancel.mutateAsync({ projectId, runId: target.id }).catch(() => undefined);
  }

  const last = progress.events.at(-1);
  const execution = useMemo<ReportExecution>(() => ({ projectId, modelId: progress.modelId || modelId,
    phase: progress.phase, elapsed: progress.elapsed, events: progress.events, turn: last?.turn_index ?? undefined,
    error: progress.error, eventsError: progress.eventsError,
    activeTool: busy(progress.phase) && last?.kind === "tool_use" ? last.tool_name : undefined,
  }), [projectId, modelId, progress.modelId, progress.phase, progress.elapsed, progress.events, progress.error, progress.eventsError, last]);
  return { ...progress, generationId: run?.id, execution, busy: busy(progress.phase), generate, stop };
}

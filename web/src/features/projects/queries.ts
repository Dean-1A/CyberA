import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api, requireOkResponse } from "../../lib/api";
import type { Project } from "../../lib/types";

export interface ProjectPage {
  rows: Project[];
  total: number;
}

export interface ScenarioCounts {
  total: number;
  active: number;
  waiting: number;
  completed: number;
  failed: number;
  timed_out?: number;
  paused: number;
}

export async function fetchProjectSummary(
  signal?: AbortSignal,
): Promise<{ scenarios: Record<string, ScenarioCounts> }> {
  return api<{ scenarios: Record<string, ScenarioCounts> }>(
    "/projects/summary",
    {
      signal,
    },
  );
}

export async function fetchProjectPage(options: {
  type: string;
  q: string;
  page: number;
  pageSize: number;
  signal?: AbortSignal;
  status?: string;
}): Promise<ProjectPage> {
  const search = new URLSearchParams({
    order: "home",
    limit: String(options.pageSize),
    offset: String((options.page - 1) * options.pageSize),
  });
  if (options.type) search.set("project_type", options.type);
  if (options.status) search.set("status", options.status);
  if (options.q) search.set("q", options.q);
  const response = await fetch(`/api/projects?${search}`, {
    signal: options.signal,
    headers: { "Content-Type": "application/json" },
  });
  await requireOkResponse(response);
  const rows = (await response.json()) as Project[];
  const total = response.headers.get("X-Total-Count");
  // The frontend ships with its Server; a missing total is a server bug.
  if (total === null) throw new Error("项目列表缺少 X-Total-Count");
  return { rows, total: Number(total) };
}

export function useProjectPage(
  type: string,
  q: string,
  page: number,
  pageSize: number,
  enabled = true,
  status = "",
) {
  return useQuery({
    queryKey: ["projects", "page", type, q, page, pageSize, ...(status ? [status] : [])],
    queryFn: ({ signal }) =>
      fetchProjectPage({ type, q, page, pageSize, signal, status }),
    enabled,
    placeholderData: keepPreviousData,
    refetchInterval: 4000,
  });
}

export function useProjectSummary(poll = true) {
  return useQuery({
    queryKey: ["projects", "summary"],
    queryFn: ({ signal }) => fetchProjectSummary(signal),
    refetchInterval: poll ? 4000 : false,
  });
}

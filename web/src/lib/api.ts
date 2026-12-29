import { useEffect, useRef } from "react";
import {
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import type { Project } from "./types";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
  }
}
// Validate status only; successful response bodies and headers belong to callers.
export async function requireOkResponse(response: Response): Promise<void> {
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new ApiError(
      body?.error?.message ||
        (typeof body?.detail === "string"
          ? body.detail
          : `请求失败 (${response.status})`),
      response.status,
      typeof body?.error?.code === "string" ? body.error.code : undefined,
    );
  }
}

export const projectPath = (id: string, suffix = "") =>
  `/projects/${encodeURIComponent(id)}${suffix ? "/" + suffix : ""}`;
export type ServerConfig = Record<string, never>;
// Write and approval controls require loaded configuration and a writable project.
export const projectWritable = (
  project: Pick<Project, "read_only" | "project_type">,
  config: ServerConfig | undefined,
) =>
  !project.read_only && !!config;
export async function api<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  if (
    import.meta.env.DEV &&
    (path === "/projects/demo-investigation-scale" ||
      path.startsWith("/projects/demo-investigation-scale/"))
  ) {
    const { mockScaleResponse } = await import("../investigation/demo/scale");
    return mockScaleResponse(path, options.method) as T;
  }
  const response = await fetch("/api" + path, {
    ...options,
    headers: { "Content-Type": "application/json", ...options.headers },
  });
  await requireOkResponse(response);
  if (response.status === 204) return undefined as T;
  return response.headers.get("content-type")?.includes("json")
    ? response.json()
    : (response.text() as Promise<T>);
}
export class AdminError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

// Admin tokens stay in memory: no HTTP cache, no redirects, no persisted state.
export async function adminFetch<T>(
  path: string,
  token: string,
  options: {
    method?: string;
    body?: unknown;
    statusText: Record<number, string>;
    errorText?: Record<string, string>;
    fallback: (status: number) => string;
  },
): Promise<T> {
  const response = await fetch("/api/admin" + path, {
    method: options.method || "GET",
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(15000),
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  if (!response.ok) {
    let message =
      options.statusText[response.status] || options.fallback(response.status);
    try {
      const payload = await response.json();
      const text = payload?.error?.message;
      // Server messages never echo key material back into the page.
      if (typeof text === "string" && text && !/api[_-]?key/i.test(text))
        message = options.errorText?.[text] || text;
    } catch {
      /* keep status text */
    }
    throw new AdminError(response.status, message);
  }
  return response.json();
}
export function useResource<T>(
  path: string,
  poll: boolean | ((data: T | undefined) => boolean) = false,
  enabled = true,
) {
  const client = useQueryClient();
  const previous = useRef<{ path: string; polling: boolean } | undefined>(
    undefined,
  );
  const controlled = typeof poll === "boolean";
  const polling = typeof poll === "boolean" && poll && enabled;
  const query = useQuery({
    queryKey: [path],
    queryFn: ({ signal }) => api<T>(path, { signal }),
    enabled,
    refetchInterval: (query) =>
      (typeof poll === "function" ? poll(query.state.data) : poll)
        ? 4000
        : false,
  });
  useEffect(() => {
    const last = previous.current;
    previous.current = { path, polling };
    if (
      !controlled ||
      !enabled ||
      polling ||
      !last?.polling ||
      last.path !== path
    )
      return;
    // A parent reaching its terminal state does not mean this query has its
    // final data. Cancel even an initial stale request before one last fetch.
    let disposed = false;
    void client.cancelQueries({ queryKey: [path], exact: true }).then(() => {
      if (!disposed) void query.refetch();
    });
    return () => {
      disposed = true;
    };
  }, [client, controlled, enabled, path, polling, query.refetch]);
  return query;
}

export const send = <T>(path: string, method: string, body?: unknown) =>
  api<T>(path, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
  });


import { queryOptions, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";

export type BrowserSession = {
  site?: string | null;
  session_id: string;
  project_id?: string;
  scope: string;
  account?: "A" | "B";
  proactive?: boolean;
  can_navigate?: boolean;
  run_id: string;
  human: boolean;
  reason: string;
  takeover_status?: "pending" | "handed_back" | "expired" | "cancelled" | null;
  takeover_reason?: string;
  failure_code?: string;
  recovery_required?: boolean;
  cleanup_pending?: boolean;
  prepare_pending?: boolean;
  handback_pending?: boolean;
  attempt?: number;
};

export function loginBrowserOptions() {
  return queryOptions({
    queryKey: ["/login-browser"],
    queryFn: async ({ signal }) => {
      const sessions = await api<BrowserSession[]>("/login-browser", {
        cache: "no-store",
        signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
      });
      if (!Array.isArray(sessions)) throw new Error("无效的人工登录状态响应");
      return sessions;
    },
    refetchInterval: 2000,
    staleTime: 1000,
    retry: false,
    retryOnMount: false,
  });
}

export function useLoginBrowserSessions() {
  return useQuery(loginBrowserOptions());
}

export function loginBrowserSessionOptions(sessionId: string) {
  return queryOptions({
    queryKey: ["/login-browser", sessionId],
    queryFn: async ({ signal }) => {
      const session = await api<BrowserSession>(
        `/login-browser/${encodeURIComponent(sessionId)}`,
        {
          cache: "no-store",
          signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
        },
      );
      if (!session || session.session_id !== sessionId)
        throw new Error("无效的人工登录会话响应");
      return session;
    },
    enabled: !!sessionId,
    refetchInterval: (query) => {
      if (
        query.state.error instanceof ApiError &&
        [404, 410].includes(query.state.error.status)
      )
        return false;
      const session = query.state.data;
      // cleanup_pending already covers an unfinished prepare.
      return session &&
        loginSessionTerminal(session) &&
        !session.cleanup_pending &&
        !session.handback_pending
        ? false
        : 2000;
    },
    staleTime: 1000,
    retry: false,
    retryOnMount: false,
  });
}

export function useLoginBrowserSession(sessionId: string) {
  const client = useQueryClient();
  return useQuery({
    ...loginBrowserSessionOptions(sessionId),
    initialData: () =>
      client
        .getQueryData<BrowserSession[]>(loginBrowserOptions().queryKey)
        ?.find((session) => session.session_id === sessionId),
    initialDataUpdatedAt: 0,
  });
}

export function loginSessionTerminal(session: BrowserSession): boolean {
  return ["handed_back", "cancelled", "expired"].includes(
    session.takeover_status || "",
  );
}

export function loginSessionLabel(session: BrowserSession): string {
  if (session.takeover_status === "handed_back") return "已交还，继续原页面";
  if (
    session.takeover_status === "cancelled" &&
    session.takeover_reason === "operator_cancelled"
  )
    return "已取消登录";
  if (session.prepare_pending) return "正在准备登录页面";
  const failure = loginSessionFailure(session);
  if (failure === "recovery") return "浏览器需要恢复";
  if (failure === "lost") return "本次接管已失效";
  if (failure === "unconfirmed") return "交还结果待确认";
  if (session.takeover_status === "expired") return "人工等待已过期";
  if (session.takeover_status === "cancelled") return "已取消登录";
  return session.human ? "人工接管中" : "AI 控制中";
}

/** A transport or timeout failure leaves the outcome unknown, not failed. */
export function isUncertainBrowserCode(code?: string | null): boolean {
  return code === "browser_transport_error" || code === "browser_timeout";
}

export function loginSessionFailure(
  session: BrowserSession,
): "lost" | "recovery" | "unconfirmed" | null {
  const failure = browserFailureForCode(session.failure_code);
  if (failure === "lost") return "lost";
  if (session.recovery_required) return "recovery";
  if (session.takeover_reason === "browser_unavailable") return "recovery";
  if (
    session.takeover_status === "pending" &&
    (isUncertainBrowserCode(session.failure_code) ||
      session.failure_code === "browser_frame_unavailable")
  )
    return null;
  return failure || (session.failure_code ? "recovery" : null);
}

export function loginBrowserFailure(
  cause: unknown,
): "lost" | "recovery" | "unconfirmed" | null {
  if (!(cause instanceof ApiError)) return null;
  const failure = browserFailureForCode(cause.code);
  if (failure === "unconfirmed") return failure;
  if ([404, 410].includes(cause.status)) return "lost";
  return failure;
}

/** Classify a browser failure code reported without an HTTP error. */
export function browserFailureForCode(
  code?: string | null,
): "lost" | "recovery" | "unconfirmed" | null {
  if (code === "browser_handback_pending") return "unconfirmed";
  if (
    [
      "browser_request_ended",
      "browser_not_holder",
      "browser_stale_epoch",
      "browser_human_control",
    ].includes(code || "")
  )
    return "lost";
  if (
    [
      "browser_result_unknown",
      "browser_transport_error",
      "browser_timeout",
      "browser_backend_unavailable",
      "browser_release_pending",
      "browser_service_closed",
    ].includes(code || "")
  )
    return "recovery";
  return null;
}

export function loginProjectId(session: BrowserSession): string {
  return session.project_id || session.run_id.split("/")[0] || "";
}

export function takeoverPath(sessionId: string): string {
  return `/login-browser/${encodeURIComponent(sessionId)}`;
}

export type HumanActionResult = {
  version?: string;
  http_portable?: boolean;
  browser_portable?: boolean;
  status?: string;
  reason?: string;
  failure_code?: string;
  recovery_required?: boolean;
  cleanup_pending?: boolean;
  handed_back?: boolean;
};

/** Send one takeover action (input, done, no_account, dismiss) for a session. */
export function humanAction(sessionId: string, body: unknown) {
  return browserApi<HumanActionResult>(
    `/${encodeURIComponent(sessionId)}/human`,
    "POST",
    body,
  );
}

/** Only an explicit handed_back confirmation ends the takeover as done. */
export function isConfirmedHandback(result: HumanActionResult): boolean {
  return result.status === "handed_back" && result.handed_back === true;
}

export async function browserApi<T>(
  path: string,
  method: "GET" | "POST",
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  return api<T>("/login-browser" + path, {
    method,
    cache: "no-store",
    signal: AbortSignal.any([
      ...(signal ? [signal] : []),
      AbortSignal.timeout(75000),
    ]),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

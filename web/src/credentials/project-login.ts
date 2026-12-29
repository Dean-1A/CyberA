import { queryOptions } from "@tanstack/react-query";
import { api, projectPath } from "../lib/api";
import type { BrowserSession } from "./login-browser";

export type ProjectLoginState = {
  available: boolean | null;
  reason: "operator_no_account" | null;
  decision_hint_id: string | null;
  // Sites the user said they have no account for; other sites still log in.
  skipped_sites?: string[];
  sessions: BrowserSession[];
  can_prepare?: boolean;
  // Accounts provided at creation; a "none" account is never offered.
  accounts?: ("A" | "B")[];
};

export function projectLoginOptions(projectId: string, poll = true) {
  const path = projectPath(projectId, "login");
  return queryOptions({
    queryKey: [path],
    queryFn: ({ signal }) =>
      api<ProjectLoginState>(path, {
        cache: "no-store",
        signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
      }),
    refetchInterval: poll ? 2000 : false,
    staleTime: 1000,
    retry: false,
    retryOnMount: false,
  });
}

export function prepareLogin(projectId: string, account: "A" | "B") {
  return api<{ session_id: string }>(projectPath(projectId, "login/prepare"), {
    method: "POST",
    cache: "no-store",
    signal: AbortSignal.timeout(95000),
    body: JSON.stringify({ account }),
  });
}

export function setLoginAvailability(
  projectId: string,
  body: { available: boolean } & Record<string, unknown>,
): Promise<unknown> {
  return api(projectPath(projectId, "login/availability"), {
    method: "POST",
    cache: "no-store",
    signal: AbortSignal.timeout(10000),
    body: JSON.stringify(body),
  });
}

export function projectLoginPath(projectId: string): string {
  return `/projects/${encodeURIComponent(projectId)}/approvals?tab=login`;
}

import { requireOkResponse, send } from "../../lib/api";
import {
  fromEgressHeadersForm,
  isEgressHeadersActive,
  type EgressHeadersFormValue,
} from "../../investigation/EgressHeadersFields";
import type { Detail, EgressPacing } from "../../lib/types";

export interface DastCreateValues {
  title: string;
  entry_url: string;
  // Accounts the project may log in with; omitted means anonymous testing.
  account_mode?: "none" | "single" | "dual";
  scope_note?: string;
  hint?: string;
  preferred_worker?: string;
  runtime_profile?: string;
  // Someone answers the Agent's OTP and decision questions while it runs.
  operator_attended?: boolean;
  // Decide Quiet Mode is off unless the creator turns it on.
  decide_quiet_mode?: boolean;
  // Active egress pacing; full speed (with passive 429/WAF backoff) unless set.
  egress_pacing?: EgressPacing;
  // Per-project custom User-Agent and request headers at the recording gateway.
  egress_headers?: EgressHeadersFormValue;
}

// Two-label public suffixes; mirrors dispatcher_contracts.models._SHARED_SUFFIXES.
const SHARED_SUFFIXES = new Set([
  "ac.cn", "com.cn", "edu.cn", "gov.cn", "net.cn", "org.cn",
  "com.hk", "com.tw", "com.sg", "com.au", "net.au", "org.au", "com.br",
  "co.uk", "org.uk", "ac.uk", "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "co.nz",
]);

function entryHost(entryUrl: string | undefined): string | undefined {
  try {
    const host = new URL((entryUrl ?? "").trim()).hostname.toLowerCase();
    return host.replace(/\.$/, "") || undefined;
  } catch {
    return undefined;
  }
}

export function isIpHost(host: string): boolean {
  return /^\[.*\]$/.test(host) || /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

/** Proxy domain choices for an entry URL: the host, then each parent wildcard
 * up to its site. Defaults are the host plus the site wildcard, as on the
 * server; IP entries have none because IPs never use the proxy. */
export function proxyHostChoices(entryUrl: string | undefined): {
  defaults: string[];
  options: string[];
} {
  const host = entryHost(entryUrl);
  if (!host || isIpHost(host)) return { defaults: [], options: [] };
  const labels = host.split(".");
  const keep = SHARED_SUFFIXES.has(labels.slice(-2).join(".")) ? 3 : 2;
  const wildcards: string[] = [];
  for (let i = 1; labels.length - i >= keep; i++)
    wildcards.push(`*.${labels.slice(i).join(".")}`);
  const site = labels.slice(-keep).join(".");
  const siteWildcard =
    site.includes(".") && !SHARED_SUFFIXES.has(site) ? [`*.${site}`] : [];
  if (host === site && siteWildcard.length) wildcards.push(siteWildcard[0]);
  return {
    defaults: [host, ...siteWildcard],
    options: [host, ...wildcards],
  };
}

export function validateDastMaterial(file: File): string | undefined {
  if (!file.name.toLowerCase().endsWith(".zip"))
    return "请选择 ZIP 格式的素材包";
  if (!file.size) return "素材包不能为空";
  if (file.size > 20 * 1024 ** 3) return "ZIP 素材包不能超过 20 GiB";
  return undefined;
}

export async function createDastProject(
  values: DastCreateValues,
  material?: File,
): Promise<Detail> {
  const egressHeaders = values.egress_headers
    ? fromEgressHeadersForm(values.egress_headers)
    : undefined;
  const request = {
    project_type: "dast",
    title: values.title,
    entry_url: values.entry_url,
    account_mode: values.account_mode || "none",
    scope_note: values.scope_note || undefined,
    hint: values.hint || undefined,
    preferred_worker: values.preferred_worker || undefined,
    runtime_profile: values.runtime_profile || undefined,
    operator_attended: values.operator_attended ?? false,
    decide_quiet_mode: values.decide_quiet_mode ? true : undefined,
    egress_pacing:
      values.egress_pacing && values.egress_pacing !== "off"
        ? values.egress_pacing
        : undefined,
    egress_headers: isEgressHeadersActive(egressHeaders)
      ? egressHeaders
      : undefined,
  };
  if (!material) return send<Detail>("/projects", "POST", request);
  const error = validateDastMaterial(material);
  if (error) throw new Error(error);
  const body = new FormData();
  body.append("request", JSON.stringify(request));
  body.append("material", material);
  // The browser supplies the multipart boundary, not the JSON API helper.
  const response = await fetch("/api/projects/dast", { method: "POST", body });
  await requireOkResponse(response);
  return response.json() as Promise<Detail>;
}

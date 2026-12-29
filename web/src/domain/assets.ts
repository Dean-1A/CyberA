// The one vocabulary for assets: every view (project assets, coverage ledger,
// global ledger) labels and splits an asset the same way.
import type { AssetIdentity, AssetKind } from "../investigation/products/types";

export const assetKindLabels: Record<AssetKind, string> = {
  endpoint: "API 接口",
  domain: "域名",
  web_origin: "Web 站点",
  service: "服务 / 端口",
  ip: "IP 地址",
};

export const assetKindOrder: AssetKind[] = [
  "endpoint",
  "domain",
  "web_origin",
  "service",
  "ip",
];

export const assetScopeLabels = {
  in_scope: "范围内",
  unknown: "授权待确认",
  out_of_scope: "范围外",
};

export function assetKindLabel(kind: string): string {
  return assetKindLabels[kind as AssetKind] || kind;
}

export function validHost(value: string | undefined | null): string | null {
  if (!value || /[\s/?#@]/.test(value)) return null;
  try {
    // A structured host may be IPv6; URL parsing validates it without resolving it.
    const authority =
      value.includes(":") && !value.startsWith("[") ? `[${value}]` : value;
    return new URL(`https://${authority}`).hostname
      .replace(/^\[|\]$/g, "")
      .toLowerCase();
  } catch {
    return null;
  }
}

export type AssetLike = {
  kind: string;
  label: string;
  identity?: AssetIdentity | null;
  /** Server-determined host; an explicit null is final. */
  host?: string | null;
};

function urlParts(value: string): { name: string; host: string } | null {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return null;
  try {
    const url = new URL(value);
    return { name: url.pathname + url.search, host: url.host };
  } catch {
    return null;
  }
}

/**
 * Method, display name and host of an asset. Structured identity wins; a bare
 * label ("GET https://host/path", "https://host") is split as a fallback.
 */
export function assetParts(item: AssetLike): {
  method: string | null;
  name: string;
  host: string | null;
} {
  const identity = item.identity || {};
  const host =
    item.host !== undefined
      ? validHost(item.host)
      : validHost(
          item.kind === "endpoint" ? identity.origin?.host : identity.host,
        );
  // The scheme tells http and https origins apart, so non-endpoints keep the label.
  if (item.kind !== "endpoint") return { method: null, name: item.label, host };
  const label = item.label.match(/^([A-Z]+)\s+(.*)$/);
  const method =
    typeof identity.method === "string" && identity.method
      ? identity.method
      : label?.[1] || null;
  if (typeof identity.path === "string" && identity.path)
    return { method, name: identity.path, host };
  const target = label?.[2] || item.label;
  const url = urlParts(target);
  return url
    ? { method, name: url.name, host: host ?? validHost(url.host.split(":")[0]) }
    : { method, name: target, host };
}

/** One-line asset name: "GET /path" for endpoints, the label otherwise. */
export function assetName(item: AssetLike): string {
  const { method, name } = assetParts(item);
  return method ? `${method} ${name}` : name;
}

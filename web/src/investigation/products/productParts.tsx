import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Tag } from "antd";
import { ArrowRightOutlined } from "@ant-design/icons";
import type { UrlParamValues } from "../../shared/lib/useUrlParams";
import { assetScopeLabels } from "../../domain/assets";
import type { Asset } from "./types";

export const roleLabels: Record<string, string> = {
  planned: "计划目标",
  discovered: "执行发现",
  context: "背景引用",
  touched: "实际触达",
  imported: "情报导入",
  derived: "身份派生",
  material: "材料静态登记，未线上实测",
};
export const sourceLabel = (asset: Asset) =>
  roleLabels[asset.role] || "Agent 观察声明";
export const scopeTag = (asset: Asset) => (
  <Tag
    className={`product-scope is-${asset.scope_status}`}
    color={asset.scope_status === "unknown" ? "warning" : undefined}
  >
    {assetScopeLabels[asset.scope_status]}
  </Tag>
);
export const urlQuery = (values: Record<string, string | number | undefined>) => {
  const query = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value !== undefined && value !== "") query.set(key, String(value));
  });
  return query.toString();
};

/** URL state and links every product view shares. */
export interface ProductContext {
  id: string;
  params: URLSearchParams;
  update: (values: UrlParamValues, replace?: boolean) => void;
  reveal: (values: UrlParamValues) => void;
  stepLink: (stepId: string, label?: string) => ReactNode;
  factLink: (factId: string) => ReactNode;
}

export function productLinks(id: string) {
  const stepLink = (stepId: string, label = stepId) => (
    <Link
      to={`/projects/${id}/investigation?${urlQuery({ node: `intent:${stepId}` })}`}
    >
      {label} <ArrowRightOutlined />
    </Link>
  );
  const factLink = (factId: string) => (
    <Link to={`/projects/${id}/investigation?${urlQuery({ node: factId })}`}>
      {factId} <ArrowRightOutlined />
    </Link>
  );
  return { stepLink, factLink };
}

import type { ReactNode } from "react";
import "./directory.css";

/** Group caption in a directory list: "资产维度", "域名空间". */
export function DirectoryCaption({
  children,
  extra,
}: {
  children: ReactNode;
  extra?: ReactNode;
}) {
  return (
    <div className="directory-caption">
      <span>{children}</span>
      {extra && <span>{extra}</span>}
    </div>
  );
}

/**
 * One filter entry in a directory: icon, label, count. Used by the global
 * asset ledger sidebar and the project asset directory alike.
 */
export function DirectoryItem({
  icon,
  label,
  count,
  active,
  onClick,
  title,
  className,
}: {
  icon?: ReactNode;
  label: ReactNode;
  count?: ReactNode;
  active: boolean;
  onClick: () => void;
  title?: string;
  className?: string;
}) {
  return (
    <button
      type="button"
      className={["directory-item", active && "is-active", className]
        .filter(Boolean)
        .join(" ")}
      aria-pressed={active}
      title={title}
      onClick={onClick}
    >
      {icon}
      <span className="directory-item-label">{label}</span>
      {count !== undefined && <b className="directory-item-count">{count}</b>}
    </button>
  );
}

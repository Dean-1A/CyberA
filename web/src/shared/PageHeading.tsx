import type { ReactNode, Ref } from "react";
import "./page-heading.css";

/**
 * Title block of every page — global pages and project product views alike.
 * One type scale, one actions slot, one meta row; pages never hand-roll an h1/h2.
 */
export function PageHeading({
  title,
  description,
  meta,
  actions,
  className,
}: {
  title: ReactNode;
  description?: ReactNode;
  /** Row under the description: a StatList, a mode switch, filters. */
  meta?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <header
      className={className ? `page-heading ${className}` : "page-heading"}
    >
      <div className="page-heading-main">
        <div className="page-heading-text">
          <h1>{title}</h1>
          {description && <p>{description}</p>}
        </div>
        {actions && <div className="page-heading-actions">{actions}</div>}
      </div>
      {meta && <div className="page-heading-meta">{meta}</div>}
    </header>
  );
}

/** Count shown beside a heading, e.g. pending approvals. */
export function HeadingCount({ children }: { children: ReactNode }) {
  return <span className="page-heading-count">{children}</span>;
}

export type Stat = {
  label: ReactNode;
  value: ReactNode;
  icon?: ReactNode;
  tone?: "ok" | "warn" | "bad" | "brand" | "info";
  /** A figure that narrows the list below (or opens the view it counts). */
  onClick?: () => void;
  /** The list is currently filtered by this figure. */
  active?: boolean;
};

/**
 * Inline key figures. A figure with `onClick` is a toggle for the list it
 * summarises, so the header is a way in rather than a readout.
 */
export function StatList({
  label,
  items,
  size,
}: {
  label: string;
  items: Stat[];
  /** "large" for landing pages: label above a bigger figure. */
  size?: "large";
}) {
  const className = ["stat-list", size === "large" && "is-large"].filter(Boolean).join(" ");
  const itemClass = (item: Stat) =>
    [item.tone && `is-${item.tone}`, item.active && "is-active"].filter(Boolean).join(" ") || undefined;
  if (!items.some((item) => item.onClick))
    return (
      <dl className={className} aria-label={label}>
        {items.map((item, index) => (
          <div key={index} className={itemClass(item)}>
            <dt>
              {item.icon}
              {item.label}
            </dt>
            <dd>{item.value}</dd>
          </div>
        ))}
      </dl>
    );
  return (
    <div className={`${className} is-interactive`} role="group" aria-label={label}>
      {items.map((item, index) => {
        const body = (
          <>
            <span className="stat-label">
              {item.icon}
              {item.label}
            </span>
            <strong className="stat-value">{item.value}</strong>
          </>
        );
        return item.onClick ? (
          <button
            key={index}
            type="button"
            className={itemClass(item)}
            aria-pressed={item.active ?? false}
            onClick={item.onClick}
          >
            {body}
          </button>
        ) : (
          <div key={index} className={itemClass(item)}>
            {body}
          </div>
        );
      })}
    </div>
  );
}

/**
 * Header row of a list panel: title, count, links on the left; filters on the
 * right. Wraps below 640px of panel width.
 */
export function ListToolbar({
  title,
  count,
  extra,
  headingRef,
  children,
}: {
  title?: ReactNode;
  count?: ReactNode;
  /** Small links or info buttons that belong to the title. */
  extra?: ReactNode;
  /** Lets a page move focus to the list title after switching views. */
  headingRef?: Ref<HTMLHeadingElement>;
  /** Search input, selects, refresh button. */
  children?: ReactNode;
}) {
  return (
    <div className="list-toolbar">
      {title && (
        <div className="list-toolbar-title">
          <h3 ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
            {title}
          </h3>
          {count !== undefined && count !== null && (
            <span className="list-count">{count}</span>
          )}
          {extra}
        </div>
      )}
      {children && <div className="list-toolbar-filters">{children}</div>}
    </div>
  );
}

import { useId, type ReactNode } from "react";
import "./inspector.css";

/**
 * Top of every detail panel (asset, finding, coverage record, ledger asset):
 * status tags, the object's name, where it lives. One type scale everywhere.
 */
export function InspectorHead({
  tags,
  title,
  subtitle,
  action,
  prose = false,
}: {
  /** Kind badge, scope and status tags. */
  tags?: ReactNode;
  title: ReactNode;
  /** Host, location or other one-line context under the title. */
  subtitle?: ReactNode;
  /** Small control on the tag row, e.g. "返回列表". */
  action?: ReactNode;
  /** Sentence-length titles (fact claims, step descriptions) at body size. */
  prose?: boolean;
}) {
  return (
    <header className="inspector-head">
      {(tags || action) && (
        <div className="inspector-head-tags">
          {tags}
          {action && <span className="inspector-head-action">{action}</span>}
        </div>
      )}
      <h2
        className={["inspector-head-title", prose && "is-prose"]
          .filter(Boolean)
          .join(" ")}
      >
        {title}
      </h2>
      {subtitle && <p className="inspector-head-subtitle">{subtitle}</p>}
    </header>
  );
}

/** A titled block inside a detail panel; its heading names the region. */
export function InspectorSection({
  title,
  count,
  extra,
  className,
  children,
}: {
  title: ReactNode;
  count?: ReactNode;
  /** Right-aligned control on the title row. */
  extra?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section
      className={className ? `inspector-section ${className}` : "inspector-section"}
      aria-labelledby={id}
    >
      <h3 className="inspector-section-title" id={id}>
        <span>{title}</span>
        {count !== undefined && count !== null && (
          <span className="list-count">{count}</span>
        )}
        {extra && <span className="inspector-section-extra">{extra}</span>}
      </h3>
      {children}
    </section>
  );
}

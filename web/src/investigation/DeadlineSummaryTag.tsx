import { Popover, Tag } from "antd";
import type { Detail } from "../lib/types";

type DeadlineSummary = NonNullable<Detail["deadline_summary"]>;

/** What a project that ran out of time left behind, as one header tag; the
 * findings and unfinished directions open in a popover instead of the header. */
export default function DeadlineSummaryTag({
  summary,
}: {
  summary: DeadlineSummary;
}) {
  const label = `${summary.findings.length} 条发现 · ${summary.unfinished_steps.length} 个未完成方向`;
  return (
    <Popover
      trigger="click"
      placement="bottomLeft"
      title="时限到达时的进度"
      content={
        <div className="deadline-summary">
          <p className="deadline-summary-meta">
            有效执行 {summary.execution_seconds} 秒，预算 {summary.budget_seconds} 秒
          </p>
          {!!summary.findings.length && (
            <section>
              <h4>发现</h4>
              <p>
                {summary.findings
                  .map((f) => `#${f.id}${f.validation_level ? ` · ${f.validation_level}` : ""}`)
                  .join("，")}
              </p>
            </section>
          )}
          {!!summary.unfinished_steps.length && (
            <section>
              <h4>未完成方向</h4>
              <ul>
                {summary.unfinished_steps.map((s) => (
                  <li key={s.id}>
                    <b>{s.id}</b>
                    <span className="deadline-summary-text">{s.description}</span>
                    <span className="deadline-summary-text is-muted">
                      {s.checkpoint || "尚无检查点"}
                    </span>
                    {!![...s.from_facts, ...s.produced].length && (
                      <span className="deadline-summary-facts">
                        {[...s.from_facts, ...s.produced].join(", ")}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      }
    >
      <Tag
        className="cursor-pointer"
        role="button"
        tabIndex={0}
        aria-label={`${label}，查看详情`}
        onKeyDown={(event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            event.currentTarget.click();
          }
        }}
      >
        {label}
      </Tag>
    </Popover>
  );
}

import type { ReactNode } from "react";
import "./detail-fields.css";

const labels: Record<string, string> = {
  task_kind: "任务类型",
  summary: "摘要",
  rationale: "判断依据",
  status: "状态",
  description: "说明",
  claim: "结论",
  evidence: "证据",
  evidence_ids: "证据引用",
  path: "文件路径",
  symbol: "符号",
  question: "待回答问题",
  reason: "原因",
  note: "备注",
  notes: "备注",
  effects: "语义影响",
  intents: "后续探索",
  from_facts: "依据事实",
  to: "产出事实",
  result: "结果",
  counterevidence: "反证",
  proof_gaps: "证据缺口",
  mechanism: "机理",
  preconditions: "前提",
  poe_level: "实证等级",
  verification_status: "实证状态",
  verification_note: "验证说明",
  evidence_quotes: "证据原文摘录",
  severity: "严重性",
  remediation: "修复建议",
  root_cause: "根因",
  disposition: "处置结论",
  attack_path: "攻击路径",
  exploitability: "可利用性",
  poc: "验证方案",
  tool_name: "提交工具",
  arguments: "结果字段",
  error_detail: "错误详情",
};

// 扩展属性和工具结果允许自由字段；保留内容，但不把 JSON 语法暴露给读者。
export function DetailValue({ value }: { value: unknown }) {
  if (value == null || value === "")
    return <span className="detail-muted">未记录</span>;
  if (typeof value === "boolean") return <>{value ? "是" : "否"}</>;
  if (Array.isArray(value)) {
    return value.length ? (
      <ul className="detail-list">
        {value.map((item, index) => (
          <li key={index}>
            <DetailValue value={item} />
          </li>
        ))}
      </ul>
    ) : (
      <span className="detail-muted">无</span>
    );
  }
  if (typeof value === "object") {
    return (
      <DetailFields
        rows={Object.entries(value).map(([key, item]) => [
          labels[key] || key.replaceAll("_", " "),
          <DetailValue value={item} />,
        ])}
      />
    );
  }
  return <span className="detail-text">{String(value)}</span>;
}

export function DetailFields({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="detail-fields">
      {rows.map(([label, value], index) => (
        <div className="detail-row" key={`${label}:${index}`}>
          <dt>{label}</dt>
          <dd>{value ?? <span className="detail-muted">未记录</span>}</dd>
        </div>
      ))}
    </dl>
  );
}

export function DetailSection({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <section className="detail-section">
      <h3>{title}</h3>
      {children}
    </section>
  );
}

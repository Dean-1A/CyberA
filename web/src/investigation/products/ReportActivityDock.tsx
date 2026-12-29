import { useEffect, useId, useState, type ReactNode } from "react";
import { CloseOutlined, DownOutlined, UpOutlined } from "@ant-design/icons";
import { isReportBusy, type ReportExecution } from "./report-state";

/** Non-modal, page-local tools panel. Collapsing it never stops generation. */
export function ReportActivityDock({ execution, children }: {
  execution: ReportExecution | null;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const contentId = useId();
  const phase = execution?.phase ?? "idle";
  const busy = isReportBusy(phase);
  useEffect(() => { if (busy) setOpen(true); }, [execution?.projectId, busy]);
  const status = phase === "idle" ? "未开始" : phase === "done" ? "已保存"
    : phase === "error" ? "生成失败" : phase === "stopped" ? "已停止"
    : phase === "writing" ? "正在写入正文" : "正在读取材料";
  const calls = execution?.events.filter(event => event.kind === "tool_use").length ?? 0;
  return <aside className={`report-activity-dock${open ? " is-open" : ""}`} aria-label="报告生成过程" onKeyDown={event => {
    if (event.key === "Escape") setOpen(false);
  }}>
    <div className="report-dock-head">
      <button type="button" className="report-dock-toggle" aria-expanded={open} aria-controls={contentId} onClick={() => setOpen(value => !value)}>
        <span>生成过程</span><span className="report-dock-status" data-phase={phase}>{status}</span>
        {open ? <DownOutlined /> : <UpOutlined />}
      </button>
      {open && <button type="button" className="report-dock-close" aria-label="收起生成过程" onClick={() => setOpen(false)}><CloseOutlined /></button>}
    </div>
    <div id={contentId} hidden={!open} className="report-dock-content">
      <div className="report-dock-meta"><span>{calls} 次工具调用</span><span>{execution?.elapsed ?? 0} 秒</span></div>
      {children}
    </div>
  </aside>;
}

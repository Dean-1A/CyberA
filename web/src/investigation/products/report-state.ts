import type { RunEvent } from "../../lib/types";
import type { ReportPhase } from "../../../report-viewer/src/document";

export { reportDocument } from "../../../report-viewer/src/document";
export type { ReportPhase, ReportVersionChoice, SavedReport } from "../../../report-viewer/src/document";

export type ReportExecution = { projectId: string; modelId: string; modelName?: string; phase: ReportPhase; elapsed: number; events: RunEvent[]; turn?: number; activeTool?: string; error?: string; eventsError?: string };
export const isReportBusy = (phase: ReportPhase) => !["idle", "done", "stopped", "error"].includes(phase);
export const reportStages: Record<ReportPhase, string> = {
  idle: "准备生成", collecting: "正在收集项目材料", materials_ready: "材料已就绪",
  connecting: "正在连接所选模型", waiting: "等待模型 / 工具输出",
  writing: "正在撰写并保存草稿", done: "报告生成完成", stopped: "已停止生成", error: "生成未完成",
};

const stepKinds = new Set(["think", "tool_use", "tool_result"]);

/** The report panel shows reasoning and tool calls of the real Dispatcher events. */
export function reportSteps(events: readonly RunEvent[]): RunEvent[] {
  const steps: RunEvent[] = [];
  for (const event of events) {
    if (!stepKinds.has(event.kind)) continue;
    const step = { ...event, turn_index: event.turn_index ?? 1 };
    if (event.kind === "think") {
      if (!event.content) continue;
      const previous = steps.at(-1);
      // Streaming chunks form one reasoning block, not dozens of tiny cards.
      if (previous?.kind === "think" && previous.turn_index === step.turn_index) {
        previous.content += event.content;
        continue;
      }
    } else {
      step.tool_name = event.tool_name || "tool";
      step.content = event.content || (event.kind === "tool_use" ? "调用参数未记录" : "工具输出未记录");
    }
    steps.push(step);
  }
  return steps;
}

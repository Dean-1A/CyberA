import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ReportExecutionInspect } from "../src/investigation/products/ReportExecutionInspect";
import { reportSteps, type ReportExecution } from "../src/investigation/products/report-state";

it("renders durable report execution shell without redundant explanatory copy", () => {
  const html = renderToStaticMarkup(<ReportExecutionInspect execution={null} />);
  expect(html).not.toContain("模型开始");
  expect(html).toContain("暂无本次执行事件");
  expect(html).not.toContain("刷新或重新打开页面后可继续查看");
  expect(html).toContain("Agent trajectory");
});

it("uses shared turns, steps and lazy tool payload without fabricated Run metadata", () => {
  const execution: ReportExecution = {
    projectId: "p", modelId: "m", modelName: "Readable model", phase: "waiting", elapsed: 3, turn: 2,
    activeTool: "read_facts",
    events: reportSteps([
      { seq: 1, attempt: 1, kind: "status", content: "running", recorded_at: "" },
      { seq: 2, attempt: 1, kind: "tool_use", turn_index: 2, tool_name: "read_facts", call_id: "c1", content: "{}", recorded_at: "" },
      { seq: 3, attempt: 1, kind: "tool_result", turn_index: 2, tool_name: "read_facts", call_id: "c1", content: "<script>evidence</script>", recorded_at: "" },
      { seq: 4, attempt: 1, kind: "phase", content: "done", recorded_at: "" },
    ]),
  };
  const html = renderToStaticMarkup(<ReportExecutionInspect execution={execution} />);
  expect(html).toContain("Readable model");
  expect(html).toContain("第 2 轮");
  expect(html).toContain('class="context-steps"');
  expect(html).toContain('class="trajectory-scroll"');
  expect(html).toContain("Input / output");
  expect(html).not.toContain("模型开始");
  expect(html).not.toContain("模型轮次完成");
  expect(html).toContain("<time>—</time>");
  expect(html.match(/class="context-step /g)).toHaveLength(1);
  for (const absent of ["report-execution-events", "Reasoning", "Run metadata", "次执行", "usage", "<script>"]) {
    expect(html).not.toContain(absent);
  }
});

it("renders real reasoning with the same investigation run container", () => {
  const execution: ReportExecution = { projectId: "p", modelId: "m", phase: "waiting", elapsed: 1, events: reportSteps([
    { seq: 1, kind: "think", turn_index: 1, content: "核对材料中的", recorded_at: "" },
    { seq: 2, kind: "think", turn_index: 1, content: "证据", recorded_at: "" },
  ]) };
  const html = renderToStaticMarkup(<ReportExecutionInspect execution={execution} />);
  expect(html).toContain("context-run is-busy");
  expect(html).toContain("is-reason");
  expect(html).toContain("Reasoning");
  expect(html).toContain("核对材料中的证据");
  expect(html).not.toContain("已加载");
});

it("keeps execution errors and a waiting state visible", () => {
  const execution: ReportExecution = { projectId: "p", modelId: "m", phase: "waiting", elapsed: 1, events: [] };
  expect(renderToStaticMarkup(<ReportExecutionInspect execution={execution} />)).toContain("等待模型返回思考或工具调用…");
  expect(renderToStaticMarkup(<ReportExecutionInspect execution={{ ...execution, phase: "error", error: "连接中断" }} />)).toContain("连接中断");
});

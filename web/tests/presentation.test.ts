import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { DetailValue } from "../src/shared/DetailFields";
import RunDetails from "../src/runs/RunDetails";

describe("字段化详情", () => {
  it("保留零值、布尔值、空值和嵌套结果，并转义文本", () => {
    const html = renderToStaticMarkup(
      createElement(DetailValue, {
        value: {
          input_tokens: 0,
          enabled: false,
          missing: null,
          note: "<script>alert(1)</script>",
          nested: [{ summary: "完整结果" }],
        },
      }),
    );
    expect(html).toContain(">0<");
    expect(html).toContain("否");
    expect(html).toContain("未记录");
    expect(html).toContain("完整结果");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("json-scroll");
  });
  it("额度切换显示原模型、新模型和原会话来源", () => {
    const html = renderToStaticMarkup(
      createElement(RunDetails, {
        runs: [
          {
            run_id: "replacement-run",
            task_kind: "execute",
            status: "running",
            event_count: 0,
            model_switch: {
              from_run_id: "original-run",
              from_model: "grok",
              to_model: "deepseek",
              reason: "quota_exhausted",
              resume: true,
            },
          },
        ],
      }),
    );
    for (const text of [
      "额度故障切换",
      "grok",
      "deepseek",
      "original-run",
      "供应商额度耗尽",
      "恢复原会话",
    ])
      expect(html).toContain(text);
  });
  it("Run 固定字段和错误重试无需 JSON 即可读取", () => {
    const html = renderToStaticMarkup(
      createElement(RunDetails, {
        runs: [
          {
            run_id: "failed-run",
            task_kind: "explore",
            status: "failed",
            event_count: 0,
            attempts: [
              {
                attempt: 1,
                status: "failed",
                session_id: "session-one",
                error_detail: "连接中断",
              },
            ],
            usage: {
              input_tokens: 0,
              output_tokens: 0,
              cache_read_tokens: 0,
              cache_hit_rate: 0,
            },
          },
        ],
      }),
    );
    for (const text of [
      "Run ID",
      "Token 用量",
      "0%",
      "第 1 次",
      "session-one",
      "连接中断",
    ])
      expect(html).toContain(text);
    expect(html).not.toContain("json-scroll");
  });
});

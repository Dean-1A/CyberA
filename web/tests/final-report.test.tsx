import { afterEach, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { FinalReport } from "../src/investigation/products/FinalReport";
import { EvidenceCardContent } from "../src/investigation/products/EvidenceCardDrawer";
import type { CompletionSummary, EvidenceCard } from "../src/lib/types";

afterEach(() => vi.unstubAllGlobals());

function render(models: {llm_model_id:string; display_name:string; available:boolean}[], readOnly = false, saved = false, reproduction = true, finished = true) {
  const client = new QueryClient({defaultOptions:{queries:{retry:false,gcTime:Infinity}}});
  client.setQueryData(["/llm/models"], {models});
  client.setQueryData(["report-profiles", "p"], {profiles: [{id: "src-generic", name: "通用 SRC 漏洞提交", version: "1"}, {id: "example-src", name: "Example SRC", version: "1"}]});
  client.setQueryData(["report-saved", "p"], saved ? { markdown: "# 完成报告内容", model_id: "saved-model", saved_at: "2026-01-01T00:00:00Z", chars: 8, revision: "r" } : null);
  try {
    return renderToStaticMarkup(<QueryClientProvider client={client}><MemoryRouter><FinalReport projectId="p" finished={finished} readOnly={readOnly} reproduction={reproduction} /></MemoryRouter></QueryClientProvider>);
  } finally {client.clear();}
}

it("offers configured models without settings navigation or automatic generation", () => {
  const fetch=vi.fn(); vi.stubGlobal("fetch",fetch);
  const html=render([{llm_model_id:"shared",display_name:"已有模型",available:true}]);
  expect(html).toContain("报告模型");
  expect(html).toContain("报告规范");
  expect(html).toContain("通用 SRC 漏洞提交");
  expect(html).toContain("已有模型");
  expect(html).toMatch(/<input[^>]*aria-label="允许复现"[^>]*checked=""/);
  expect((html.match(/type="checkbox"/g) || [])).toHaveLength(1);
  expect(html).not.toContain('/settings/models');
  expect(html).not.toContain("项目安全报告");
  expect(html).not.toContain("CYBER_AGENT_LLM");
  expect(fetch).not.toHaveBeenCalled();
});

it("hides reproduction where the project type does not allow it", () => {
  vi.stubGlobal("fetch", vi.fn());
  const html=render([{llm_model_id:"shared",display_name:"已有模型",available:true}], false, false, false);
  expect(html).not.toContain("允许复现");
  expect(html).not.toContain('type="checkbox"');
});

it("explains empty shared model directory", () => {
  const html=render([]);
  expect(html).toContain("无可用报告模型");
  expect(html).toContain("disabled");
});

it("reopens the durable completed report without generating", () => {
  const html = render([], false, true);
  expect(html).toContain("完成报告内容");
  expect(html).toContain("导出 MD");
  expect(html).toContain("导出 ZIP");
  expect(html).toContain("saved-model");
});

it("history can read and export but cannot generate or choose models", () => {
  const html = render([], true, true);
  expect(html).toContain("完成报告内容");
  expect(html).toContain("导出 ZIP");
  expect(html).not.toContain("生成报告");
  expect(html).not.toContain("报告模型");
  expect(html).not.toContain("报告规范");
  expect(html).not.toContain("无可用报告模型");
});

it("history without saved data explains the read-only boundary", () => {
  expect(render([], true)).toContain("无已保存报告");
});

it("keeps generation disabled until the project finishes and says why", () => {
  vi.stubGlobal("fetch", vi.fn());
  const models = [{llm_model_id:"shared",display_name:"已有模型",available:true}];
  const running = render(models, false, false, true, false);
  expect(running).toContain("项目结束后可生成报告");
  expect(running).toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*生成报告/);
  const finished = render(models);
  expect(finished).not.toContain("项目结束后可生成报告");
  expect(finished).not.toMatch(/<button[^>]*disabled=""[^>]*>(?:(?!<\/button>).)*生成报告/);
});

it("renders unified completion summary and clickable reference tokens when onReference is wired", () => {
  vi.stubGlobal("fetch", vi.fn());
  const summary: CompletionSummary = {
    run_status: "completed",
    goal_outcome: "completed_with_unverified_gaps",
    outcome_category: "achieved_with_gaps",
    reported_count: 2,
    machine_reproduced_count: 1,
    human_confirmed_count: 1,
    coverage_gaps: 3,
    denominator_scope: {
      in_scope_assets: 5,
      total_assets: 7,
      tested_assets: 4,
      risk_entries: 6,
      scope_label: "范围内资产 4/5（总资产 7 · 风险项 6）",
    },
    ledger_empty: false,
  };
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client.setQueryData(["/llm/models"], { models: [] });
  client.setQueryData(["report-profiles", "p"], { profiles: [] });
  client.setQueryData(["report-saved", "p"], {
    markdown: "# 报告\n请复核 Finding #12 与支撑事实 f003。",
    model_id: "saved-model",
    saved_at: "2026-01-01T00:00:00Z",
    chars: 28,
    revision: "r",
    completion_summary: summary,
  });
  try {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FinalReport
            projectId="p"
            finished
            readOnly
            onReference={vi.fn()}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(html).toContain("带未验证缺口完成");
    expect(html).toContain("上报 2 · 机器验证 1 · 人工确认 1 · 缺口 3");
    expect(html).toContain("范围内资产 4/5（总资产 7 · 风险项 6）");
    expect(html).toMatch(/<button[^>]*class="report-ref"[^>]*>Finding #12<\/button>/);
    expect(html).toMatch(/<button[^>]*class="report-ref"[^>]*>f003<\/button>/);
  } finally {
    client.clear();
  }
});

it("renders read-only finding and fact evidence cards with truncation, missing markers, and source jumps", () => {
  const findingCard: EvidenceCard = {
    kind: "finding",
    id: "12",
    finding_id: 12,
    project_id: "p",
    title: "IDOR on /api/orders",
    severity: "high",
    threat_class: "idor",
    cwe_ids: ["CWE-639"],
    poe_level: 3,
    verification_status: "verified",
    machine_reproduced: true,
    human_review_status: "confirmed",
    verification_note: null,
    risk_summary: "Cross-tenant read",
    location: "/api/orders/42",
    mechanism: "Missing owner check",
    asset_ids: ["asset-1"],
    facts: [
      {
        fact_id: "f003",
        claim: "Account B read Account A order",
        evidence: "HTTP/1.1 200 OK",
        withdrawn: false,
        withdrawn_reason: null,
        truncated: false,
        missing_reason: null,
      },
    ],
    traffic_snapshots: [
      {
        position: 1,
        traffic_id: "1-deadbeef",
        role: "proof",
        note: "Cross-account replay",
        method: "GET",
        url: "https://app.test/api/orders/42",
        status: 200,
        request_head: "GET /api/orders/42 HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\n",
        response_head: "HTTP/1.1 200 OK\r\n",
        request_preview: "GET /api/orders/42 HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\n",
        response_preview: "HTTP/1.1 200 OK\r\n{\"order\":42}",
        request_truncated: false,
        response_truncated: true,
        truncated: true,
        missing_reason: null,
      },
    ],
    truncated: true,
    missing_reason: null,
    missing_reasons: [],
    source_target: {
      view: "findings",
      path: "/projects/p/findings?finding=12",
      finding_id: 12,
    },
  };
  const findingHtml = renderToStaticMarkup(
    <EvidenceCardContent card={findingCard} onJump={vi.fn()} />,
  );
  expect(findingHtml).toContain("Finding #12 · IDOR on /api/orders");
  expect(findingHtml).toContain("高危");
  expect(findingHtml).toContain("机器复现通过");
  expect(findingHtml).toContain("人工已确认");
  expect(findingHtml).toContain("内容已截断");
  expect(findingHtml).toContain("1-deadbeef");
  expect(findingHtml).toContain("Cross-account replay");
  expect(findingHtml).toContain("定位到 Finding #12");

  const factCard: EvidenceCard = {
    kind: "fact",
    id: "f003",
    fact_id: "f003",
    project_id: "p",
    claim: "Legacy endpoint claim",
    evidence: null,
    withdrawn: true,
    withdrawn_at: "2026-01-01T00:00:00Z",
    withdrawn_reason: "Superseded by f004",
    asset_ids: ["asset-1"],
    linked_finding_ids: [12],
    artifacts: [
      "/workspace/poc/idor.py",
      { kind: "poc", name: "PoC Script", path: "/workspace/poc/run.sh", description: "Replay script" },
    ],
    created_at: "2026-01-01T00:00:00Z",
    truncated: false,
    missing_reason: "该事实未记录原始证据文本",
    missing_reasons: ["该事实未记录原始证据文本"],
    source_target: {
      view: "investigation",
      path: "/projects/p/investigation?node=f003",
      node_id: "f003",
    },
  };
  const factHtml = renderToStaticMarkup(
    <EvidenceCardContent card={factCard} onJump={vi.fn()} />,
  );
  expect(factHtml).toContain("Fact f003");
  expect(factHtml).toContain("该事实已被撤回");
  expect(factHtml).toContain("Superseded by f004");
  expect(factHtml).toContain("该事实未记录原始证据文本");
  expect(factHtml).toContain("/workspace/poc/idor.py");
  expect(factHtml).toContain("PoC Script");
  expect(factHtml).toContain("/workspace/poc/run.sh");
  expect(factHtml).toContain("Replay script");
  expect(factHtml).not.toContain("<pre");
  expect(factHtml).toContain("定位到图谱节点 f003");
});

it("parses bold citations recursively, ignores short f-tokens like f1/f12, and renders aligned GFM tables", () => {
  vi.stubGlobal("fetch", vi.fn());
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client.setQueryData(["/llm/models"], { models: [] });
  client.setQueryData(["report-profiles", "p"], { profiles: [] });
  client.setQueryData(["report-saved", "p"], {
    markdown: [
      "# 报告",
      "重点复核 **Finding #1** 与 **f001**，常规路径 /api/f1/、字段 f1 和 f12 不是事实编号，只有 f002 是。",
      "行内引用 `Finding #2` 与 `f003`，代码 `counter(f004)` 不可点击。",
      "```text",
      "Finding #3 f005",
      "```",
      "  ~~~text",
      "`f006`",
      "  ~~~~",
      "",
      "| 列 | 值 | 列 |",
      "| :--- | :---: | ---: |",
      "| **Finding #1** | f001 | f12 |",
    ].join("\n"),
    model_id: "saved-model",
    saved_at: "2026-01-01T00:00:00Z",
    chars: 80,
    revision: "r",
  });
  try {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FinalReport projectId="p" finished readOnly onReference={vi.fn()} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(html).toMatch(/<b><button[^>]*class="report-ref"[^>]*>Finding #1<\/button><\/b>/);
    expect(html).toMatch(/<b><button[^>]*class="report-ref"[^>]*>f001<\/button><\/b>/);
    expect(html).toMatch(/<button[^>]*class="report-ref"[^>]*>f002<\/button>/);
    expect(html).toMatch(/<code[^>]*><button[^>]*class="report-ref"[^>]*>Finding #2<\/button><\/code>/);
    expect(html).toMatch(/<code[^>]*><button[^>]*class="report-ref"[^>]*>f003<\/button><\/code>/);
    expect(html).toContain('<code class="report-inline-code">counter(f004)</code>');
    expect(html).toContain('<pre class="report-evidence">Finding #3 f005</pre>');
    expect(html).toContain('<pre class="report-evidence">`f006`</pre>');
    expect(html).not.toMatch(/<button[^>]*class="report-ref"[^>]*>f1<\/button>/);
    expect(html).not.toMatch(/<button[^>]*class="report-ref"[^>]*>f12<\/button>/);
    expect(html).toContain("/api/f1/");
    expect(html).toContain('<table class="report-table">');
    expect(html).toContain("<th>列</th>");
  } finally {
    client.clear();
  }
});

it("shows saved report metadata when the latest report run is done", () => {
  vi.stubGlobal("fetch", vi.fn());
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client.setQueryData(["/llm/models"], {
    models: [{ llm_model_id: "shared", display_name: "报告专用模型", available: true }],
  });
  client.setQueryData(["report-profiles", "p"], {
    profiles: [{ id: "src-generic", name: "通用 SRC 漏洞提交", version: "1" }],
  });
  client.setQueryData(["report-run", "p"], {
    id: "rr-1",
    run_id: "run-1",
    model_id: "shared",
    profile_id: "src-generic",
    status: "succeeded",
    elapsed: 35,
    markdown: "# 完成报告内容",
  });
  client.setQueryData(["report-saved", "p"], {
    markdown: "# 完成报告内容",
    model_id: "shared",
    saved_at: "2026-01-01T00:00:00Z",
    chars: 8,
    revision: "rr-1",
    report_profile: { id: "src-generic", name: "通用 SRC 漏洞提交", version: "1" },
  });
  try {
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <FinalReport projectId="p" finished />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(html).toContain('aria-label="已保存的完整报告"');
    expect(html).toMatch(/<time>[^<]+<\/time>/);
    expect(html).toContain("报告专用模型");
    expect(html).toContain("通用 SRC 漏洞提交 1");
  } finally {
    client.clear();
  }
});

import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { Form } from "antd";
import AgentBudgetSettings from "../src/models/AgentBudgetSettings";
import {
  defaultAgentRuntime,
  normalizeAgentRuntime,
} from "../src/models/model-settings-api";

describe("AgentBudgetSettings agent_runtime.enabled control", () => {
  it.each([true, false])(
    "renders agent_runtime.enabled switch with checked=%s",
    (enabled) => {
      const runtime = { ...defaultAgentRuntime(), enabled };
      const html = renderToStaticMarkup(
        <Form initialValues={{ agent_runtime: runtime }}>
          <AgentBudgetSettings scenario="dast" />
        </Form>,
      );
      expect(html).toContain("启用阶段预算");
      expect(html).toContain(`aria-checked="${enabled}"`);
      expect(html).not.toContain("时间或轮数先到即交回规划阶段");
      expect(html).not.toContain("收口仅在 Execute 预算耗尽时运行");
    },
  );

  it.each([null, 60, 179, 180, 1440, 3600, 3700])(
    "renders exact project_timeout_seconds=%s without hour rounding loss",
    (seconds) => {
      const runtime = defaultAgentRuntime();
      runtime.scenarios.dast.project_timeout_seconds = seconds;
      const html = renderToStaticMarkup(
        <Form initialValues={{ agent_runtime: runtime }}>
          <AgentBudgetSettings scenario="dast" />
        </Form>,
      );
      expect(html).toContain("项目总时限（秒）");
      if (seconds == null) {
        expect(html).toContain('placeholder="默认"');
      } else {
        expect(html).toContain(`value="${seconds}"`);
      }
    },
  );

  it("preserves enabled boolean through normalizeAgentRuntime without bootstrap", () => {
    const enabledConfig = normalizeAgentRuntime({
      ...defaultAgentRuntime(),
      enabled: true,
    });
    expect(enabledConfig.enabled).toBe(true);
    expect("bootstrap" in enabledConfig.scenarios.dast).toBe(false);
    const disabledConfig = normalizeAgentRuntime({
      ...defaultAgentRuntime(),
      enabled: false,
    });
    expect(disabledConfig.enabled).toBe(false);
    expect("bootstrap" in disabledConfig.scenarios.dast).toBe(false);
  });
});

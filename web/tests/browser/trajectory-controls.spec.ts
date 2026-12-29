import { test, expect } from "./fixtures/fgs";

const prompt = "规划器纠偏（意图内调整，不要另开方向）：改查另一端点\n保留证据";

for (const variant of ["prompt", "message", "legacy", "stop"] as const) {
  test(`trajectory displays ${variant} control information`, async ({
    page,
    fgs,
  }) => {
    const record = {
      phase: "agent_control",
      kind: variant === "stop" ? "stop" : "steer",
      state: "applied",
      control_id: "control-1",
      ...(variant === "legacy" ? {} : { message: "改查另一端点\n保留证据" }),
      ...(variant === "prompt" ? { prompt } : {}),
    };
    fgs.runs = [
      {
        run_id: "e1",
        task_kind: "execute",
        work_ref: "i001",
        status: "running",
        event_count: 1,
      },
    ];
    await page.route("**/api/**", async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith("/events")) {
        await route.fulfill({
          json: {
            events: [
              {
                id: 1,
                seq: 0,
                kind: "phase",
                attempt: 1,
                turn_index: null,
                content: JSON.stringify(record),
                recorded_at: "2026-09-11T00:00:00Z",
              },
            ],
          },
        });
      } else {
        await route.fallback();
      }
    });
    await page.goto("/projects/fgs/investigation");
    await page.getByRole("button", { name: "展开全部子目标", exact: true }).click();
    const step = page.getByRole("button", { name: /i001 ·/ }).first();
    await step.focus();
    await step.press("Enter");
    const trajectory = page.locator(".context-trajectory");
    await expect(
      trajectory.getByText(
        variant === "stop" ? "规划器停止此方向" : "纠偏已应用",
        { exact: true },
      ),
    ).toBeVisible();
    if (variant === "prompt") {
      await expect(
        trajectory.getByText("实际注入提示词", { exact: true }),
      ).toBeVisible();
      await expect(trajectory.locator("pre").first()).toHaveText(prompt);
    } else if (variant === "legacy") {
      await expect(
        trajectory.getByText("此事件未记录纠偏提示词", { exact: true }),
      ).toBeVisible();
    } else {
      await expect(
        trajectory.getByText(variant === "stop" ? "控制原因" : "纠偏消息", {
          exact: true,
        }),
      ).toBeVisible();
      await expect(trajectory.locator("pre").first()).toHaveText(
        record.message!,
      );
      if (variant === "message")
        await expect(
          trajectory.getByText("实际注入提示词未记录", { exact: true }),
        ).toBeVisible();
    }
    await expect(trajectory.locator(".context-step-dot")).toHaveClass(
      /dot-resume/,
    );
    await trajectory.getByText("控制详情", { exact: true }).click();
    await expect(trajectory.locator("details pre")).toContainText(
      '"control_id": "control-1"',
    );
  });
}

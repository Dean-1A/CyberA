import { describe, expect, it } from "vitest";
import { phaseTitle } from "../src/runs/Trajectory";

const event = (state: string) => ({
  seq: 1,
  kind: "phase",
  recorded_at: "2026-10-19T10:00:00Z",
  content: JSON.stringify({ phase: "human_login", state }),
});

describe("human login execution wait", () => {
  it("shows that only the requesting Agent waits, not the whole project", () => {
    expect(phaseTitle(event("waiting"))).toBe("等待人工登录 · 此 Agent 已暂停");
  });

  it("describes handoff as continuing verification, not verified login", () => {
    expect(phaseTitle(event("resumed"))).toBe("人工已交还 · 继续验证登录");
    expect(phaseTitle(event("stopped"))).toBe("人工登录等待已结束");
  });
});

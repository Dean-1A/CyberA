import { describe, expect, it } from "vitest";
import { projectWritable } from "../src/lib/api";

describe("项目写权限", () => {
  it("配置加载后允许 DAST 调查，仍阻止只读项目", () => {
    expect(projectWritable({ project_type: "dast" }, {})).toBe(true);
    expect(projectWritable({ project_type: "dast", read_only: true }, {})).toBe(false);
    expect(projectWritable({ project_type: "dast" }, undefined)).toBe(false);
  });
});

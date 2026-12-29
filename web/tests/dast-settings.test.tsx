import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import ProjectSettingsButton, {
  AttendedTag,
} from "../src/investigation/ProjectSettingsButton";
import {
  fromEgressHeadersForm,
  isEgressHeadersActive,
  toEgressHeadersForm,
} from "../src/investigation/EgressHeadersFields";
import type { ProjectSettings } from "../src/lib/types";

const DEFAULTS: ProjectSettings = {
  operator_attended: false,
  decide_quiet_mode: false,
  egress_pacing: "off",
};

describe("DAST project settings", () => {
  it("offers the settings entry without fetching or saving during render", () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const html = renderToStaticMarkup(
      <ProjectSettingsButton projectId="proj_one" settings={DEFAULTS} onSaved={() => {}} />,
    );
    expect(html).toContain("项目设置");
    expect(fetch).not.toHaveBeenCalled();
  });

  it.each([true, false])("shows the attended state %s as a header tag", (attended) => {
    const html = renderToStaticMarkup(<AttendedTag attended={attended} />);
    expect(html).toContain(attended ? "有人值守" : "无人值守");
  });

  it("can be shown read-only", () => {
    const html = renderToStaticMarkup(
      <ProjectSettingsButton
        projectId="proj_one"
        settings={{ ...DEFAULTS, egress_pacing: "quiet" }}
        disabled
        onSaved={() => {}}
      />,
    );
    expect(html).toContain("disabled");
  });

  it("shows no attended tag for a project without operator questions", () => {
    const html = renderToStaticMarkup(
      <ProjectSettingsButton
        projectId="proj_one"
        settings={{ egress_pacing: "off" }}
        onSaved={() => {}}
      />,
    );
    expect(html).toContain("项目设置");
    expect(html).not.toContain("值守");
  });

  it("maps egress_headers between API and form values", () => {
    const formValue = toEgressHeadersForm({
      ua_mode: "append",
      user_agent: "researcher-handle",
      headers: { "X-Bug-Bounty": "handle", "X-Researcher": "team" },
      hosts: ["*.example.com"],
    });
    expect(formValue).toEqual({
      ua_mode: "append",
      user_agent: "researcher-handle",
      headers_rows: [
        { name: "X-Bug-Bounty", value: "handle" },
        { name: "X-Researcher", value: "team" },
      ],
      hosts: ["*.example.com"],
    });
    expect(fromEgressHeadersForm(formValue)).toEqual({
      ua_mode: "append",
      user_agent: "researcher-handle",
      headers: { "X-Bug-Bounty": "handle", "X-Researcher": "team" },
      hosts: ["*.example.com"],
    });
    expect(
      fromEgressHeadersForm({
        ua_mode: "default",
        user_agent: "ignored-in-default",
        headers_rows: [{ name: "  ", value: "" }],
        hosts: [" example.com ", ""],
      }),
    ).toEqual({
      ua_mode: "default",
      user_agent: null,
      headers: {},
      hosts: ["example.com"],
    });
  });

  it("detects whether egress_headers has any active rule", () => {
    expect(isEgressHeadersActive(undefined)).toBe(false);
    expect(
      isEgressHeadersActive({
        ua_mode: "default",
        user_agent: null,
        headers: {},
        hosts: ["*.example.com"],
      }),
    ).toBe(false);
    expect(
      isEgressHeadersActive({
        ua_mode: "append",
        user_agent: "researcher-handle",
        headers: {},
        hosts: [],
      }),
    ).toBe(true);
    expect(
      isEgressHeadersActive({
        ua_mode: "default",
        user_agent: null,
        headers: { "X-Bug-Bounty": "handle" },
        hosts: [],
      }),
    ).toBe(true);
  });
});

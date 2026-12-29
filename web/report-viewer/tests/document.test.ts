import { expect, it } from "vitest";
import { reportDocument, type SavedReport } from "../src/document";

const previous: SavedReport = {
  revision: "v1", model_id: "saved-model", saved_at: "2026-01-01T12:00:00Z",
  markdown: "完整旧稿", chars: 4,
};

it("binds the finished report and export to its generation even when versions have identical text", () => {
  const done = { generationId: "v2", phase: "done" as const, text: "新版正文" };
  expect(reportDocument(done, previous)).toMatchObject({
    markdown: done.text, snapshot: null, awaitingSnapshot: true, draft: false, canSwitch: false,
  });
  expect(reportDocument(done, { ...previous, markdown: done.text }).snapshot).toBeNull();
  const current = { ...previous, revision: "v2", parent_revision: "v1", markdown: "新版定稿" };
  expect(reportDocument(done, current)).toMatchObject({
    markdown: current.markdown, snapshot: current, awaitingSnapshot: false, draft: false,
  });
  // The saved snapshot can also arrive before a new status poll on reopening.
  expect(reportDocument({ ...done, generationId: "v1" }, current).markdown).toBe(current.markdown);
});

it.each(["error", "stopped"] as const)("defaults to the saved snapshot on %s and keeps drafts accessible", phase => {
  const interrupted = { phase, generationId: "v2", text: "未完成" };
  expect(reportDocument(interrupted, undefined).markdown).toBe("");
  expect(reportDocument(interrupted, previous)).toMatchObject({
    markdown: previous.markdown, snapshot: previous, draft: false, canSwitch: true,
  });
  const choice = { phase, generationId: "v2", source: "draft" as const };
  expect(reportDocument(interrupted, previous, choice)).toMatchObject({
    markdown: interrupted.text, snapshot: null, draft: true, canSwitch: true,
  });
  expect(reportDocument({ ...interrupted, generationId: "v3" }, previous, choice).snapshot).toBe(previous);
  expect(reportDocument(interrupted, null)).toMatchObject({
    markdown: interrupted.text, draft: true, canSwitch: false,
  });
});

it("keeps an explicit draft choice local to the current generation and phase", () => {
  const writing = { generationId: "v2", phase: "writing" as const, text: "本次草稿" };
  expect(reportDocument(writing, previous)).toMatchObject({ markdown: writing.text, draft: true });
  const selection = { generationId: "v2", phase: "writing" as const, source: "saved" as const };
  expect(reportDocument(writing, previous, selection).snapshot).toBe(previous);
  expect(reportDocument({ ...writing, generationId: "v3" }, previous, selection).draft).toBe(true);
  expect(reportDocument({ ...writing, phase: "error" }, previous, { ...selection, source: "draft" }).snapshot).toBe(previous);
});

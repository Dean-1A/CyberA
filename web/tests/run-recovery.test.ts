import { expect, it } from "vitest";
import { retryNumber, retryLabel, continuationLabel } from "../src/runs/run-recovery";
import type { Run } from "../src/lib/types";

const run = (id: string, resumed?: boolean): Run => ({
  run_id: id, task_kind: "execute", status: "queued", event_count: 0,
  resumed_from_session: resumed,
});

it("parses only a positive business retry suffix", () => {
  expect(retryNumber(run("p/g/execute/i1/retry-7"))).toBe(7);
  expect(retryLabel(run("p/g/execute/i1/retry-7"))).toBe("重试 #7");
  for (const id of ["p/g/execute/i1", "p/retry-2/segment-1", "p/retry-0", "p/retry--1", "p/retry-x", "p/retry-9007199254740992"])
    expect(retryNumber(run(id))).toBeUndefined();
});

it("keeps retries and confirmed session resumption distinct", () => {
  expect(continuationLabel(run("p/retry-2", true))).toBe("已恢复原会话");
  expect(continuationLabel(run("p/retry-2", false))).toBe("未确认续接");
  expect(continuationLabel(run("p/retry-2"))).toBe("未确认续接");
  expect(continuationLabel(run("p/g/execute/i1"))).toBeNull();
  expect(continuationLabel(run("p/g/execute/i1", true))).toBe("已恢复原会话");
});

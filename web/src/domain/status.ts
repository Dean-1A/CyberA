// The one status vocabulary. Every pill, chip, filter and stat card reads
// its words and tone here, so a status never has two names in the UI.

/** Finding severity scale. */
export const severityLabels: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "提示",
  unrated: "未定级",
};

export const projectStatusLabels: Record<string, string> = {
  active: "运行中",
  initializing: "初始化中",
  verifying: "验证中",
  waiting: "排队中",
  paused: "已暂停",
  stopped: "已停止",
  completed: "已完成",
  timed_out: "时间耗尽",
  failed: "执行失败",
};

/** Statuses a user can filter the project list by, in display order. */
export const projectStatusFilters = [
  "active",
  "waiting",
  "paused",
  "completed",
  "timed_out",
  "failed",
] as const;

export const projectStatusLabel = (status?: string) =>
  (status && projectStatusLabels[status]) || status || "unknown";

export const projectStatusClass = (status?: string) =>
  `is-${
    (
      {
        active: "live",
        verifying: "live",
        initializing: "live",
        waiting: "waiting",
        paused: "warn",
        stopped: "warn",
        failed: "bad",
        completed: "idle",
        timed_out: "warn",
      } as Record<string, string>
    )[status || ""] || "idle"
  }`;

export const runStatusLabels: Record<string, string> = {
  queued: "排队中",
  provisioning: "准备环境",
  running: "执行中",
  retry_wait: "等待重试",
  result_committing: "提交结果中",
  committed: "已提交",
  succeeded: "执行完成",
  yielded: "已交接",
  failed: "执行失败",
  create_error: "启动失败",
  cancelled: "已取消",
};

export const runStatusLabel = (status: string) =>
  runStatusLabels[status] || status;

export const runStatusClass = (status: string) =>
  `is-${
    (
      {
        succeeded: "ok",
        committed: "ok",
        failed: "bad",
        create_error: "bad",
        cancelled: "idle",
        yielded: "idle",
        running: "busy",
      } as Record<string, string>
    )[status] || "idle"
  }`;

export const taskKindLabels: Record<string, string> = {
  execute: "执行",
  execute_conclude: "执行收口",
  decide: "规划",
  explore: "调查",
  explore_conclude: "调查收口",
  reason: "规划",
  reason_conclude: "规划收口",
  bootstrap: "侦察",
};

export const taskKindLabel = (kind: string) =>
  taskKindLabels[kind] || kind.replaceAll("_", " ");

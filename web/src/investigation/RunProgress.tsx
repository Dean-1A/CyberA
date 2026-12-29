import { Progress } from "antd";
import { runProgress } from "../domain/logic";
import { formatDateTime } from "../shared/lib/time";
import type { Run } from "../lib/types";

export default function RunProgress({ runs }: { runs: Run[] }) {
  const progress = runProgress(runs);
  const date = (time?: number) => formatDateTime(time);
  const elapsed =
    progress.started !== undefined && progress.latest !== undefined
      ? Math.max(0, Math.floor((progress.latest - progress.started) / 1000))
      : 0;
  const duration = `${Math.floor(elapsed / 3600)}h ${Math.floor((elapsed % 3600) / 60)}m ${elapsed % 60}s`;
  return (
    <section className="run-progress" aria-label="执行进度">
      <header className="run-progress-head">
        <h3>执行进度</h3>
        <span>
          {progress.total - progress.pending} / {progress.total} 已结束
        </span>
      </header>
      <Progress
        percent={progress.percent}
        showInfo={false}
        strokeColor="var(--brand)"
        size="small"
      />
      <div className="run-progress-states">
        <span className="ctx-chip is-ok">成功 {progress.succeeded}</span>
        <span className="ctx-chip is-bad">失败 {progress.failed}</span>
        <span className="ctx-chip is-idle">取消 {progress.cancelled}</span>
        <span className="ctx-chip is-busy">未结束 {progress.pending}</span>
      </div>
      <dl className="run-progress-times">
        <div>
          <dt>开始时间</dt>
          <dd>{date(progress.started)}</dd>
        </div>
        <div>
          <dt>最近活动</dt>
          <dd>{date(progress.latest)}</dd>
        </div>
        <div>
          <dt>已记录耗时</dt>
          <dd>{progress.started === undefined ? "—" : duration}</dd>
        </div>
        <div>
          <dt>事件总数</dt>
          <dd>{progress.events}</dd>
        </div>
      </dl>
    </section>
  );
}

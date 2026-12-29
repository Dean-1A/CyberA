import { Button, Modal } from "antd";
import { useResource, projectPath } from "../lib/api";
import type { ColdCard } from "../lib/types";
import { QueryState, Row, Rows } from "../shared/components";
import { InspectorSection } from "../shared/InspectorParts";

/**
 * The cold card the Agent reads in place of a concluded Step. Its summary is
 * the Step's checkpoint, shown in the Step's own details; the Agent sees only
 * the Facts this Step produced.
 */
export function ColdCardSection({
  card,
  produced,
  onShowNode,
}: {
  card: ColdCard;
  produced: string[];
  onShowNode: (id: string) => void;
}) {
  const observations = (card.observations || []).filter((item) =>
    produced.includes(item.fact_id),
  );
  return (
    <InspectorSection title="冷摘要">
      <Rows>
        <Row label="状态">
          {card.status === "valid"
            ? "有效"
            : card.status === "stale"
              ? "已失效"
              : "未知"}
        </Row>
        {!!card.invalid_reasons.length && (
          <Row label="失效原因">{card.invalid_reasons.join("；")}</Row>
        )}
        <Row label="适用条件">
          {card.conditions.length ? card.conditions.join("；") : "—"}
        </Row>
        <Row label="缺口">
          {card.gaps.length ? card.gaps.join("；") : "—"}
        </Row>
        <Row label="版本" mono>
          {card.version_id || "—"}
        </Row>
      </Rows>
      {!!observations.length && (
        <div className="evidence-block">
          <p className="section-label">本步产出的观察</p>
          {observations.map((item) => (
            <p key={item.fact_id}>
              <Button
                type="link"
                size="small"
                onClick={() => onShowNode(item.fact_id)}
              >
                {item.fact_id}
              </Button>{" "}
              ·{" "}
              {item.withdrawn
                ? "已撤回"
                : item.basis === "observed"
                  ? "直接观察"
                  : item.basis === "inferred"
                    ? "推断 / 间接"
                    : "性质未知"}
              ：{item.claim}
            </p>
          ))}
        </div>
      )}
    </InspectorSection>
  );
}

interface FrozenInput {
  run_id: string;
  status?: string;
  spec_sha256?: string;
  frozen_at?: string;
  history_available?: boolean;
  history_note?: string;
  resume_session_from?: string | null;
  session_history_available?: boolean;
  prompt?: { text?: string; agents_md?: string };
}
export function FrozenInputModal({
  projectId,
  runId,
  onClose,
}: {
  projectId: string;
  runId?: string;
  onClose: () => void;
}) {
  const query = useResource<FrozenInput>(
    projectPath(projectId, `runs/${runId || ""}/input`),
    false,
    !!runId,
  );
  return (
    <Modal
      transitionName=""
      maskTransitionName=""
      open={!!runId}
      onCancel={onClose}
      footer={null}
      width={960}
      title="冻结输入"
    >
      <QueryState
        loading={query.isPending}
        error={query.error}
        retry={() => void query.refetch()}
      />
      {query.data && (
        <>
          <Rows>
            <Row label="Run" mono>
              {query.data.run_id}
            </Row>
            <Row label="RunSpec SHA" mono>
              {query.data.spec_sha256 || "历史记录未提供"}
            </Row>
            <Row label="冻结时间">
              {query.data.frozen_at || "历史记录未提供"}
            </Row>
            {query.data.status && <Row label="Run 状态">{query.data.status}</Row>}
          </Rows>
          {query.data.history_note && <p>{query.data.history_note}</p>}
          {query.data.resume_session_from && (
            <Rows>
              <Row label="接续会话" mono>
                {query.data.resume_session_from}
              </Row>
            </Rows>
          )}
          {query.data.prompt?.text && (
            <div className="evidence-block">
              <p className="section-label">模型输入</p>
              <pre>{query.data.prompt.text}</pre>
            </div>
          )}
          {query.data.prompt?.agents_md && (
            <details>
              <summary>运行指令</summary>
              <div className="evidence-block">
                <pre>{query.data.prompt.agents_md}</pre>
              </div>
            </details>
          )}
        </>
      )}
    </Modal>
  );
}

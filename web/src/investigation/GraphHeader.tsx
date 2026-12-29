import { useNavigate } from "react-router-dom";
import { Alert, Button, Space, Tooltip } from "antd";
import {
  EditOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import ProjectSettingsButton, { AttendedTag } from "./ProjectSettingsButton";
import DeadlineSummaryTag from "./DeadlineSummaryTag";
import BrandMark from "../shared/BrandMark";
import LoginBrowserIndicator from "../credentials/LoginBrowserIndicator";
import {
  useHitlPendingSummary,
  type HitlTab,
} from "../approvals/Approvals";
import { projectPath } from "../lib/api";
import { livePhaseLabels, shouldPollProject } from "../domain/logic";
import type { Detail, Run } from "../lib/types";
import { StatusPill } from "../shared/components";
import { ActionForm, ConfirmAction } from "../shared/Actions";
import {
  completionOutcome,
  completionSummaryCounts,
  completionSummaryMeta,
} from "./fgs-presentation";

export default function GraphHeader({
  data,
  runs,
  onRefresh,
  actionsDisabled,
  approvalsOpen = false,
  hitlOpen = false,
  onOpenHitl,
}: {
  data: Detail;
  runs: Run[];
  onRefresh: () => void;
  actionsDisabled: boolean;
  approvalsOpen?: boolean;
  hitlOpen?: boolean;
  onOpenHitl?: (tab?: HitlTab) => void;
}) {
  const navigate = useNavigate();
  const p = data.project;
  const budgetStop = p.status === "paused" ? data.budget_stop : undefined;
  const phases = livePhaseLabels(runs);
  const summary = data.completion_summary;
  const summaryMeta = summary ? completionSummaryMeta(summary) : undefined;
  const outcome = completionOutcome(data);
  const attended = data.settings?.operator_attended;
  const writeDisabled = actionsDisabled || !!p.read_only;
  const hasApprovals = p.capabilities.includes("approvals");
  const hasOperatorQuestions = p.capabilities.includes("operator_questions");
  const hasLogin = p.project_type === "dast";
  const hasHitl = hasApprovals || hasOperatorQuestions || hasLogin;
  const hitl = useHitlPendingSummary(p.id, {
    poll: shouldPollProject(p.status) && !p.read_only,
    hasApprovals,
    hasOperatorQuestions,
    hasLogin,
  });
  const openHitl = (tab?: HitlTab) => {
    if (onOpenHitl) onOpenHitl(tab ?? hitl.recommendedTab);
    else {
      const targetTab = tab ?? hitl.recommendedTab;
      navigate(`/projects/${p.id}/approvals${targetTab ? `?tab=${targetTab}` : ""}`);
    }
  };
  const pendingParts = [
    hitl.approvalsCount > 0 ? `${hitl.approvalsCount} 条命令审批` : "",
    hitl.questionsCount > 0 ? `${hitl.questionsCount} 条人工提问` : "",
    hitl.loginCount > 0 ? `${hitl.loginCount} 项登录接管` : "",
  ].filter(Boolean);
  return (
    <>
    <header className="graph-header">
      <Tooltip title="返回项目列表">
        <Button
          className="header-icon-button"
          aria-label="返回项目列表"
          type="text"
          icon={<BrandMark />}
          onClick={() => navigate("/")}
        />
      </Tooltip>
      <div className="graph-header-title">
        <h2>{p.title}</h2>
        <ActionForm
          label=""
          buttonClassName="header-icon-button"
          title="重命名项目"
          disabled={writeDisabled}
          path={projectPath(p.id, "title")}
          method="PUT"
          fields={[
            { name: "title", label: "名称", value: p.title, required: true },
          ]}
          icon={<EditOutlined />}
          onSuccess={onRefresh}
        />
        <StatusPill status={p.status} />
        <div className="graph-header-chips">
          {attended !== undefined && (
            <AttendedTag attended={attended} />
          )}
          {data.deadline_summary && (
            <DeadlineSummaryTag summary={data.deadline_summary} />
          )}
          {p.read_only && (
            <span className="phase-chip">
              {p.namespace ? `${p.namespace} · 只读` : "只读"}
            </span>
          )}
          {phases.map((phase) => (
            <span key={phase.kind} className={`phase-chip is-${phase.kind}`}>
              {phase.text}
            </span>
          ))}
          {summary && summaryMeta ? (
            <>
              {summary.outcome_category !== "in_progress" && (
                <span className="phase-chip">
                  {summaryMeta.label}
                </span>
              )}
              <span className="phase-chip">
                {completionSummaryCounts(summary)}
              </span>
            </>
          ) : (
            <>
              {outcome === "converged_no_findings" && (
                <span className="phase-chip">零发现收敛</span>
              )}
              {(outcome === "completed_with_unverified_gaps" ||
                outcome === "completed_with_gaps") && (
                <span className="phase-chip">带未验证缺口完成</span>
              )}
            </>
          )}
        </div>
      </div>
      <div className="flex-1" />
      <Space className="graph-header-actions" size={6} wrap>
        <LoginBrowserIndicator projectId={p.id} />
        {hasHitl && (
          <Button
            type={hitl.total > 0 || approvalsOpen || hitlOpen ? "primary" : "default"}
            icon={<SafetyCertificateOutlined />}
            onClick={() => openHitl()}
          >
            人工协同
            {hitl.total > 0
              ? ` (${hitl.total})`
              : hitl.error
                ? " (!)"
                : ""}
          </Button>
        )}
        {data.settings && (
          <ProjectSettingsButton
            projectId={p.id}
            settings={data.settings}
            disabled={writeDisabled}
            onSaved={onRefresh}
          />
        )}
        <Button icon={<ReloadOutlined />} onClick={onRefresh}>
          刷新
        </Button>
        {p.capabilities.includes("model_recovery") && p.status === "failed" && !p.read_only && (
          <ConfirmAction
            label="恢复"
            disabled={writeDisabled}
            path={projectPath(p.id, "recover-model-failure")}
            description={null}
            onSuccess={onRefresh}
          />
        )}
        {!budgetStop && ["waiting", "active", "initializing", "paused"].includes(p.status) && (
          <ConfirmAction
            key={p.status}
            label={p.status === "paused" ? "恢复" : "暂停"}
            disabled={writeDisabled}
            path={projectPath(p.id, "status")}
            method="PUT"
            body={{ status: p.status === "paused" ? "active" : "paused" }}
            description={null}
            onSuccess={onRefresh}
          />
        )}
        <ConfirmAction
          label="删除"
          danger
          disabled={writeDisabled}
          path={projectPath(p.id)}
          method="DELETE"
          description={<p>确认删除项目「{p.title}」？</p>}
          onSuccess={() => navigate("/")}
        />
      </Space>
    </header>
    <div className="workspace-notices">
    {budgetStop && (
      <Alert
        type="warning"
        showIcon
        message="项目已自动暂停"
        description={
          budgetStop.reason === "token_limit"
            ? `Token 用量已达预算上限。已用 ${budgetStop.total_tokens.toLocaleString("zh-CN")}，限额 ${budgetStop.token_budget_limit.toLocaleString("zh-CN")}。`
            : "Token 用量尚未核实，暂时无法确认剩余预算。"
        }
      />
    )}
    {p.status === "waiting" && (
      <Alert type="info" showIcon message="项目排队中" />
    )}
    {hasHitl && !approvalsOpen && !hitlOpen && hitl.total > 0 && (
      <Alert
        type="warning"
        showIcon
        message={`待人工协同：${pendingParts.join(" · ")}`}
        action={
          <Button
            type="primary"
            size="small"
            onClick={() => openHitl(hitl.recommendedTab)}
          >
            立即处理
          </Button>
        }
      />
    )}
    </div>
    </>
  );
}

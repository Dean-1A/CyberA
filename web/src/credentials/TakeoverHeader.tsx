import { Link } from "react-router-dom";
import { Alert, Button, Dropdown, Space, Tag, Tooltip } from "antd";
import {
  ArrowLeftOutlined,
  BulbOutlined,
  CheckOutlined,
  EllipsisOutlined,
  KeyOutlined,
} from "@ant-design/icons";
import { loginSessionLabel } from "./login-browser";
import BrandMark from "../shared/BrandMark";
import { END } from "./takeover-state";
import type { Takeover } from "./useTakeoverSession";

/** Title, request actions, the login request banner and status alerts. */
export default function TakeoverHeader({ takeover }: { takeover: Takeover }) {
  const {
    sessionId,
    sessionQuery,
    session,
    projectId,
    backTo,
    ended,
    error,
    setError,
    connectionError,
    stateError,
    busy,
    disabled,
    setReloadNonce,
    setConfirmSkip,
    setHandbackOpen,
    savedHint,
    handbackBusy,
    dismissBusy,
    cleanupPending,
    recoveryRequired,
    inputFrozen,
    handBack,
    dismiss,
    confirmHandback,
  } = takeover;
  const backLabel = projectId ? "返回项目" : "返回工作台";
  return (
    <>
      <header className="login-takeover-header">
        <div className="login-takeover-heading">
          <Tooltip
            title={projectId ? `${backLabel}，保留当前登录请求` : backLabel}
          >
            <Link
              className="login-takeover-back"
              aria-label={backLabel}
              to={backTo}
            >
              <ArrowLeftOutlined />
            </Link>
          </Tooltip>
          <h1>
            <BrandMark /> 协同登录
            {session?.account && ` · 账号 ${session.account}`}
          </h1>
          {session && (
            <Tag color={session.human && !ended ? "orange" : "default"}>
              {ended ? END[ended].title : loginSessionLabel(session)}
            </Tag>
          )}
        </div>
        {!["done", "no_account", "dismissed"].includes(ended) && (
          <Button
            disabled={!sessionId}
            loading={dismissBusy}
            onClick={() => void dismiss()}
          >
            取消本次登录
          </Button>
        )}
        {ended === "unconfirmed" && (
          <Button
            loading={handbackBusy}
            disabled={dismissBusy}
            onClick={() => void confirmHandback()}
          >
            确认交还状态
          </Button>
        )}
        {!ended && (
          <Space size={8}>
            <Dropdown
              trigger={["click"]}
              menu={{
                items: [
                  { key: "refresh", label: "刷新画面" },
                  { type: "divider" },
                  {
                    key: "skip",
                    label: "此站点无账号，跳过登录",
                    disabled: disabled || busy,
                  },
                ],
                onClick: ({ key }) =>
                  key === "refresh"
                    ? setReloadNonce((value) => value + 1)
                    : setConfirmSkip(true),
              }}
            >
              <Button aria-label="更多操作" icon={<EllipsisOutlined />} />
            </Dropdown>
            <Button
              type="text"
              icon={<BulbOutlined />}
              aria-label="附带提示交还 AI"
              disabled={disabled || busy || !projectId}
              onClick={() => setHandbackOpen(true)}
            >
              {savedHint ? "提示已保存" : "附带提示"}
            </Button>
            <Button
              type="primary"
              aria-label="登录完成，交还 AI"
              icon={<CheckOutlined />}
              disabled={disabled || busy}
              loading={handbackBusy}
              onClick={() => void handBack()}
            >
              登录完成，交还 AI
            </Button>
          </Space>
        )}
      </header>
      {!ended && (session?.prepare_pending || session?.reason) && (
        <div className="login-takeover-request">
          <KeyOutlined aria-hidden />
          <div>
            <strong>
              {session?.prepare_pending ? "准备登录页面" : "待完成登录"}
            </strong>
            {session?.reason && <p>{session.reason}</p>}
          </div>
        </div>
      )}
      {ended !== "done" && (cleanupPending || recoveryRequired) && (
        <Alert
          type={recoveryRequired ? "warning" : "info"}
          showIcon
          message={
            cleanupPending
              ? "正在结束浏览器接管，请稍候…"
              : "浏览器仍需要恢复，请返回项目处理。"
          }
        />
      )}
      {(error || connectionError || stateError) && (
        <Alert
          type="warning"
          showIcon
          message={error || stateError || "画面连接中断，正在重新连接…"}
          description={connectionError || undefined}
          action={
            <Button
              size="small"
              onClick={() => {
                if (inputFrozen || stateError) {
                  void sessionQuery.refetch();
                  return;
                }
                setError("");
                setReloadNonce((value) => value + 1);
              }}
            >
              {inputFrozen || stateError ? "查看请求状态" : "重试"}
            </Button>
          }
        />
      )}
    </>
  );
}

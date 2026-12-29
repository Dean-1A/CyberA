import { Button, Tooltip } from "antd";
import { useNavigate } from "react-router-dom";
import { loginProjectId, useLoginBrowserSessions } from "./login-browser";
import { projectLoginPath } from "./project-login";

export default function LoginBrowserIndicator({
  projectId,
}: {
  projectId?: string;
}) {
  const query = useLoginBrowserSessions();
  const navigate = useNavigate();
  const pending = (query.data || []).filter(
    (session) =>
      session.human && (!projectId || loginProjectId(session) === projectId),
  );
  if (!pending.length && !query.error) return null;
  const context = projectId
    ? `本项目 ${pending.length} 个登录待办`
    : "进入对应项目处理人工登录";
  const label = pending.length
    ? `待人工登录（${pending.length}）${query.error ? " · 上次记录" : ""}`
    : "人工登录状态暂不可用";
  return (
    <span style={{ display: "inline-flex", flexShrink: 0 }}>
      <Tooltip
        title={query.error ? "无法刷新人工登录状态，请在项目中重试。" : context}
      >
        <Button
          size="small"
          style={{ width: "auto", minWidth: 72 }}
          type={pending.length ? "primary" : "default"}
          aria-label={label}
          onClick={() => {
            const target =
              projectId || (pending[0] && loginProjectId(pending[0]));
            if (target) navigate(projectLoginPath(target));
          }}
        >
          {label}
        </Button>
      </Tooltip>
    </span>
  );
}

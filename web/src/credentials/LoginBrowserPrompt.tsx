import { useState } from "react";
import { Button, Card, Space, Tag } from "antd";
import { useLocation } from "react-router-dom";
import {
  loginProjectId,
  takeoverPath,
  useLoginBrowserSessions,
} from "./login-browser";
import { projectPath } from "../lib/api";

export default function LoginBrowserPrompt() {
  const sessions = useLoginBrowserSessions().data || [];
  const location = useLocation();
  const [dismissed, setDismissed] = useState<string[]>([]);
  const pending = sessions.filter(
    (session) =>
      session.human &&
      !session.proactive &&
      !dismissed.includes(session.session_id) &&
      location.pathname !== takeoverPath(session.session_id) &&
      !location.pathname.startsWith(projectPath(loginProjectId(session)) + "/"),
  );
  if (!pending.length) return null;
  return (
    <div className="login-takeover-prompt" role="status" aria-live="polite">
      <Card
        size="small"
        title={`待人工登录（${pending.length}）`}
        extra={
          <Button
            type="text"
            size="small"
            aria-label="收起待人工登录提醒"
            onClick={() =>
              setDismissed((previous) => [
                ...previous,
                ...pending.map((item) => item.session_id),
              ])
            }
          >
            收起
          </Button>
        }
      >
        <Space direction="vertical" style={{ width: "100%" }}>
          {pending.map((item) => (
            <Space key={item.session_id} wrap>
              <Tag color="orange">
                {item.account ? "账号 " + item.account : item.scope}
              </Tag>
              {loginProjectId(item) && <Tag>{loginProjectId(item)}</Tag>}
              <Button
                size="small"
                type="primary"
                href={takeoverPath(item.session_id)}
                target="_blank"
                rel="noopener noreferrer"
              >
                打开接管画面
              </Button>
            </Space>
          ))}
        </Space>
      </Card>
    </div>
  );
}

import AccountPasswords from "./AccountPasswords";
import AccountSettingsButton from "./AccountSettingsButton";
import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Grid, Popconfirm, Space, Tag, Typography } from "antd";
import { useLocation, useNavigate } from "react-router-dom";
import {
  loginProjectId,
  loginSessionLabel,
  takeoverPath,
} from "./login-browser";
import {
  prepareLogin,
  projectLoginOptions,
  setLoginAvailability,
} from "./project-login";

export default function ProjectLoginPanel({
  projectId,
  readOnly = false,
  poll = true,
  showEmpty = false,
}: {
  projectId: string;
  readOnly?: boolean;
  poll?: boolean;
  showEmpty?: boolean;
}) {
  const screens = Grid.useBreakpoint();
  const query = useQuery(projectLoginOptions(projectId, poll && !readOnly));
  const queries = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const state = query.data;
  const pending = (state?.sessions || []).filter(
    (session) => loginProjectId(session) === projectId && session.human,
  );
  const unavailable = state?.available === false;
  const skippedSites = state?.skipped_sites || [];
  const locked = readOnly || busy || !!query.error;

  useEffect(() => {
    setError("");
    setNotice("");
  }, [projectId]);
  useEffect(() => {
    if (location.hash === "#project-login") {
      document
        .getElementById("project-login")
        ?.scrollIntoView?.({ block: "nearest" });
    }
  }, [location.hash, pending.length, unavailable]);

  const refresh = async () => {
    await Promise.all([
      query.refetch(),
      queries.invalidateQueries({ queryKey: ["/login-browser"] }),
    ]);
  };
  const availability = async (
    available: boolean,
    identity: { session_id?: string; request_id?: string; site?: string } = {},
  ) => {
    if (readOnly || busy) return;
    setBusy(true);
    setError("");
    try {
      await setLoginAvailability(projectId, {
        available,
        ...identity,
      });
      setNotice(available ? "已允许重试登录" : "已跳过此站点登录");
      await refresh();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const prepare = async (account: "A" | "B") => {
    if (locked) return;
    const current = pending.find((session) => session.account === account);
    if (current) {
      navigate(takeoverPath(current.session_id));
      return;
    }
    setBusy(true);
    setError("");
    try {
      const result = await prepareLogin(projectId, account);
      await queries.invalidateQueries({ queryKey: ["/login-browser"] });
      navigate(takeoverPath(result.session_id));
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (
    !state?.can_prepare &&
    !pending.length &&
    !unavailable &&
    !skippedSites.length &&
    !query.error &&
    !notice
  ) {
    if (!showEmpty) return null;
    return (
      <section id="project-login" aria-label="项目登录协作" className="approval-empty">
        <h2>暂无待接管登录</h2>
      </section>
    );
  }
  const ready = Boolean(
    state?.can_prepare &&
    !pending.length &&
    !skippedSites.length &&
    !unavailable &&
    !error &&
    !notice &&
    !query.error,
  );
  const accountControls = state?.can_prepare && (
    <Space wrap>
      {(state.accounts || []).map((account) => (
        <Space key={account} wrap>
          <AccountPasswords
            projectId={projectId}
            account={account}
            disabled={locked}
          />
          {!unavailable && (
            <>
              <AccountSettingsButton
                projectId={projectId}
                account={account}
                disabled={locked}
              />
              <Button
                key={account}
                size="small"
                disabled={locked || pending.some((s) => s.account !== account)}
                onClick={() => void prepare(account)}
              >
                登录 {account}
              </Button>
            </>
          )}
        </Space>
      ))}
    </Space>
  );
  if (ready && readOnly) {
    return (
      <section
        id="project-login"
        aria-label="项目登录协作"
        className="project-login-ready is-read-only"
      >
        <p className="project-login-line">
          <strong>项目账号</strong>
          <span>{state?.accounts?.join(" / ")}</span>
          <span>只读</span>
        </p>
      </section>
    );
  }
  if (ready && screens.md === false) {
    return (
      <section
        id="project-login"
        aria-label="项目登录协作"
        className="project-login-ready"
      >
        <details open={location.hash === "#project-login" || undefined}>
          <summary>
            项目账号 <span>{state?.accounts?.join(" / ")}</span>
          </summary>
          {accountControls}
        </details>
      </section>
    );
  }
  return (
    <section
      id="project-login"
      aria-label="项目登录协作"
      className={ready ? "project-login-ready" : undefined}
    >
      <Alert
        type={!unavailable && pending.length ? "warning" : "info"}
        showIcon
        message={
          unavailable
            ? "本项目无账号"
            : pending.length
              ? `登录接管 · 待处理 ${pending.length}`
              : "项目账号"
        }
        description={
          <Space direction="vertical" size={8} style={{ width: "100%" }}>
            {accountControls}
            {unavailable && (
              <Button
                size="small"
                disabled={readOnly || busy}
                onClick={() => void availability(true)}
              >
                已有账号，允许重试
              </Button>
            )}
            {!unavailable &&
              skippedSites.map((site) => (
                <Space key={site} wrap>
                  <Tag>已跳过登录</Tag>
                  <Typography.Text code>{site}</Typography.Text>
                  <Button
                    size="small"
                    disabled={readOnly || busy}
                    onClick={() => void availability(true, { site })}
                  >
                    已有账号，允许重试
                  </Button>
                </Space>
              ))}
            {pending.map((session) => (
              <Space
                key={session.session_id}
                direction="vertical"
                style={{ width: "100%" }}
              >
                <Space wrap>
                  <Tag color="orange">{loginSessionLabel(session)}</Tag>
                  <Typography.Text code>
                    {session.account
                      ? `账号 ${session.account}`
                      : session.scope}
                  </Typography.Text>
                  {!session.proactive && (
                    <Typography.Text type="secondary">
                      {session.run_id.split("/").slice(1).join("/")}
                    </Typography.Text>
                  )}
                  {session.reason && (
                    <Typography.Text>{session.reason}</Typography.Text>
                  )}
                  {!unavailable && (
                    <>
                      <Button
                        size="small"
                        type="primary"
                        disabled={locked}
                        href={takeoverPath(session.session_id)}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        打开接管画面
                      </Button>
                      <Popconfirm
                        title="此站点无可用账号？"
                        okText="跳过登录"
                        cancelText="取消"
                        disabled={locked}
                        onConfirm={() =>
                          availability(false, {
                            session_id: session.session_id,
                          })
                        }
                      >
                        <Button size="small" disabled={locked}>
                          此站点无账号，跳过登录
                        </Button>
                      </Popconfirm>
                    </>
                  )}
                </Space>
              </Space>
            ))}
            {readOnly && (
              <Typography.Text type="secondary">当前项目只读</Typography.Text>
            )}
            {query.error && (
              <Alert
                type="warning"
                showIcon
                message="无法刷新本项目登录状态"
                action={
                  <Button size="small" onClick={() => void query.refetch()}>
                    重试
                  </Button>
                }
              />
            )}
            {error && <Alert type="error" showIcon message={error} />}
            {notice && (
              <Alert
                type="success"
                showIcon
                message={notice}
                closable
                onClose={() => setNotice("")}
              />
            )}
          </Space>
        }
      />
    </section>
  );
}

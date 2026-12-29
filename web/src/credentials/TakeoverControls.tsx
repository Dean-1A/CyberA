import { useState } from "react";
import { Button, Dropdown, Input, Segmented, Space, Tooltip } from "antd";
import {
  DownOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  SendOutlined,
} from "@ant-design/icons";
import { REMOTE_KEYS } from "./takeover-state";
import type { Takeover } from "./useTakeoverSession";
import type { TakeoverViewport } from "./useTakeoverViewport";

/** Live status, address bar, zoom and fullscreen above the remote frame. */
export function TakeoverToolbar({
  takeover,
  viewport,
}: {
  takeover: Takeover;
  viewport: TakeoverViewport;
}) {
  const {
    session,
    connected,
    ended,
    connectionError,
    busy,
    disabled,
    address,
    setAddress,
    remote,
  } = takeover;
  const {
    imageSize,
    scale,
    viewMode,
    setViewMode,
    fullscreen,
    fullscreenLabel,
    toggleFullscreen,
  } = viewport;
  return (
    <div className="login-takeover-toolbar">
      <div className="login-takeover-live" role="status">
        <span
          className={`login-takeover-dot${connected && !ended && !connectionError ? " is-live" : ""}`}
        />
        {ended
          ? "接管已结束"
          : connectionError
            ? "正在重连"
            : connected
              ? "实时画面"
              : "连接中"}
        {busy && (
          <span className="login-takeover-sync">正在同步操作…</span>
        )}
      </div>
      {!ended && (
        <Space size={8} wrap>
          {session?.can_navigate && (
            <Input.Search
              size="small"
              aria-label="登录页面地址"
              placeholder="登录页面地址"
              enterButton="前往"
              value={address}
              disabled={disabled || busy}
              onChange={(e) => setAddress(e.target.value)}
              onSearch={(url) => {
                if (url.trim())
                  void remote({ action: "navigate", text: url.trim() });
              }}
            />
          )}
          {imageSize.width > 0 && (
            <span className="login-takeover-resolution">
              {imageSize.width} × {imageSize.height} ·{" "}
              {Math.round(scale * 100)}%
            </span>
          )}
          <Segmented
            size="small"
            aria-label="画面缩放"
            value={viewMode}
            onChange={setViewMode}
            options={[
              { label: "适应窗口", value: "fit" },
              { label: "原始尺寸", value: "actual" },
            ]}
          />
          <Tooltip title={fullscreenLabel}>
            <Button
              type="text"
              size="small"
              aria-label={fullscreenLabel}
              icon={
                fullscreen ? (
                  <FullscreenExitOutlined />
                ) : (
                  <FullscreenOutlined />
                )
              }
              onClick={() => void toggleFullscreen()}
            />
          </Tooltip>
        </Space>
      )}
    </div>
  );
}

/** Text entry and the auxiliary key menu below the remote frame. */
export function TakeoverInputBar({
  takeover,
  focused,
}: {
  takeover: Takeover;
  focused: boolean;
}) {
  const { busy, disabled, typeText, setTypeText, remote } = takeover;
  const [showTextInput, setShowTextInput] = useState(false);
  const sendText = () => {
    if (!typeText || busy || disabled) return;
    const text = typeText;
    void remote({ action: "type", text }).then((sent) => {
      if (sent) setTypeText((current) => (current === text ? "" : current));
    });
  };
  return (
    <footer className="login-takeover-inputbar">
      {showTextInput && (
        <div className="login-takeover-text-entry">
          <label htmlFor="login-takeover-text">文字输入</label>
          <Input.Password
            id="login-takeover-text"
            autoFocus
            autoComplete="off"
            spellCheck={false}
            maxLength={2000}
            placeholder="中文、密码或验证码，先点击画面中的输入框"
            value={typeText}
            disabled={disabled || busy}
            onChange={(event) => setTypeText(event.target.value)}
            onPressEnter={(event) => {
              if (!event.nativeEvent.isComposing) sendText();
            }}
          />
          <Button
            aria-label="发送文字"
            icon={<SendOutlined />}
            disabled={disabled || busy || !typeText}
            onClick={sendText}
          >
            发送文字
          </Button>
        </div>
      )}
      <div className="login-takeover-input-tools">
        <span
          id="login-takeover-input-hint"
          className={focused ? "is-focused" : ""}
        >
          {focused ? "键盘已连接" : "键盘未聚焦"}
        </span>
        <Dropdown
          trigger={["click"]}
          disabled={disabled}
          menu={{
            items: [
              {
                key: "text-input",
                label: showTextInput
                  ? "收起文字输入框"
                  : "打开文字输入框",
              },
              { type: "divider" },
              ...REMOTE_KEYS.map(([key, label]) => ({ key, label })),
              { type: "divider" },
              { key: "scroll-up", label: "向上滚动" },
              { key: "scroll-down", label: "向下滚动" },
            ],
            onClick: ({ key }) => {
              if (key === "text-input") {
                setShowTextInput((value) => !value);
                return;
              }
              void remote(
                key.startsWith("scroll-")
                  ? {
                      action: "scroll",
                      delta: key === "scroll-up" ? -600 : 600,
                    }
                  : { action: "press", text: key },
              );
            },
          }}
        >
          <Button type="text" size="small" disabled={disabled}>
            辅助输入 <DownOutlined />
          </Button>
        </Dropdown>
      </div>
    </footer>
  );
}

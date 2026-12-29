import { useRef } from "react";
import { Link } from "react-router-dom";
import { Spin } from "antd";
import { CheckCircleOutlined, ClockCircleOutlined } from "@ant-design/icons";
import { END, KEYBOARD_KEYS, clamp, remotePoint } from "./takeover-state";
import type { Takeover } from "./useTakeoverSession";
import type { TakeoverViewport } from "./useTakeoverViewport";

/** The remote frame: keyboard capture, pointer clicks and drags, or the
 * connecting / ended placeholder. */
export default function RemoteScreen({
  takeover,
  viewport,
  focused,
  setFocused,
}: {
  takeover: Takeover;
  viewport: TakeoverViewport;
  focused: boolean;
  setFocused: (focused: boolean) => void;
}) {
  const {
    session,
    projectId,
    backTo,
    frame,
    ended,
    setError,
    disabled,
    savedHint,
    remote,
  } = takeover;
  const { viewRef, imgRef, imageSize, setImageSize, viewMode, fullscreen, scale } =
    viewport;
  const keyboardRef = useRef<HTMLTextAreaElement | null>(null);
  const composingRef = useRef(false);
  const pointerRef = useRef<{ x: number; y: number } | null>(null);

  // Native input/IME events carry text; keydown only forwards navigation.
  const flushKeyboardText = () => {
    const keyboard = keyboardRef.current;
    if (!keyboard || composingRef.current || disabled) return;
    const text = keyboard.value;
    keyboard.value = "";
    if (text.length > 2000) {
      setError("一次最多输入 2000 个字符，请分段发送。");
      return;
    }
    if (text) void remote({ action: "type", text });
  };

  return (
    <div
      ref={viewRef}
      className={`login-takeover-view${focused && !disabled ? " is-focused" : ""}`}
      role="group"
      aria-label="远端浏览器操作区"
      onFocus={() => setFocused(true)}
      onBlur={(event) => {
        if (
          !event.currentTarget.contains(
            event.relatedTarget as Node | null,
          )
        )
          setFocused(false);
      }}
    >
      {!ended && (
        <textarea
          ref={keyboardRef}
          className="login-takeover-keyboard"
          aria-label="远端浏览器键盘输入"
          aria-describedby="login-takeover-input-hint"
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          disabled={disabled}
          onCompositionStart={() => {
            composingRef.current = true;
          }}
          onCompositionEnd={() => {
            composingRef.current = false;
            flushKeyboardText();
          }}
          onInput={(event) => {
            if (!(event.nativeEvent as InputEvent).isComposing)
              flushKeyboardText();
          }}
          onKeyDown={(event) => {
            if (
              disabled ||
              composingRef.current ||
              event.nativeEvent.isComposing ||
              event.keyCode === 229 ||
              event.altKey
            )
              return;
            if (event.key === "Tab" && event.shiftKey) return;
            if (event.key === "Escape" && fullscreen) return;
            let key = event.key;
            if (event.ctrlKey || event.metaKey) {
              if (key.toLowerCase() !== "a") return;
              key = "ControlOrMeta+A";
            }
            if (!KEYBOARD_KEYS.has(key)) return;
            if (event.shiftKey) {
              event.preventDefault();
              setError(
                "这个 Shift 组合键暂未映射到远端，请使用普通按键或辅助输入。",
              );
              return;
            }
            event.preventDefault();
            event.stopPropagation();
            flushKeyboardText();
            void remote({ action: "press", text: key });
          }}
        />
      )}
      <div
        className={`login-takeover-canvas${viewMode === "actual" ? " is-actual" : ""}`}
      >
        {frame && !ended ? (
          <img
            ref={imgRef}
            className="login-takeover-frame"
            src={frame}
            alt="远端登录页面截图"
            draggable={false}
            style={
              imageSize.width
                ? {
                    width: imageSize.width * scale,
                    height: imageSize.height * scale,
                  }
                : undefined
            }
            onLoad={(event) => {
              const width = event.currentTarget.naturalWidth;
              const height = event.currentTarget.naturalHeight;
              setImageSize((prev) =>
                prev.width === width && prev.height === height
                  ? prev
                  : { width, height },
              );
            }}
            onPointerCancel={() => {
              pointerRef.current = null;
            }}
            onPointerDown={(event) => {
              if (disabled || event.button !== 0) return;
              const keyboard = keyboardRef.current;
              const view = viewRef.current;
              if (keyboard && view) {
                if (composingRef.current) keyboard.blur();
                flushKeyboardText();
                const rect = view.getBoundingClientRect();
                keyboard.style.left = `${view.scrollLeft + clamp(event.clientX - rect.left, 0, view.clientWidth - 4)}px`;
                keyboard.style.top = `${view.scrollTop + clamp(event.clientY - rect.top, 0, view.clientHeight - 24)}px`;
                keyboard.focus({ preventScroll: true });
              }
              event.preventDefault();
              const point = remotePoint(
                event.currentTarget,
                event.clientX,
                event.clientY,
              );
              pointerRef.current = point;
              event.currentTarget.setPointerCapture?.(event.pointerId);
            }}
            onPointerUp={(event) => {
              const start = pointerRef.current;
              pointerRef.current = null;
              if (!start) return;
              const point = remotePoint(
                event.currentTarget,
                event.clientX,
                event.clientY,
              );
              const moved =
                Math.hypot(point.x - start.x, point.y - start.y) > 5;
              void remote(
                moved
                  ? {
                      action: "drag",
                      ...start,
                      end_x: point.x,
                      end_y: point.y,
                    }
                  : { action: "click", ...point },
              );
            }}
          />
        ) : (
          <div className="login-takeover-placeholder">
            {ended ? (
              <>
                {ended === "done" ? (
                  <CheckCircleOutlined className="is-complete" />
                ) : (
                  <ClockCircleOutlined />
                )}
                <h2>{END[ended].title}</h2>
                <p>{END[ended].text}</p>
                {savedHint && <p>补充提示已保存到当前项目「提示」。</p>}
                <Link to={backTo}>
                  {projectId ? "返回项目查看进度" : "返回工作台"}
                </Link>
              </>
            ) : (
              <>
                <Spin />
                <h2>
                  {session?.prepare_pending
                    ? "正在准备登录页面"
                    : "正在连接登录页面"}
                </h2>
                <p>
                  {session?.prepare_pending
                    ? "正在确认浏览器是否已准备完成，请保留此页面等待状态更新。"
                    : "画面加载后即可点击操作。"}
                </p>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

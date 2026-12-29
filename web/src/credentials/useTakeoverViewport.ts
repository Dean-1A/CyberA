import { useEffect, useRef, useState } from "react";
import { clamp } from "./takeover-state";

/** Sizing, zoom, fullscreen and wheel scrolling of the remote frame. */
export function useTakeoverViewport(
  disabled: boolean,
  remote: (payload: Record<string, unknown>) => Promise<boolean>,
  setError: (error: string) => void,
) {
  const [imageSize, setImageSize] = useState({ width: 0, height: 0 });
  const [viewSize, setViewSize] = useState({ width: 0, height: 0 });
  const [viewMode, setViewMode] = useState("fit");
  const [fullscreen, setFullscreen] = useState(false);
  const pageRef = useRef<HTMLElement | null>(null);
  const viewRef = useRef<HTMLDivElement | null>(null);
  const imgRef = useRef<HTMLImageElement | null>(null);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const observer = new ResizeObserver(([entry]) => {
      setViewSize({
        width: entry.contentRect.width,
        height: entry.contentRect.height,
      });
    });
    observer.observe(view);
    const changed = () =>
      setFullscreen(document.fullscreenElement === pageRef.current);
    document.addEventListener("fullscreenchange", changed);
    return () => {
      observer.disconnect();
      document.removeEventListener("fullscreenchange", changed);
    };
  }, []);

  useEffect(() => {
    viewRef.current?.scrollTo(0, 0);
  }, [viewMode]);

  const scale =
    imageSize.width && imageSize.height && viewMode === "fit"
      ? Math.min(
          1,
          viewSize.width / imageSize.width,
          viewSize.height / imageSize.height,
        )
      : 1;
  const fullscreenLabel = fullscreen ? "退出全屏" : "全屏操作";

  useEffect(() => {
    const view = viewRef.current;
    if (!view || disabled) return;
    let delta = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const wheel = (event: WheelEvent) => {
      if (
        event.target !== imgRef.current ||
        event.ctrlKey ||
        event.metaKey ||
        event.shiftKey
      )
        return;
      event.preventDefault();
      delta +=
        event.deltaY *
        (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? 900 : 1);
      if (!timer)
        timer = setTimeout(() => {
          void remote({ action: "scroll", delta: clamp(delta, -2000, 2000) });
          delta = 0;
          timer = undefined;
        }, 80);
    };
    view.addEventListener("wheel", wheel, { passive: false });
    return () => {
      view.removeEventListener("wheel", wheel);
      clearTimeout(timer);
    };
  }, [disabled, remote]);

  const toggleFullscreen = async () => {
    try {
      if (document.fullscreenElement === pageRef.current)
        await document.exitFullscreen();
      else await pageRef.current?.requestFullscreen();
    } catch {
      setError("当前浏览器暂不支持全屏，可使用适应窗口查看完整画面。");
    }
  };

  return {
    pageRef,
    viewRef,
    imgRef,
    imageSize,
    setImageSize,
    viewMode,
    setViewMode,
    fullscreen,
    fullscreenLabel,
    scale,
    toggleFullscreen,
  };
}

export type TakeoverViewport = ReturnType<typeof useTakeoverViewport>;

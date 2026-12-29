import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type MutableRefObject,
  type ReactNode,
} from "react";
import { flushSync } from "react-dom";
import {
  Alert,
  Button,
  Collapse,
  Grid,
  Space,
  Spin,
  Splitter,
} from "antd";
import JsonView from "@uiw/react-json-view";
import { projectStatusClass, projectStatusLabel } from "../domain/status";

// ---- Visual language ----

export function StatusPill({ status }: { status?: string }) {
  return (
    <span className={`status-pill ${projectStatusClass(status)}`}>
      {projectStatusLabel(status)}
    </span>
  );
}

export function Rows({ children }: { children: ReactNode }) {
  return <div className="label-rows">{children}</div>;
}

export function Row({
  label,
  mono = false,
  children,
}: {
  label: string;
  mono?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="label-row">
      <span>{label}</span>
      <span className={mono ? "mono" : undefined}>{children}</span>
    </div>
  );
}

export function Json({ value }: { value: unknown }) {
  return (
    <div className="json-scroll" tabIndex={0} aria-label="JSON 内容">
      {value && typeof value === "object" ? (
        <JsonView
          value={value as object}
          collapsed={2}
          displayDataTypes={false}
          enableClipboard
        />
      ) : (
        <pre>{String(value ?? "—")}</pre>
      )}
    </div>
  );
}
export function QueryState({
  loading,
  error,
  retry,
}: {
  loading?: boolean;
  error?: Error | null;
  retry?: () => void;
}) {
  return error ? (
    <Alert
      type="error"
      showIcon
      message={error.message}
      action={retry && <Button onClick={retry}>重试</Button>}
    />
  ) : loading ? (
    <div className="loading">
      <Spin tip="正在读取…" />
    </div>
  ) : null;
}
export function Inspector({
  title,
  tabs,
  active,
  onTab,
  children,
}: {
  title?: ReactNode;
  tabs?: { key: string; label: ReactNode }[];
  active?: string;
  onTab?: (key: string) => void;
  children: ReactNode;
}) {
  return (
    <aside className="workspace-panel">
      {tabs && active && onTab ? (
        <div className="workspace-tabs" role="tablist">
          {tabs.map((tab) => (
            <button
              key={tab.key}
              role="tab"
              aria-selected={active === tab.key}
              className={`workspace-tab ${active === tab.key ? "is-active" : ""}`}
              onClick={() => onTab(tab.key)}
            >
              {tab.label}
            </button>
          ))}
        </div>
      ) : (
        title && <header className="inspector-title">{title}</header>
      )}
      <div className="context-detail-panel">{children}</div>
    </aside>
  );
}
type WorkbenchPane = "canvas" | "detail";
export type WorkbenchPaneControl = (pane: WorkbenchPane) => void;
const WorkbenchPaneContext = createContext<WorkbenchPaneControl | null>(null);
/** Phone layout only (null otherwise): show a pane, committed synchronously. */
export const useWorkbenchPane = () => useContext(WorkbenchPaneContext);

export function Workbench({
  canvas,
  children,
  defaultInspectorWidth = 450,
  storageKey = "inspector-width",
  canvasLabel = "视图",
  paneRef,
}: {
  canvas: ReactNode;
  children: ReactNode;
  defaultInspectorWidth?: number;
  storageKey?: string;
  /** Phone layout: name of the canvas pane in the pane switch. */
  canvasLabel?: ReactNode;
  /**
   * Phone layout: filled with a pane switch for code that builds the panes
   * outside the Workbench (and so cannot read `useWorkbenchPane`). Selection
   * handlers open the details through this, including a re-tap on the
   * current item.
   */
  paneRef?: MutableRefObject<WorkbenchPaneControl | null>;
}) {
  const screens = Grid.useBreakpoint();
  // Phones show one pane at a time; the canvas and details would otherwise
  // stack, leaving the details a long scroll below a full-height graph.
  const [pane, setPane] = useState<WorkbenchPane>("canvas");
  const root = useRef<HTMLDivElement>(null);
  const align = useRef(false);
  // Page-scrolling layouts: start the new pane at its top, not mid-list.
  useEffect(() => {
    const element = root.current;
    if (!align.current || !element) return;
    align.current = false;
    const margin = parseFloat(getComputedStyle(element).scrollMarginTop) || 0;
    if (element.getBoundingClientRect().top < margin)
      element.scrollIntoView({ block: "start" });
  }, [pane]);
  const showPane = (next: WorkbenchPane) => {
    align.current = true;
    setPane(next);
  };
  useEffect(() => {
    if (!paneRef) return;
    paneRef.current = screens.md ? null : showPane;
    return () => {
      paneRef.current = null;
    };
  });
  // For content that moves focus across panes itself (e.g. "返回列表").
  const control = useMemo(
    () => (next: WorkbenchPane) => flushSync(() => setPane(next)),
    [],
  );
  const [size, setSize] = useState(() => {
    try {
      return Math.max(
        300,
        Math.min(
          800,
          Number(localStorage.getItem(storageKey)) || defaultInspectorWidth,
        ),
      );
    } catch {
      return defaultInspectorWidth;
    }
  });
  if (!screens.md)
    return (
      <div className={`mobile-workbench is-${pane}`} ref={root}>
        <div
          className="mobile-pane-switch"
          role="tablist"
          aria-label="视图与详情"
        >
          <button
            type="button"
            role="tab"
            aria-selected={pane === "canvas"}
            onClick={() => showPane("canvas")}
          >
            {canvasLabel}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={pane === "detail"}
            onClick={() => showPane("detail")}
          >
            详情
          </button>
        </div>
        <WorkbenchPaneContext.Provider value={control}>
          <div className="mobile-canvas">{canvas}</div>
          {children}
        </WorkbenchPaneContext.Provider>
      </div>
    );
  return (
    <Splitter
      className="workbench"
      onResize={(sizes) => setSize(sizes[1])}
      onResizeEnd={(sizes) => {
        try {
          localStorage.setItem(storageKey, String(sizes[1]));
        } catch {
          /* storage disabled */
        }
      }}
    >
      <Splitter.Panel min="30%">{canvas}</Splitter.Panel>
      <Splitter.Panel size={size} min={300} max="70%" collapsible>
        {children}
      </Splitter.Panel>
    </Splitter>
  );
}
export function Metadata({ value }: { value: unknown }) {
  return (
    <Collapse
      size="small"
      className="metadata"
      items={[
        {
          key: "metadata",
          label: "Run metadata",
          children: (
            <div className="metadata-scroll">
              <Json value={value} />
            </div>
          ),
        },
      ]}
    />
  );
}
export function DownloadButton({
  load,
  filename,
  children,
  buttonClassName,
}: {
  load: () => Promise<string | Blob>;
  filename: string;
  children: ReactNode;
  buttonClassName?: string;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return (
    <Space direction="vertical">
      <Button
        className={buttonClassName}
        loading={busy}
        onClick={async () => {
          setBusy(true);
          setError("");
          try {
            const content = await load();
            const url = URL.createObjectURL(content instanceof Blob ? content : new Blob([content], { type: "text/plain;charset=utf-8" }));
            const a = document.createElement("a");
            a.href = url;
            a.download = filename;
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          } catch (e) {
            setError((e as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        {children}
      </Button>
      {error && <Alert type="error" message={error} />}
    </Space>
  );
}
// Keep old scroll-follow behavior: never yank the reader away from older steps.
export function FollowScroll({
  children,
  revision,
}: {
  children: ReactNode;
  revision: string | number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const following = useRef(true);
  useEffect(() => {
    const element = ref.current;
    if (element && following.current) element.scrollTop = element.scrollHeight;
  }, [revision]);
  return (
    <div
      className="trajectory-scroll"
      ref={ref}
      onScroll={() => {
        const el = ref.current!;
        following.current =
          el.scrollHeight - el.clientHeight - el.scrollTop < 56;
      }}
    >
      {children}
    </div>
  );
}

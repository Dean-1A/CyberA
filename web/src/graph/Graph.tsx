import { useEffect, useRef, useState } from "react";
import cytoscape, { type Core } from "cytoscape";
import ELK, { type ELK as LayoutEngine } from "elkjs/lib/elk-api.js";
// The 1.5 MB layout engine runs in a worker loaded as a static file, so it never
// sits in a JS chunk and layout no longer blocks the main thread.
import elkWorkerUrl from "elkjs/lib/elk-worker.min.js?url";
import { Alert, Button, Empty, Space, Tooltip } from "antd";
import {
  MinusOutlined,
  PlusOutlined,
  ReloadOutlined,
} from "@ant-design/icons";
import type { GraphData, GraphNode, Selection } from "../lib/types";
import { compact } from "../shared/lib/format";
import { createGraphMotion, fitGraph } from "./graph-motion";
import { selectionContext } from "./graph-selection";
import { cyberNodePresentation } from "./cyber-node-presentation";
import { wheelZoomFactor, ZOOM_STEP } from "./wheel-zoom";
// Started on the first layout, so importing the graph never spawns a worker.
let layoutEngine: LayoutEngine | undefined;
const layout = (input: Parameters<LayoutEngine["layout"]>[0]) =>
  (layoutEngine ??= new ELK({ workerUrl: elkWorkerUrl })).layout(input);
const colors: Record<string, string> = {
  origin: "#0f766e",
  fact: "#4f46e5",
  goal: "#be123c",
  reason: "#4f46e5",
  step: "#0e7490",
  subgoal: "#7c3aed",
  domain: "#818cf8",
  ip: "#64748b",
  service: "#94a3b8",
  web_origin: "#6366f1",
  endpoint: "#94a3b8",
};

export interface GraphApi {
  fit: () => void;
  focus: (selection: Selection) => void;
}

// CJK glyphs are ~1em wide, ASCII ~0.6em; wrapped lines must fit the box or
// they bleed into the next ELK layer (fixed-height nodes reserve no text room).
const estimateTextHeight = (
  text: string,
  maxWidth: number,
  fontSize: number,
) => {
  const widthOf = (ch: string) =>
    (ch.charCodeAt(0) > 0x2e7f ? 1 : 0.6) * fontSize;
  const lines = text.split("\n").reduce((sum, segment) => {
    if (!segment) return sum + 1;
    let width = 0;
    let count = 1;
    for (const ch of segment) {
      width += widthOf(ch);
      if (width > maxWidth) {
        count += 1;
        width = widthOf(ch);
      }
    }
    return sum + count;
  }, 0);
  return Math.min(lines, 7) * fontSize * 1.45 + 14;
};

export default function Graph({
  data,
  selected,
  onSelect,
  variant = "default",
  direction,
  onReady,
  onToggle,
}: {
  data: GraphData;
  selected?: Selection;
  onSelect: (selection?: Selection) => void;
  // Double-click folds or opens a node; a single click only selects it.
  onToggle?: (id: string) => boolean | void;
  variant?: "default" | "cyber";
  direction?: "RIGHT" | "DOWN";
  onReady?: (api: GraphApi) => void;
}) {
  const host = useRef<HTMLDivElement>(null);
  const [layoutError, setLayoutError] = useState("");
  const graph = useRef<Core | undefined>(undefined);
  const motion = useRef<ReturnType<typeof createGraphMotion> | undefined>(
    undefined,
  );
  const reducedMotion = () =>
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const selectRef = useRef(onSelect);
  selectRef.current = onSelect;
  const toggleRef = useRef(onToggle);
  toggleRef.current = onToggle;
  useEffect(() => {
    const cy = cytoscape({
      container: host.current!,
      elements: [],
      layout: { name: "preset" },
      // Low enough that "适配图形" fits a few hundred nodes.
      minZoom: 0.08,
      maxZoom: 2.5,
      // The wheel is handled below, so a mouse notch zooms like the buttons.
      userZoomingEnabled: false,
      style: [
        {
          selector: "node",
          style: {
            shape: "round-rectangle",
            width: "data(width)",
            height: "data(height)",
            "background-color": "#fff",
            "border-color": "data(color)",
            "border-width": 1.5,
            label: "data(text)",
            color: "#334155",
            "font-size": 12,
            "font-family": "system-ui, sans-serif",
            "font-weight": "normal",
            "text-valign": "center",
            "text-halign": "center",
            "text-wrap": "wrap",
            "text-overflow-wrap": "anywhere",
            "text-max-width": "data(textMaxWidth)",
            padding: "10px",
          },
        },
        {
          selector:
            'node[variant="cyber"][kind="reason"], node[variant="default"][kind="reason"]',
          style: {
            shape: "diamond",
            width: 98,
            height: 72,
            "background-color": "#eef2ff",
            "font-size": 10,
            "text-max-width": "80px",
          },
        },
        {
          selector: 'node[kind="domain"]',
          style: { shape: "ellipse", "background-color": "#eef2ff" },
        },
        {
          selector: 'node[kind="service"]',
          style: { shape: "round-hexagon", "background-color": "#f8fafc" },
        },
        {
          selector: 'node[kind="web_origin"]',
          style: { "background-color": "#eef2ff", "border-width": 2 },
        },
        {
          selector: 'node[variant="default"][state="unknown"]',
          style: { "border-style": "dashed", color: "#64748b" },
        },
        {
          selector: 'node[kind="goal"]',
          style: { "background-color": "#fff1f2" },
        },
        {
          selector: 'node[kind="origin"]',
          style: { "background-color": "#f0fdfa" },
        },
        {
          selector: 'node[variant="cyber"][kind!="reason"]',
          style: {
            "font-size": 11,
            "font-weight": "normal",
          },
        },
        {
          selector:
            'node[variant="cyber"][kind="step"], node[variant="cyber"][kind="subgoal"]',
          style: { "font-size": 10 },
        },
        {
          selector:
            'node[variant="cyber"][kind="origin"], node[variant="cyber"][kind="goal"]',
          style: {
            "font-weight": "bold",
            "font-size": 12,
          },
        },
        {
          selector:
            'node[variant="cyber"][kind="origin"], node[variant="cyber"][kind="fact"], node[variant="cyber"][kind="goal"], node[variant="cyber"][kind="reason"], node[variant="cyber"][kind="step"], node[variant="cyber"][kind="subgoal"]',
          style: {
            shape: (node) => node.data("nodeShape"),
            "background-color": "data(stateFill)",
            "border-color": "data(stateLine)",
            "border-width": "data(stateBorderWidth)",
            "border-style": (node) => node.data("stateBorderStyle"),
            color: "data(stateText)",
          },
        },
        {
          selector: 'node[variant="cyber"].focused',
          style: {
            "underlay-color": "#93c5fd",
            "underlay-padding": 9,
            "underlay-opacity": 0.28,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.7,
            "line-color": "#94a3b8",
            "target-arrow-color": "#94a3b8",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(text)",
            color: "#64748b",
            "font-size": 10,
            "font-family": "system-ui, sans-serif",
            "text-background-opacity": 0,
            "text-wrap": "none",
            "text-max-width": "260px",
            "text-margin-y": -10,
            "text-rotation": "none",
          },
        },
        {
          selector: 'edge[kind="scope"]',
          style: {
            label: "",
            width: 1,
            "line-style": "dashed",
            "line-color": "#a78bfa",
            "target-arrow-color": "#a78bfa",
            "target-arrow-shape": "triangle-backcurve",
            "arrow-scale": 0.75,
          },
        },
        {
          selector: 'edge[variant="cyber"]',
          style: {
            "text-rotation": "autorotate",
            "font-size": 9,
            "text-background-color": "#f8fafc",
            "text-background-opacity": 0.85,
            "text-background-padding": "2px",
            "arrow-scale": 0.9,
            width: 2,
          },
        },
        {
          selector: 'edge[kind="intent"]',
          style: {
            "line-color": "#10b981",
            "target-arrow-color": "#10b981",
            "text-events": "yes",
          },
        },
        {
          selector: 'edge[status="open"], edge[status="running"]',
          style: {
            "line-style": "dashed",
            "line-color": "#f59e0b",
            "target-arrow-color": "#f59e0b",
            width: 1.8,
            "arrow-scale": 0.75,
          },
        },
        {
          selector: 'edge[status="running"]',
          style: {
            "line-dash-pattern": [8, 4],
          },
        },
        {
          selector: 'edge[status="concluded"]',
          style: {
            "line-color": "#10b981",
            "target-arrow-color": "#10b981",
            width: 2,
            "arrow-scale": 0.9,
          },
        },
        {
          selector: 'edge[kind="depends"]',
          style: {
            width: 1.8,
            "line-style": "dashed",
            "line-dash-pattern": [6, 4],
            "line-color": "#7c3aed",
            "target-arrow-color": "#7c3aed",
            "target-arrow-shape": "triangle",
            "arrow-scale": 0.85,
          },
        },
        {
          selector: 'edge[kind="depends"][status="satisfied"]',
          style: {
            "line-style": "solid",
            "line-color": "#64748b",
            "target-arrow-color": "#64748b",
          },
        },
        {
          selector: 'edge[kind="depends"][status="abandoned"]',
          style: {
            "line-style": "dashed",
            "line-color": "#94a3b8",
            "target-arrow-color": "#94a3b8",
          },
        },
        {
          selector: ".focused",
          style: {
            "border-width": 3,
            "border-color": "#4f46e5",
            "z-index": 10,
          },
        },
        {
          selector: 'edge[highlight = "active"]',
          style: {
            "line-color": "#5145d9",
            "target-arrow-color": "#5145d9",
            width: 2.2,
          },
        },
        {
          selector: 'edge[highlight = "dim"]',
          style: { opacity: 0.12 },
        },
        {
          selector: 'edge[variant="cyber"][kind="scope"]',
          style: { opacity: 0.45 },
        },
        {
          selector:
            'edge[variant="cyber"][kind="scope"].incident, edge[variant="cyber"][kind="scope"].focused',
          style: { label: "data(text)", opacity: 1 },
        },
        {
          selector: 'node[variant="cyber"]:parent',
          style: {
            shape: "round-rectangle",
            "background-opacity": 1,
            "border-color": "data(stateLine)",
            "border-width": "data(stateBorderWidth)",
            "border-style": (node) => node.data("stateBorderStyle"),
            padding: "28px",
            "text-valign": "top",
            "text-halign": "center",
            "text-margin-y": -10,
            "text-max-width": "360px",
          },
        },
        {
          selector: 'edge[variant="cyber"].incident',
          style: {
            width: 3,
            "line-color": "#4f46e5",
            "target-arrow-color": "#4f46e5",
            "z-index": 9,
          },
        },
        {
          selector: 'node[variant="cyber"].incident',
          style: {
            "underlay-color": "#93c5fd",
            "underlay-padding": 5,
            "underlay-opacity": 0.18,
          },
        },
        {
          selector: "edge.focused",
          style: {
            width: 4,
            "line-color": "#4f46e5",
            "target-arrow-color": "#4f46e5",
            "z-index": 10,
          },
        },
        {
          selector: 'node[variant="cyber"].focused',
          style: { "border-color": "data(stateLine)" },
        },
        {
          // The Agent reads these Steps as cold summaries; they step back
          // until selected.
          selector: 'node[variant="cyber"][?cold]',
          style: { opacity: 0.55 },
        },
        {
          selector:
            'node[variant="cyber"][?cold].focused, node[variant="cyber"][?cold].incident',
          style: { opacity: 1 },
        },
        {
          selector: ".selection-dim",
          style: { opacity: 0.16 },
        },
        {
          selector:
            'node[variant="cyber"][kind="origin"].selection-dim, node[variant="cyber"][kind="goal"].selection-dim',
          style: { opacity: 0.5 },
        },
      ],
    });
    graph.current = cy;
    motion.current = createGraphMotion(
      cy,
      layout,
      reducedMotion,
      setLayoutError,
    );
    cy.on("tap", "node", (event) =>
      selectRef.current({ type: "node", id: event.target.id() }),
    );
    cy.on("tap", "edge", (event) =>
      selectRef.current({ type: "edge", id: event.target.id() }),
    );
    cy.on("dbltap", "node", (event) => {
      toggleRef.current?.(event.target.id());
    });
    cy.on("mouseover", "node, edge", (event) => {
      host.current!.style.cursor = "pointer";
      const node = event.target;
      if (toggleRef.current && node.isNode?.()) {
        const id: string = node.id();
        const factsOpen = node.data("factsOpen");
        host.current!.title = id.startsWith("subgoal:")
          ? node.data("collapsed")
            ? "双击展开子目标"
            : "双击折叠子目标"
          : factsOpen === undefined
            ? ""
            : factsOpen
              ? "双击收起产出的 Fact"
              : "双击在图上展开产出的 Fact";
      }
    });
    cy.on("mouseout", "node, edge", () => {
      host.current!.style.cursor = "default";
      host.current!.title = "";
    });
    cy.on("tap", (event) => {
      if (event.target === cy) selectRef.current(undefined);
    });
    const observer = new ResizeObserver(() => {
      if (!cy.destroyed()) {
        cy.resize();
        // Inspector/responsive resizing must not reset a manually positioned view.
      }
    });
    observer.observe(host.current!);
    const wheelHost = host.current!;
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const box = wheelHost.getBoundingClientRect();
      const level = Math.min(
        cy.maxZoom(),
        Math.max(cy.minZoom(), cy.zoom() * wheelZoomFactor(event)),
      );
      cy.zoom({
        level,
        renderedPosition: { x: event.clientX - box.left, y: event.clientY - box.top },
      });
    };
    wheelHost.addEventListener("wheel", onWheel, { passive: false });
    onReady?.({
      focus: (selection) => {
        const element = cy.getElementById(selection.id);
        cy.stop(true, false);
        if (!element.length) return;
        if (reducedMotion()) cy.center(element);
        else
          cy.animate(
            { center: { eles: element } },
            { duration: 220, easing: "ease-in-out-cubic" },
          );
      },
      fit: () => fitGraph(cy, reducedMotion()),
    });
    return () => {
      observer.disconnect();
      wheelHost.removeEventListener("wheel", onWheel);
      motion.current?.dispose();
      motion.current = undefined;
      cy.destroy();
      graph.current = undefined;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const layoutDirection =
    direction ||
    (host.current && host.current.clientWidth < 680 ? "DOWN" : "RIGHT");
  useEffect(() => {
    const cy = graph.current;
    if (!cy) return;
    const ids = new Set(data.nodes.map((n) => n.id));
    const nodeMetrics = (n: GraphNode) => {
      const kind = n.kind;
      if (["domain", "ip", "service", "web_origin", "endpoint"].includes(kind))
        return { width: 176, height: 58, textMaxWidth: 156, textMaxChars: 48 };
      if (variant !== "cyber")
        return {
          width: 210,
          height: 84,
          textMaxWidth: 190,
          textMaxChars: 58,
        };
      if (kind === "subgoal" && n.collapsed)
        return { width: 236, height: 76, textMaxWidth: 200, textMaxChars: 44 };
      if (kind === "subgoal")
        return { width: 172, height: 56, textMaxWidth: 140, textMaxChars: 24 };
      if (kind === "step")
        return { width: 204, height: 70, textMaxWidth: 184, textMaxChars: n.title ? 40 : 30 };
      if (kind === "reason")
        return { width: 90, height: 66, textMaxWidth: 85, textMaxChars: 0 };
      if (kind === "goal")
        return { width: 196, height: 64, textMaxWidth: 142, textMaxChars: 22 };
      if (kind === "origin")
        return { width: 184, height: 64, textMaxWidth: 144, textMaxChars: 22 };
      return { width: 184, height: 52, textMaxWidth: 160, textMaxChars: 42 };
    };
    motion.current?.update(
      [
        ...data.nodes.map((n) => {
          const metrics = nodeMetrics(n);
          const text =
            variant === "cyber"
              ? ["step", "subgoal"].includes(n.kind)
                ? [
                    n.label,
                    compact(n.title || n.description || "", metrics.textMaxChars),
                    n.footnote,
                  ]
                    .filter(Boolean)
                    .join("\n")
                : ["origin", "goal"].includes(n.kind)
                  ? `${n.label}\n${compact(n.description || "", metrics.textMaxChars)}`
                  : n.kind === "reason"
                    ? n.label
                    : compact(n.description || "", metrics.textMaxChars)
              : `${n.label}\n${compact(n.description || "", metrics.textMaxChars)}`;
          const fontSize = ["step", "subgoal"].includes(n.kind) ? 10 : 12;
          const shapeInset = n.kind === "subgoal" ? 12 : 0; // hexagon cuts its corners
          return {
            data: {
              ...n,
              ...(variant === "cyber" ? cyberNodePresentation(n) : {}),
              color: colors[n.kind] || "#64748b",
              variant,
              width: metrics.width,
              height: Math.max(
                metrics.height,
                estimateTextHeight(text, metrics.textMaxWidth, fontSize) +
                  shapeInset,
              ),
              textMaxWidth: metrics.textMaxWidth,
              text,
            },
          };
        }),
        ...data.edges
          .filter((e) => ids.has(e.source) && ids.has(e.target))
          .map((e) => ({
            data: {
              ...e,
              variant,
              text:
                variant === "cyber"
                  ? compact(e.label, 16)
                  : compact(e.label, 52),
            },
          })),
      ],
      layoutDirection,
      variant,
    );
  }, [data, variant, layoutDirection]);
  useEffect(() => {
    const cy = graph.current;
    if (cy) {
      cy.batch(() => {
        cy.elements().removeClass("focused incident selection-dim");
        if (selected) {
          const element = cy.getElementById(selected.id);
          if (!element.length) return;
          element.addClass("focused");
          if (variant === "cyber") {
            const active = selectionContext(data, selected);
            if (active.size)
              cy.elements().forEach((item) => {
                if (active.has(item.id())) item.addClass("incident");
                else item.addClass("selection-dim");
              });
          }
        }
      });
    }
  }, [selected, data, variant]);
  return (
    <div className="graph-stage">
      {layoutError && <Alert type="error" message={layoutError} />}
      <div className="graph-keyboard-nav" aria-label="图节点键盘导航">
        {data.nodes.map((node) => (
          <button
            key={node.id}
            aria-pressed={selected?.id === node.id}
            onClick={() => onSelect({ type: "node", id: node.id })}
          >
            {node.label} · {node.description || node.id}
          </button>
        ))}
      </div>
      <div
        ref={host}
        className="cytoscape"
        role="application"
        aria-label="关系图，点击节点或边查看证据"
      />
      {!data.nodes.length && (
        <div className="graph-empty">
          <Empty description="尚未生成图" />
        </div>
      )}
      <Space className="zoom-tools">
        <Tooltip title="放大">
          <Button
            aria-label="放大"
            icon={<PlusOutlined />}
            onClick={() => {
              const cy = graph.current;
              if (cy) cy.zoom(Math.min(2.5, cy.zoom() * ZOOM_STEP));
            }}
          />
        </Tooltip>
        <Tooltip title="缩小">
          <Button
            aria-label="缩小"
            icon={<MinusOutlined />}
            onClick={() => {
              const cy = graph.current;
              if (cy) cy.zoom(Math.max(0.08, cy.zoom() / ZOOM_STEP));
            }}
          />
        </Tooltip>
        <Tooltip title="重置视图">
          <Button
            aria-label="重置视图"
            icon={<ReloadOutlined />}
            onClick={() => {
              if (graph.current) fitGraph(graph.current, reducedMotion());
            }}
          />
        </Tooltip>
      </Space>
    </div>
  );
}

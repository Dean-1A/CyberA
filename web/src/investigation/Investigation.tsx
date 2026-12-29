import { useEffect, useMemo, useRef, useState, type MutableRefObject } from "react";
import { useLocation, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { Drawer } from "antd";
import { type GraphApi } from "../graph/Graph";
import Approvals, { type HitlTab } from "../approvals/Approvals";
import {
  useResource,
  projectPath,
  projectWritable,
  type ServerConfig,
} from "../lib/api";
import {
  cyberGraph,
  isProjectTerminal,
  shouldPollProject,
} from "../domain/logic";
import type {
  Detail,
  HeatProjection,
  Run,
  Selection,
} from "../lib/types";
import {
  Inspector,
  QueryState,
  Workbench,
  type WorkbenchPaneControl,
} from "../shared/components";
import { InvestigationProductTabs, useInvestigationProducts } from "./products/Products";
import { FinalReport } from "./products/FinalReport";
import { EvidenceCardDrawer, type EvidenceRef } from "./products/EvidenceCardDrawer";
import {
  foldSubgoals,
  mainlineGraph,
  planningNodeId,
  settleContainers,
  subgoalProgressById,
} from "./fgs-presentation";

import { FrozenInputModal } from "./HeatView";
import { markColdSteps } from "./heat-presentation";
import GraphHeader from "./GraphHeader";
import InvestigationCanvas from "./InvestigationCanvas";
import InvestigationInspect from "./InvestigationInspect";
import { HintsTab, RunLogTab } from "./InspectorTabs";
import "./mobile-workspace.css";

export default function Investigation({
  data,
  onHitlOpenChange,
}: {
  data: Detail;
  onHitlOpenChange?: (open: boolean) => void;
}) {
  return (
    <GenericInvestigationWorkspace
      data={data}
      onHitlOpenChange={onHitlOpenChange}
    />
  );
}

function GenericInvestigationWorkspace({
  data,
  onHitlOpenChange,
}: {
  data: Detail;
  onHitlOpenChange?: (open: boolean) => void;
}) {
  const { view } = useParams();
  const [tab, setTab] = useState("inspect");
  // Phones: a selection opens the details pane, even a re-tap on the current item.
  const paneRef = useRef<WorkbenchPaneControl | null>(null);
  const showDetail = () => paneRef.current?.("detail");
  const products = useInvestigationProducts(data, view, () => setTab("inspect"), showDetail);
  return (
    <InvestigationWorkspace
      data={data}
      products={products}
      tab={tab}
      setTab={setTab}
      paneRef={paneRef}
      showDetail={showDetail}
      onHitlOpenChange={onHitlOpenChange}
    />
  );
}

function InvestigationWorkspace({ data, products, tab, setTab, paneRef, showDetail, onHitlOpenChange }: {
  data: Detail;
  products: ReturnType<typeof useInvestigationProducts>;
  tab: string;
  setTab: (tab: string) => void;
  paneRef: MutableRefObject<WorkbenchPaneControl | null>;
  showDetail: () => void;
  onHitlOpenChange?: (open: boolean) => void;
}) {
  const { view } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [hitlDrawer, setHitlDrawer] = useState<{ open: boolean; tab?: HitlTab }>({
    open: false,
  });
  const hasLogin = data.project.project_type === "dast";
  useEffect(() => {
    if (location.hash === "#project-login" && view !== "approvals" && hasLogin) {
      setHitlDrawer({ open: true, tab: "login" });
    }
  }, [location.hash, view, hasLogin]);
  useEffect(() => {
    onHitlOpenChange?.(hitlDrawer.open && view !== "approvals");
  }, [hitlDrawer.open, view, onHitlOpenChange]);
  useEffect(() => () => onHitlOpenChange?.(false), [onHitlOpenChange]);
  const config = useResource<ServerConfig>("/config", false);
  const actionsDisabled = !projectWritable(data.project, config.data);
  const queries = useQueryClient();
  const id = data.project.id;
  const path = (s: string) => projectPath(id, s);
  const pollProject = shouldPollProject(data.project.status);
  const runQuery = useResource<{ runs: Run[] }>(
    path("runs"),
    pollProject,
  );
  const runs = runQuery.data?.runs || [];
  // The heat projection is its own read, cached by the server on its source
  // revisions; every investigation scene serves it. A server that still embeds
  // it in the project detail keeps working.
  const readHeat = !data.fgs_projection;
  const heat = useResource<HeatProjection | null>(
    path("heat"),
    pollProject,
    readHeat,
  );
  // Only a real projection counts: a null body (no active Goal) or anything that
  // is not one falls back to the legacy detail field.
  const projection = Array.isArray(heat.data?.cold_cards)
    ? heat.data
    : data.fgs_projection;
  const [showTrace, setShowTrace] = useState(false);
  const graph = useMemo(
    () => cyberGraph(data, runs, showTrace),
    [data, runQuery.data, showTrace],
  );
  const [selected, setSelected] = useState<Selection>();
  const hasProducts =
    data.project.capabilities.includes("asset_inventory") ||
    data.project.capabilities.includes("findings");
  const [frozenRun, setFrozenRun] = useState<string>();
  const [focusedRun, setFocusedRun] = useState<string>();
  const [evidenceRef, setEvidenceRef] = useState<EvidenceRef | null>(null);
  const [scope, setScope] = useState<"work" | "all">("work");
  const [expandedSubgoals, setExpandedSubgoals] = useState<
    Record<string, boolean>
  >({});
  // Main-line Steps whose produced Facts are drawn on the graph.
  const [openFactSteps, setOpenFactSteps] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  useEffect(() => {
    setExpandedSubgoals({});
    setOpenFactSteps(new Set());
    setFrozenRun(undefined);
    setEvidenceRef(null);
  }, [id, data.active_goal_id]);
  useEffect(() => {
    setEvidenceRef(null);
  }, [view]);
  const toggleStepFacts = (stepId: string) => {
    // Showing the Facts of a Step inside a folded SubGoal opens that line too,
    // or there would be nothing on the graph to attach them to.
    const line = data.intents?.find((step) => step.id === stepId)?.sub_goal_id;
    if (!openFactSteps.has(stepId) && line && collapsedSubgoals.has(line))
      setSubgoalsExpanded([line], true);
    setOpenFactSteps((before) => {
      const next = new Set(before);
      if (!next.delete(stepId)) next.add(stepId);
      return next;
    });
  };
  // Every SubGoal starts folded; only a manual choice opens one.
  const collapsedSubgoals = useMemo(
    () =>
      new Set(
        (data.subgoals || [])
          .filter((sg) => expandedSubgoals[`${id}/${sg.id}`] !== true)
          .map((sg) => sg.id),
      ),
    [data.subgoals, expandedSubgoals, id],
  );
  const progressById = useMemo(
    () => subgoalProgressById(data, runs),
    [data, runQuery.data],
  );
  const setSubgoalsExpanded = (ids: string[], expanded: boolean) => {
    setExpandedSubgoals((before) => ({
      ...before,
      ...Object.fromEntries(ids.map((sg) => [`${id}/${sg}`, expanded])),
    }));
    // Folding a line also puts its Steps' Facts away.
    if (!expanded) {
      const lines = new Set(ids);
      setOpenFactSteps((before) => {
        const next = new Set(
          [...before].filter((stepId) => {
            const line = data.intents?.find((step) => step.id === stepId)?.sub_goal_id;
            return !line || !lines.has(line);
          }),
        );
        return next.size === before.size ? before : next;
      });
    }
  };
  const [direction, setDirection] = useState<"RIGHT" | "DOWN">("RIGHT");
  const graphApi = useRef<GraphApi | undefined>(undefined);
  const requestedNode = searchParams.get("node");
  useEffect(() => {
    if ((view === "investigation" || !view) && requestedNode) {
      setScope("all");
      setSelected({ type: "node", id: requestedNode });
      setTab("inspect");
      showDetail();
    }
  }, [id, view, requestedNode]);
  const visible = useMemo(() => {
    const marked = projection ? markColdSteps(graph, projection) : graph;
    if (scope !== "work") return settleContainers(marked);
    return settleContainers(
      foldSubgoals(mainlineGraph(marked, data, openFactSteps), data, collapsedSubgoals, runs, progressById),
    );
  }, [graph, data, projection, scope, collapsedSubgoals, runQuery.data, progressById, openFactSteps]);
  const select = (v?: Selection) => {
    // Selecting a Step hidden inside a folded SubGoal opens that branch so the
    // node exists; selecting the SubGoal itself only shows its details.
    const line =
      v?.type === "node" && v.id.startsWith("intent:")
        ? data.intents?.find((step) => step.id === v.id.slice(7))
            ?.sub_goal_id || undefined
        : undefined;
    if (line && scope === "work" && collapsedSubgoals.has(line))
      setSubgoalsExpanded([line], true);
    setSelected(v);
    setTab("inspect");
    if (v) showDetail();
    if (products.active && v?.type === "node")
      navigate(`/projects/${id}/investigation?node=${encodeURIComponent(v.id)}`);
  };
  // In the graph a single click only selects. On the main line a double click
  // on a SubGoal (folded card or expanded container) folds or opens it, and on
  // a Step shows or puts away the Facts it produced.
  const toggleFromGraph = (nodeId: string) => {
    if (scope !== "work") return;
    if (nodeId.startsWith("subgoal:"))
      setSubgoalsExpanded([nodeId.slice(8)], collapsedSubgoals.has(nodeId.slice(8)));
    else if (
      nodeId.startsWith("intent:") &&
      visible.nodes.some((node) => node.id === nodeId && node.factsOpen !== undefined)
    )
      toggleStepFacts(nodeId.slice(7));
  };
  const showCompletionRun = (run: Run) => {
    setScope("all");
    setShowTrace(true);
    select({ type: "node", id: planningNodeId(run) });
  };
  const refresh = () => {
    void queries.invalidateQueries({
      queryKey: [projectPath(id)],
      exact: true,
    });
    void queries.invalidateQueries({
      queryKey: [projectPath(id, "login")],
      exact: true,
    });
    void runQuery.refetch();
    if (readHeat) void heat.refetch();
    if (products.active) products.refresh();
  };
  // One shell for every view: the header and tabs keep the same type scale
  // whichever body is below them.
  const workspaceClass = [
    "project-workspace",
    hasProducts && "investigation-with-products",
    view === "report" && "report-workspace",
  ].filter(Boolean).join(" ");
  const shellHeader = (
    <>
      <GraphHeader
        data={data}
        runs={runs}
        onRefresh={refresh}
        actionsDisabled={actionsDisabled}
        approvalsOpen={view === "approvals"}
        hitlOpen={hitlDrawer.open}
        onOpenHitl={(nextTab) => {
          setHitlDrawer({ open: true, tab: nextTab });
          onHitlOpenChange?.(true);
        }}
      />
      <InvestigationProductTabs data={data} view={view} />
      {config.error && (
        <QueryState error={config.error} retry={() => void config.refetch()} />
      )}
    </>
  );
  const hitlDrawerNode = view !== "approvals" && (
    <Drawer
      title="人工协同"
      placement="right"
      width="min(840px, 100vw)"
      open={hitlDrawer.open}
      onClose={() => {
        setHitlDrawer((current) => ({ ...current, open: false }));
        onHitlOpenChange?.(false);
      }}
      destroyOnHidden
      className="hitl-drawer"
    >
      <Approvals
        id={id}
        active={!actionsDisabled && data.project.status === "active"}
        readOnly={actionsDisabled || !!data.project.read_only}
        poll={pollProject && !data.project.read_only}
        hasApprovals={data.project.capabilities.includes("approvals")}
        hasOperatorQuestions={data.project.capabilities.includes("operator_questions")}
        hasLogin={hasLogin}
        embedded
        initialTab={hitlDrawer.tab}
      />
    </Drawer>
  );
  if (view === "report")
    return (
      <div className={workspaceClass}>
        {shellHeader}
        <FinalReport
          key={id}
          projectId={id}
          finished={isProjectTerminal(data.project.status)}
          readOnly={!!data.project.read_only}
          reproduction={data.project.capabilities.includes("report_reproduction")}
          completionSummary={data.completion_summary}
          onReference={(kind, refId) => setEvidenceRef({ kind, id: refId })}
          onClearEvidence={() => setEvidenceRef(null)}
        />
        <EvidenceCardDrawer
          projectId={id}
          evidenceRef={evidenceRef}
          onClose={() => setEvidenceRef(null)}
        />
        {hitlDrawerNode}
      </div>
    );
  if (view === "approvals")
    return (
      <div className={workspaceClass}>
        {shellHeader}
        <Approvals
          id={id}
          active={!actionsDisabled && data.project.status === "active"}
          readOnly={actionsDisabled || !!data.project.read_only}
          poll={pollProject && !data.project.read_only}
          hasApprovals={data.project.capabilities.includes("approvals")}
          hasOperatorQuestions={data.project.capabilities.includes("operator_questions")}
          hasLogin={hasLogin}
        />
      </div>
    );
  return (
    <div className={workspaceClass}>
      {shellHeader}
      {hitlDrawerNode}
      <FrozenInputModal projectId={id} runId={frozenRun} onClose={() => setFrozenRun(undefined)} />
      {products.active && products.header}
      <Workbench
        key={products.active ? "products" : "investigation"}
        defaultInspectorWidth={products.active ? 400 : 640}
        canvasLabel={products.active ? (view === "topology" ? "拓扑" : "列表") : "调查图"}
        paneRef={paneRef}
        storageKey={products.active ? "products-inspector-width" : "solve-inspector-width"}
        canvas={products.active ? products.canvas : (
          <InvestigationCanvas
            data={data}
            visible={visible}
            selected={selected}
            select={select}
            toggleFromGraph={toggleFromGraph}
            scope={scope}
            setScope={setScope}
            setSubgoalsExpanded={setSubgoalsExpanded}
            showTrace={showTrace}
            setShowTrace={setShowTrace}
            direction={direction}
            setDirection={setDirection}
            graphApi={graphApi}
            actionsDisabled={actionsDisabled}
          />
        )}
      >
        <Inspector
          active={products.active ? undefined : tab}
          onTab={products.active ? undefined : setTab}
          tabs={
            products.active
              ? undefined
              : [
                  { key: "inspect", label: "节点" },
                  { key: "log", label: "轨迹" },
                  {
                    key: "hints",
                    label: (
                      <>
                        Hint
                        <span className="tab-count">{data.hints?.length || 0}</span>
                      </>
                    ),
                  },
                ]
          }
        >
          {(products.active || tab === "inspect") && (products.active ? products.inspect : (
            <InvestigationInspect
              data={data}
              runs={runs}
              runQuery={runQuery}
              graph={graph}
              visible={visible}
              selected={selected}
              select={select}
              scope={scope}
              setScope={setScope}
              collapsedSubgoals={collapsedSubgoals}
              setExpandedSubgoals={setExpandedSubgoals}
              progressById={progressById}
              projection={projection}
              hasProducts={hasProducts}
              pollProject={pollProject}
              actionsDisabled={actionsDisabled}
              refresh={refresh}
              showCompletionRun={showCompletionRun}
              openInput={setFrozenRun}
              stepFacts={
                scope === "work"
                  ? { open: openFactSteps, toggle: toggleStepFacts }
                  : undefined
              }
            />
          ))}
          {!products.active && tab === "hints" && (
            <HintsTab data={data} actionsDisabled={actionsDisabled} />
          )}
          {!products.active && tab === "log" && (
            <RunLogTab
              data={data}
              runs={runs}
              runError={runQuery.error}
              graph={graph}
              focusedRun={focusedRun}
              setFocusedRun={setFocusedRun}
              setScope={setScope}
              select={select}
              productsActive={products.active}
              graphApi={graphApi}
              openInput={setFrozenRun}
            />
          )}
        </Inspector>
      </Workbench>
    </div>
  );
}

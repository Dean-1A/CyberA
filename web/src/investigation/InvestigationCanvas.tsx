import type { Dispatch, MutableRefObject, SetStateAction } from "react";
import { Button, Tooltip } from "antd";
import {
  AimOutlined,
  ArrowsAltOutlined,
  NodeIndexOutlined,
  ShrinkOutlined,
} from "@ant-design/icons";
import Graph, { type GraphApi } from "../graph/Graph";
import LayoutDirectionToggle from "../graph/LayoutDirectionToggle";
import { api, projectPath } from "../lib/api";
import type { Detail, GraphData, Selection } from "../lib/types";
import { DownloadButton } from "../shared/components";
import { ActionForm } from "../shared/Actions";

/** The investigation graph with its scope, fold, trace and layout toolbar. */
export default function InvestigationCanvas({
  data,
  visible,
  selected,
  select,
  toggleFromGraph,
  scope,
  setScope,
  setSubgoalsExpanded,
  showTrace,
  setShowTrace,
  direction,
  setDirection,
  graphApi,
  actionsDisabled,
}: {
  data: Detail;
  visible: GraphData;
  selected: Selection | undefined;
  select: (v?: Selection) => void;
  toggleFromGraph: (nodeId: string) => void;
  scope: "work" | "all";
  setScope: (scope: "work" | "all") => void;
  setSubgoalsExpanded: (ids: string[], expanded: boolean) => void;
  showTrace: boolean;
  setShowTrace: Dispatch<SetStateAction<boolean>>;
  direction: "RIGHT" | "DOWN";
  setDirection: (direction: "RIGHT" | "DOWN") => void;
  graphApi: MutableRefObject<GraphApi | undefined>;
  actionsDisabled: boolean;
}) {
  const id = data.project.id;
  const path = (s: string) => projectPath(id, s);
  return (
    <div className="canvas-pane cyber-canvas">
      <div className="graph-toolbar-row">
        <div className="graph-toolbar">
          <div
            className="scope-chips"
            role="group"
            aria-label="Graph scope"
          >
            <button
              className={scope === "work" ? "is-active" : ""}
              onClick={() => setScope("work")}
            >
              主线
            </button>
            <button
              className={scope === "all" ? "is-active" : ""}
              onClick={() => setScope("all")}
            >
              全部
            </button>
          </div>
          {scope === "work" && !!data.subgoals?.length && (
            <>
              <Tooltip title="展开全部子目标">
                <Button
                  className="toolbar-button"
                  aria-label="展开全部子目标"
                  icon={<ArrowsAltOutlined />}
                  onClick={() =>
                    setSubgoalsExpanded(
                      data.subgoals!.map((sg) => sg.id),
                      true,
                    )
                  }
                />
              </Tooltip>
              <Tooltip title="折叠全部子目标">
                <Button
                  className="toolbar-button"
                  aria-label="折叠全部子目标"
                  icon={<ShrinkOutlined />}
                  onClick={() =>
                    setSubgoalsExpanded(
                      data.subgoals!.map((sg) => sg.id),
                      false,
                    )
                  }
                />
              </Tooltip>
            </>
          )}
          <Tooltip title={showTrace ? "隐藏运行轨迹" : "显示运行轨迹"}>
            <Button
              className={`toolbar-button${showTrace ? " is-active" : ""}`}
              aria-label={showTrace ? "隐藏运行轨迹" : "显示运行轨迹"}
              aria-pressed={showTrace}
              icon={<NodeIndexOutlined />}
              onClick={() => setShowTrace((shown) => !shown)}
            />
          </Tooltip>
          <Tooltip title="适配图形">
            <Button
              className="toolbar-button"
              aria-label="适配图形"
              icon={<AimOutlined />}
              onClick={() => graphApi.current?.fit()}
            />
          </Tooltip>
          <LayoutDirectionToggle
            direction={direction}
            onChange={setDirection}
          />
        </div>
        <div className="graph-action-toolbar">
          <ActionForm
            label="目标"
            disabled={actionsDisabled}
            buttonClassName="frosted-brand"
            title="添加目标"
            path={path("goals")}
            fields={[
              {
                name: "description",
                label: "目标",
                required: true,
                multiline: true,
              },
              { name: "seed", label: "已有 Fact ID（逗号分隔）" },
            ]}
            body={(v) => ({
              description: v.description,
              seed_facts: String(v.seed || "")
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean),
            })}
          />
          <ActionForm
            label="提示"
            disabled={actionsDisabled}
            buttonClassName="frosted-brand"
            title="添加提示"
            path={path("hints")}
            fields={[
              {
                name: "content",
                label: "提示内容",
                multiline: true,
                required: true,
              },
            ]}
            body={(value) => ({ ...value, creator: "user" })}
          />
          <DownloadButton
            buttonClassName="frosted-brand"
            filename={`${id}.yaml`}
            load={() => api<string>(path("export"))}
          >
            导出
          </DownloadButton>
        </div>
      </div>
      <Graph
        data={visible}
        selected={selected}
        onSelect={select}
        onToggle={toggleFromGraph}
        variant="cyber"
        direction={direction}
        onReady={(api) => (graphApi.current = api)}
      />
    </div>
  );
}

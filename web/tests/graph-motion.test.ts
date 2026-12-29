import { afterEach, describe, expect, it, vi } from "vitest";
import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import ELK, { type ElkNode } from "elkjs/lib/elk.bundled.js";
import { createGraphMotion } from "../src/graph/graph-motion";

const node = (id: string, extra = {}): ElementDefinition => ({
  data: { id, ...extra },
});
const edge = (target: string): ElementDefinition => ({
  data: { id: "edge", source: "origin", target, intentId: "i1" },
});
const initial = [node("origin"), node("intent:i1"), edge("intent:i1")];
const concluded = [node("origin"), node("fact"), edge("fact")];
const graphs: Core[] = [];
function setup() {
  const cy = cytoscape({ headless: true, styleEnabled: true });
  graphs.push(cy);
  const pending: {
    input: ElkNode;
    resolve: (result: ElkNode) => void;
    reject: (error: Error) => void;
  }[] = [];
  const layout = vi.fn(
    (input: ElkNode) =>
      new Promise<ElkNode>((resolve, reject) => {
        pending.push({ input, resolve, reject });
      }),
  );
  const onError = vi.fn();
  const motion = createGraphMotion(cy, layout, () => true, onError);
  const update = (elements = initial, direction: "RIGHT" | "DOWN" = "RIGHT") =>
    motion.update(elements, direction, "cyber");
  const finish = async (index = pending.length - 1, offset = 0) => {
    const { input, resolve } = pending[index];
    resolve({
      ...input,
      children: input.children!.map((child, i) => ({
        ...child,
        x: offset + i * 200,
        y: 100,
      })),
    });
    await Promise.resolve();
  };
  return { cy, pending, layout, motion, onError, update, finish };
}
afterEach(() => {
  graphs.splice(0).forEach((cy) => cy.destroy());
  vi.useRealTimers();
});

describe("增量图过渡", () => {
  it("lays out compound branches with cross-branch facts and survives folding", async () => {
    const cy = cytoscape({ headless: true, styleEnabled: true });
    graphs.push(cy);
    const elk = new ELK();
    const onError = vi.fn();
    let pending: Promise<ElkNode>;
    const motion = createGraphMotion(
      cy,
      (input) => {
        expect(
          input.edges?.some((edge) => ["scope", "evidence"].includes(edge.id)),
        ).toBe(false);
        pending = elk.layout(input);
        return pending;
      },
      () => true,
      onError,
    );
    motion.update(
      [
        node("fact", { parent: "sg1" }),
        node("sg1"),
        node("sg2"),
        node("a", { parent: "sg1" }),
        node("b", { parent: "sg2" }),
        { data: { id: "af", source: "a", target: "fact" } },
        { data: { id: "fb", source: "fact", target: "b" } },
        { data: { id: "scope", source: "sg1", target: "a", kind: "scope" } },
        {
          data: {
            id: "evidence",
            source: "fact",
            target: "sg1",
            kind: "evidence",
            subgoalId: "sg1",
          },
        },
      ],
      "RIGHT",
      "cyber",
    );
    await pending!;
    await Promise.resolve();
    expect(onError.mock.calls.filter(([message]) => message)).toEqual([]);
    expect(cy.getElementById("a").parent()[0].id()).toBe("sg1");
    expect(cy.getElementById("a").position()).not.toEqual(
      cy.getElementById("fact").position(),
    );
    const source = cy.getElementById("a");
    const target = cy.getElementById("fact");
    const gap =
      target.position("x") -
      target.outerWidth() / 2 -
      source.position("x") -
      source.outerWidth() / 2;
    expect(gap).toBeGreaterThanOrEqual(140);
    expect(Number(cy.getElementById("sg1").style("opacity"))).toBe(1);
    motion.update([node("sg1"), node("fact")], "RIGHT", "cyber");
    await pending!;
    await Promise.resolve();
    expect(cy.getElementById("fact").parent().length).toBe(0);
    expect(cy.getElementById("sg1").isParent()).toBe(false);
    motion.dispose();
  });
  it("布局完成前隐藏新增节点，fact 继承消失的 intent 位置", async () => {
    const { cy, update, finish } = setup();
    update();
    expect(Number(cy.getElementById("origin").style("opacity"))).toBe(0);
    await finish();
    const position = { ...cy.getElementById("intent:i1").position() };
    update(concluded);
    expect(cy.getElementById("intent:i1").length).toBe(0);
    expect(cy.getElementById("fact").position()).toEqual(position);
    expect(Number(cy.getElementById("fact").style("opacity"))).toBe(0);
    expect(cy.getElementById("edge").target().id()).toBe("fact");
    await finish();
    expect(Number(cy.getElementById("fact").style("opacity"))).toBe(1);
  });

  it("新增分支从父节点附近出发，既有元素与选中态不重建", async () => {
    const { cy, update, finish } = setup();
    update([node("origin")]);
    await finish();
    const origin = cy.getElementById("origin").addClass("focused")[0];
    const before = { ...origin.position() };
    update(concluded);
    expect(cy.getElementById("origin")[0]).toBe(origin);
    expect(origin.hasClass("focused")).toBe(true);
    expect(cy.getElementById("fact").position()).toEqual({
      x: before.x + 36,
      y: before.y,
    });
  });

  it("轮询和状态更新不重复布局、不丢弃正在计算的布局", async () => {
    const { cy, update, finish, layout } = setup();
    update();
    update([
      node("intent:i1", { status: "running" }),
      node("origin"),
      edge("intent:i1"),
    ]);
    expect(layout).toHaveBeenCalledTimes(1);
    await finish();
    expect(Number(cy.getElementById("intent:i1").style("opacity"))).toBe(1);
    update();
    expect(cy.getElementById("intent:i1").data("status")).toBeUndefined();
    expect(layout).toHaveBeenCalledTimes(1);
  });

  it("快速连续更新只接受最新布局，保持用户平移和缩放", async () => {
    const { cy, update, finish } = setup();
    update();
    await finish();
    cy.zoom(0.8);
    cy.pan({ x: 77, y: 123 });
    update(concluded);
    update([...concluded, node("next")]);
    await finish(2, 800);
    const position = { ...cy.getElementById("fact").position() };
    await finish(1);
    expect(cy.getElementById("fact").position()).toEqual(position);
    expect(cy.zoom()).toBe(0.8);
    expect(cy.pan()).toEqual({ x: 77, y: 123 });
  });

  it("手动拖动的位置在轮询、异步布局返回和新增节点后保持不变", async () => {
    const { cy, update, finish, layout } = setup();
    update();
    await finish();
    const origin = cy.getElementById("origin");
    origin.position({ x: 420, y: 360 }).emit("dragfree");
    update();
    expect(layout).toHaveBeenCalledTimes(1);
    update(concluded);
    // User drags again while ELK is still computing.
    origin.position({ x: 480, y: 390 }).emit("dragfree");
    await finish();
    expect(origin.position()).toEqual({ x: 480, y: 390 });
    update([...concluded, node("next")]);
    await finish();
    expect(origin.position()).toEqual({ x: 480, y: 390 });
  });

  it("已有边切换端点、尺寸与方向变化都触发新布局", async () => {
    const { cy, update, finish, layout } = setup();
    const nodes = [node("origin"), node("a"), node("b")];
    update([...nodes, edge("a")]);
    await finish();
    update([...nodes, edge("b")]);
    expect(cy.getElementById("edge").target().id()).toBe("b");
    cy.getElementById("a").style("width", 200);
    update([...nodes, edge("b")]);
    update([...nodes, edge("b")], "DOWN");
    expect(layout).toHaveBeenCalledTimes(4);
  });

  it("布局失败恢复可见性并允许重试，销毁后忽略异步回调", async () => {
    const { cy, pending, update, finish, motion, onError, layout } = setup();
    update();
    pending[0].reject(new Error("failed"));
    await Promise.resolve();
    await Promise.resolve();
    expect(onError).toHaveBeenLastCalledWith("图布局失败：failed");
    expect(Number(cy.getElementById("origin").style("opacity"))).toBe(1);
    update();
    expect(layout).toHaveBeenCalledTimes(2);
    motion.dispose();
    cy.destroy();
    await finish();
    expect(onError).toHaveBeenLastCalledWith("");
  });
});

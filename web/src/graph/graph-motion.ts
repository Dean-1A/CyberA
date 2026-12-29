import type { Core, ElementDefinition, Position, EventObject } from "cytoscape";
import type { ElkNode } from "elkjs/lib/elk-api.js";

type Layout = (input: ElkNode) => Promise<ElkNode>;

export function fitGraph(cy: Core, reducedMotion: boolean) {
  if (!cy.nodes().length) return;
  cy.stop(true, false);
  if (reducedMotion) cy.fit(undefined, 50);
  else
    cy.animate(
      { fit: { eles: cy.elements(), padding: 50 } },
      { duration: 350, easing: "ease-in-out-cubic" },
    );
}

// Keep graph identity and current positions while ELK computes the next frame.
// Polling metadata must not cancel an in-flight layout or restart its animation.
export function createGraphMotion(
  cy: Core,
  layout: Layout,
  reducedMotion: () => boolean,
  onError: (message: string) => void,
) {
  let signature = "";
  let revision = 0;
  let disposed = false;
  let positioned = false;
  const fresh = new Set<string>();
  const manualPositions = new Map<string, Position>();
  const onGrab = (event: EventObject) => {
    const node = event.target;
    node.stop(true, false);
    if (fresh.delete(node.id())) node.removeStyle("opacity");
  };
  const onDragFree = (event: EventObject) => {
    manualPositions.set(event.target.id(), { ...event.target.position() });
  };
  cy.on("grab", "node", onGrab);
  cy.on("dragfree", "node", onDragFree);

  function reveal() {
    cy.batch(() => {
      for (const id of fresh) cy.getElementById(id).removeStyle("opacity");
      fresh.clear();
    });
  }

  return {
    update(
      elements: ElementDefinition[],
      direction: "RIGHT" | "DOWN",
      variant: "default" | "cyber",
    ) {
      const previous = new Map<string, Position>();
      cy.nodes().forEach((node) => {
        previous.set(node.id(), { ...node.position() });
      });
      const wanted = new Set(elements.map((element) => element.data.id!));
      const nodes = elements.filter((element) => !element.data.source);
      const edges = elements.filter((element) => element.data.source);
      cy.batch(() => {
        cy.nodes().forEach((node) => {
          if (
            wanted.has(node.id()) &&
            node.parent().length &&
            !wanted.has(node.parent()[0].id())
          )
            node.move({ parent: null });
        });
        cy.elements().forEach((element) => {
          if (!wanted.has(element.id())) {
            fresh.delete(element.id());
            manualPositions.delete(element.id());
            element.stop(true, false).remove();
          }
        });
        // Add containers before their children (Fact nodes precede SubGoals in data).
        for (const definition of [...elements].sort(
          (a, b) =>
            (a.data.source ? 2 : Number(!!a.data.parent)) -
            (b.data.source ? 2 : Number(!!b.data.parent)),
        )) {
          const { data } = definition;
          const existing = cy.getElementById(data.id!);
          if (existing.length) {
            // Cytoscape data() cannot change edge endpoints. Intent edges keep
            // their id when a placeholder becomes a fact, so move them explicitly.
            if (
              existing.isEdge() &&
              (existing.data("source") !== data.source ||
                existing.data("target") !== data.target)
            )
              existing.move({ source: data.source, target: data.target });
            if (existing.isNode() && existing.data("parent") !== data.parent)
              existing.move({ parent: data.parent || null });
            for (const key of Object.keys(existing.data()))
              if (!(key in data)) existing.removeData(key);
            existing.data(data);
            continue;
          }
          let position: Position | undefined;
          if (!data.source) {
            const incoming = edges.filter(
              (edge) => edge.data.target === data.id,
            );
            // Match the old intent placeholder before it is removed from the graph.
            const placeholder = incoming
              .map((edge) => previous.get(`intent:${edge.data.intentId}`))
              .find(Boolean);
            const anchors = incoming
              .map((edge) => previous.get(edge.data.source))
              .filter((point): point is Position => !!point);
            position = placeholder;
            if (!position && anchors.length) {
              position = {
                x:
                  anchors.reduce((sum, point) => sum + point.x, 0) /
                  anchors.length,
                y:
                  anchors.reduce((sum, point) => sum + point.y, 0) /
                  anchors.length,
              };
              position[direction === "DOWN" ? "y" : "x"] += 36;
            }
          }
          // Cytoscape keeps the supplied position object and mutates it. Each
          // member needs its own copy even when they share the same start anchor.
          cy.add({
            ...definition,
            data: { ...data },
            position: position ? { ...position } : undefined,
          }).style("opacity", 0);
          fresh.add(data.id!);
        }
      });
      const containers = new Set(
        nodes.map(({ data }) => data.parent).filter(Boolean),
      );
      // ELK spacing is graph-local: compound SubGoals need the same options
      // as the root, otherwise their Step → Fact gap falls back to 20px.
      const layoutOptions = {
        "elk.algorithm": "layered",
        "elk.hierarchyHandling": "INCLUDE_CHILDREN",
        "elk.direction": direction,
        "elk.spacing.nodeNode": variant === "cyber" ? "55" : "45",
        "elk.layered.spacing.nodeNodeBetweenLayers":
          direction === "DOWN" ? "70" : variant === "cyber" ? "150" : "80",
      };
      const layoutNodes = new Map<string, ElkNode>(
        nodes.map(({ data }) => {
          const node = cy.getElementById(data.id!);
          return [
            node.id(),
            containers.has(node.id())
              ? {
                  id: node.id(),
                  children: [],
                  layoutOptions: {
                    ...layoutOptions,
                    "elk.padding": "[top=60,left=28,bottom=28,right=28]",
                  },
                }
              : {
                  id: node.id(),
                  width:
                    node.width() + Number.parseFloat(node.style("padding")) * 2,
                  height:
                    node.height() +
                    Number.parseFloat(node.style("padding")) * 2,
                },
          ];
        }),
      );
      const roots: ElkNode[] = [];
      for (const { data } of [...nodes].sort((a, b) =>
        a.data.id!.localeCompare(b.data.id!),
      )) {
        const node = layoutNodes.get(data.id!)!;
        const parent = layoutNodes.get(data.parent);
        if (parent) parent.children!.push(node);
        else roots.push(node);
      }
      const input: ElkNode = {
        id: "root",
        layoutOptions,
        children: roots,
        // Ownership is already encoded by containers. Decorative parent-to-child
        // arrows must not become dependency constraints (or introduce cycles).
        edges: edges
          .filter(
            ({ data }) =>
              data.kind !== "scope" &&
              !(data.kind === "evidence" && data.subgoalId),
          )
          .map(({ data }) => ({
            id: data.id!,
            sources: [data.source],
            targets: [data.target],
          }))
          .sort((a, b) => a.id.localeCompare(b.id)),
      };
      // Only topology, measured dimensions and direction affect layout.
      const nextSignature = JSON.stringify(input);
      if (signature === nextSignature) return;
      signature = nextSignature;
      const currentRevision = ++revision;
      onError("");
      if (!nodes.length) {
        positioned = false;
        return;
      }
      void layout(input)
        .then((result) => {
          if (disposed || cy.destroyed() || currentRevision !== revision)
            return;
          const initial = !positioned;
          const animate = !reducedMotion();
          cy.batch(() => {
            const positionedNodes: ElkNode[] = [];
            const collect = (children: ElkNode[], x = 0, y = 0) => {
              for (const child of children) {
                const absolute = {
                  ...child,
                  x: x + (child.x || 0),
                  y: y + (child.y || 0),
                };
                if (child.children?.length)
                  collect(child.children, absolute.x, absolute.y);
                else positionedNodes.push(absolute);
              }
            };
            collect(result.children || []);
            for (const node of positionedNodes) {
              const element = cy.getElementById(node.id);
              // A refresh must never fight an active drag or undo a manual placement.
              if (element.grabbed()) continue;
              const target = manualPositions.get(node.id) || {
                x: (node.x || 0) + (node.width || 0) / 2,
                y: (node.y || 0) + (node.height || 0) / 2,
              };
              const entering = fresh.has(node.id);
              if (
                !entering &&
                element.position("x") === target.x &&
                element.position("y") === target.y
              )
                continue;
              element.stop(true, false);
              // Disconnected additions have no meaningful source: fade at target.
              const anchored = edges.some(
                (edge) =>
                  edge.data.target === node.id &&
                  (previous.has(edge.data.source) ||
                    previous.has(`intent:${edge.data.intentId}`)),
              );
              if (initial || !animate || (fresh.has(node.id) && !anchored))
                element.position(target);
              if (animate) {
                element.animate(
                  {
                    position: target,
                    ...(entering ? { style: { opacity: 1 } } : {}),
                  },
                  {
                    duration: entering ? 500 : 350,
                    easing: "ease-in-out-cubic",
                    queue: false,
                    complete: () => {
                      if (!disposed && element.inside() && entering) {
                        fresh.delete(node.id);
                        element.removeStyle("opacity");
                      }
                    },
                  },
                );
              }
            }
            for (const id of fresh) {
              const element = cy.getElementById(id);
              if (element.isParent()) {
                element.removeStyle("opacity");
                fresh.delete(id);
                continue;
              }
              if (!element.isEdge() || !animate) continue;
              const opacity = Number(element.style("opacity"));
              element.stop(true, false).removeStyle("opacity");
              const targetOpacity = Number(element.style("opacity"));
              element.style("opacity", opacity).animate(
                { style: { opacity: targetOpacity } },
                {
                  duration: 500,
                  easing: "ease-in-out-cubic",
                  queue: false,
                  complete: () => {
                    if (!disposed && element.inside()) {
                      fresh.delete(id);
                      element.removeStyle("opacity");
                    }
                  },
                },
              );
            }
            if (!animate) reveal();
          });
          if (initial) {
            cy.fit(undefined, 50);
            if (cy.zoom() > 1.1) {
              cy.zoom(1.1);
              cy.center();
            }
          }
          // Subsequent updates preserve the user's pan/zoom; Fit is explicit.
          positioned = true;
        })
        .catch((error: Error) => {
          if (disposed || cy.destroyed() || currentRevision !== revision)
            return;
          reveal();
          signature = ""; // A later refresh may retry a failed layout.
          onError(`图布局失败：${error.message}`);
        });
    },
    dispose() {
      disposed = true;
      revision++;
      cy.off("grab", "node", onGrab);
      cy.off("dragfree", "node", onDragFree);
      cy.elements().stop(true, false);
      cy.stop(true, false);
    },
  };
}

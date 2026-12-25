import { memo, useCallback, useEffect, useMemo, useRef, type CSSProperties } from "react";
import {
  Background, Controls, Handle, Position as HandleSide, ReactFlow, type Edge, type Node, type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import { vendorLabel } from "../../../ui-kit/presenters";
import { MONO, m3 } from "../../../theme/m3Theme";
import {
  DEVICE_TYPE_WORD, edgeInNeighbourhood, edgeOnPath, neighbourhood, type DeviceType, type Drawing, type MapModel,
  type PathOverlay, type Position,
} from "./mapModel";

export type NodeState = "normal" | "faded" | "match" | "selected" | "neighbour" | "path" | "blocked";
type Shape = DeviceType | "network" | "exit";

const SIZE: Readonly<Record<"unit" | "network" | "exit", { width: number; height: number }>> = {
  unit: { width: 176, height: 64 },
  network: { width: 40, height: 40 },
  exit: { width: 176, height: 56 },
};

/** The outline of each kind: the shape says what it is, the words in it say so too. */
export function ShapeOutline({ shape, stroke, strokeWidth, fill }: {
  readonly shape: Shape; readonly stroke: string; readonly strokeWidth: number; readonly fill: string;
}) {
  const common = { stroke, strokeWidth, fill, vectorEffect: "non-scaling-stroke" as const };
  return (
    <svg aria-hidden="true" data-shape={shape} viewBox="0 0 100 100" preserveAspectRatio="none" width="100%" height="100%"
      style={{ position: "absolute", inset: 0, overflow: "visible" }}>
      {shape === "firewall" && <rect x="0" y="0" width="100" height="100" {...common} />}
      {shape === "switch" && <polygon points="9,0 91,0 100,50 91,100 9,100 0,50" {...common} />}
      {shape === "aci" && <rect x="0" y="0" width="100" height="100" rx="24" ry="50" {...common} />}
      {shape === "load_balancer" && <polygon points="14,0 86,0 100,100 0,100" {...common} />}
      {shape === "other" && <rect x="0" y="0" width="100" height="100" strokeDasharray="6 4" {...common} />}
      {shape === "exit" && <rect x="0" y="0" width="100" height="100" rx="24" ry="50" strokeDasharray="6 4" {...common} />}
      {shape === "network" && <circle cx="50" cy="50" r="30" {...common} />}
    </svg>
  );
}

export interface MapNodeData extends Record<string, unknown> {
  readonly shape: Shape;
  readonly title: string;
  readonly detail: string;
  readonly state: NodeState;
  readonly note: string | null;
}

function stateStyle(state: NodeState, shape: Shape): { stroke: string; strokeWidth: number; fill: string } {
  const fill = shape === "exit" ? m3.scHigh : m3.scLowest;
  if (state === "blocked") return { stroke: m3.error, strokeWidth: 3, fill: m3.errorContainer };
  if (state === "path" || state === "selected") return { stroke: m3.primary, strokeWidth: 3, fill: m3.primaryContainer };
  if (state === "match") return { stroke: m3.primary, strokeWidth: 3, fill };
  return { stroke: m3.outline, strokeWidth: 1.25, fill };
}

const centreHandle: CSSProperties = { left: "50%", top: "50%", opacity: 0, width: 1, height: 1, minWidth: 0, minHeight: 0, border: 0 };
const line: CSSProperties = { whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", maxWidth: "100%" };

/** Plain elements, no theme lookups: several hundred of these are drawn at once. */
const MapNodeView = memo(function MapNodeView({ id, data }: NodeProps<Node<MapNodeData>>) {
  const size = data.shape === "network" ? SIZE.network : data.shape === "exit" ? SIZE.exit : SIZE.unit;
  const look = stateStyle(data.state, data.shape);
  return (
    <div data-testid={`map-node-${id}`} data-state={data.state} title={`${data.title} — ${data.detail}`}
      style={{ ...size, position: "relative", opacity: data.state === "faded" ? 0.25 : 1, color: m3.onSurface, cursor: "pointer" }}>
      <ShapeOutline shape={data.shape} {...look} />
      <Handle type="target" position={HandleSide.Top} style={centreHandle} isConnectable={false} />
      <Handle type="source" position={HandleSide.Top} style={centreHandle} isConnectable={false} />
      {data.shape === "network" ? (
        <div style={{ position: "absolute", top: 34, left: -60, width: 160, textAlign: "center", fontFamily: MONO, fontSize: 10, color: m3.onSurfaceVar, ...line }}>
          {data.title}
        </div>
      ) : (
        <div style={{ position: "relative", height: "100%", display: "flex", flexDirection: "column", justifyContent: "center", alignItems: "center", padding: "0 18px", textAlign: "center" }}>
          <div style={{ fontSize: 12, fontWeight: 700, fontFamily: data.shape === "exit" ? MONO : undefined, ...line }}>{data.title}</div>
          <div style={{ fontSize: 10.5, color: m3.onSurfaceVar, ...line }}>{data.detail}</div>
          {data.note && <div style={{ fontSize: 10.5, fontWeight: 700, ...line }}>{data.note}</div>}
        </div>
      )}
    </div>
  );
});

const NODE_TYPES = { map: MapNodeView };

export interface MapCanvasProps {
  readonly model: MapModel;
  readonly drawing: Drawing;
  readonly positions: ReadonlyMap<string, Position>;
  readonly visible: ReadonlySet<string>;
  readonly selected: string | null;
  readonly matches: readonly string[];
  readonly overlay: PathOverlay | null;
  readonly onSelect: (id: string | null) => void;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** What one drawn node says; the state is what the path, the choice or the search makes of it, in that order. */
export function mapNodes({ model, drawing, positions, visible, selected, matches, overlay }: Omit<MapCanvasProps, "onSelect">): Node<MapNodeData>[] {
  const lit = overlay ? overlay.lit : selected ? neighbourhood(model, selected) : null;
  const matched = new Set(matches);
  const exitById = new Map(model.exits.map((e) => [e.id, e]));
  return drawing.nodes.filter((n) => visible.has(n.id)).map((drawn) => {
    let state: NodeState = "normal";
    if (overlay) {
      state = overlay.blocked.has(drawn.id) ? "blocked" : overlay.lit.has(drawn.id) ? "path" : "faded";
      if (selected === drawn.id && state === "faded") state = "selected";
    } else if (selected === drawn.id) state = "selected";
    else if (lit) state = lit.has(drawn.id) ? "neighbour" : "faded";
    else if (matched.has(drawn.id)) state = "match";
    let data: MapNodeData;
    if (drawn.kind === "unit") {
      const unit = model.unitById.get(drawn.id)!;
      const order = overlay?.order.get(unit.id);
      const notes = [
        order ? `${order.length === 1 ? "Hop" : "Hops"} ${order.join(", ")}` : null,
        overlay?.blocked.has(unit.id) ? "BLOCKED" : null,
        overlay?.leavesAfter === unit.id ? "Leaves the known network" : null,
      ].filter(Boolean).join(" · ");
      const own = unit.aloneCount ? ` · ${plural(unit.aloneCount, "own network")}` : "";
      data = { shape: unit.type, title: unit.name, detail: `${DEVICE_TYPE_WORD[unit.type]} · ${vendorLabel(unit.vendor)}`,
        note: notes || (own ? own.slice(3) : null), state };
    } else if (drawn.kind === "exit") {
      const exit = exitById.get(drawn.id)!;
      data = { shape: "exit", title: exit.address, detail: `Unread device · ${plural(exit.route_count, "route")}`,
        note: overlay?.leavesTo === drawn.id ? "Path leaves here" : exit.vsx_link ? "VSX link" : null, state };
    } else {
      const network = model.networks.get(drawn.id.replace(/^net:/, ""));
      data = { shape: "network", title: network?.network ?? "network UNKNOWN", detail: plural(network?.node_ids.length ?? 0, "unit"),
        note: null, state };
    }
    const size = SIZE[drawn.kind];
    // Centred on its cell, so that small network points sit in line with the units.
    const at = positions.get(drawn.id) ?? { x: 0, y: 0 };
    return {
      id: drawn.id, type: "map", data,
      position: { x: at.x + (SIZE.unit.width - size.width) / 2, y: at.y + (SIZE.unit.height - size.height) / 2 },
      initialWidth: size.width, initialHeight: size.height,
    };
  });
}

export function mapEdges({ model, drawing, visible, selected, overlay }: Omit<MapCanvasProps, "onSelect" | "matches" | "positions">): Edge[] {
  const lit = selected && !overlay ? neighbourhood(model, selected) : null;
  return drawing.edges.filter((e) => visible.has(e.a) && visible.has(e.b)).map((edge) => {
    const on = overlay ? edgeOnPath(edge, overlay) : lit ? edgeInNeighbourhood(edge, selected!, lit) : false;
    const faded = (overlay || lit) && !on;
    const names = edge.segmentIds.map((s) => model.networks.get(s)?.network ?? "network UNKNOWN");
    return {
      id: edge.id, source: edge.a, target: edge.b, type: "straight",
      // A label only where the reader is looking: hundreds of labels are unreadable.
      label: on && edge.kind === "pair" ? (names.length > 1 ? `${names.length} networks` : names[0]) : undefined,
      data: { kind: edge.kind, lit: on },
      style: {
        stroke: on ? m3.primary : m3.outline, strokeWidth: on ? 3 : 1.25, opacity: faded ? 0.15 : 1,
        ...(edge.kind === "exit" ? { strokeDasharray: "6 4" } : {}),
      },
    };
  });
}

/** The node brought to the middle: the first of a traced path, else the choice, else the first search match. */
export function focusOf({ selected, matches, overlay }: Pick<MapCanvasProps, "selected" | "matches" | "overlay">): string | null {
  return selected ?? matches[0] ?? overlay?.steps.find((s) => s.onMap)?.nodeId ?? null;
}

export function MapCanvas(props: MapCanvasProps) {
  const { model, drawing, positions, visible, selected, matches, overlay, onSelect } = props;
  const nodes = useMemo(() => mapNodes({ model, drawing, positions, visible, selected, matches, overlay }),
    [model, drawing, positions, visible, selected, matches, overlay]);
  const edges = useMemo(() => mapEdges({ model, drawing, visible, selected, overlay }),
    [model, drawing, visible, selected, overlay]);
  const flow = useRef<ReactFlowInstance<Node<MapNodeData>> | null>(null);
  const focus = focusOf({ selected, matches, overlay });
  const centre = useCallback(() => {
    const at = focus ? positions.get(focus) : undefined;
    if (at) void flow.current?.setCenter(at.x + SIZE.unit.width / 2, at.y + SIZE.unit.height / 2, { zoom: 1, duration: 200 });
  }, [focus, positions]);
  useEffect(() => { centre(); }, [centre]);
  return (
    <div data-testid="network-map-canvas" data-centred={focus ?? ""} role="region"
      aria-label="Network map drawing. The List view holds the same data for the keyboard."
      style={{ height: "70vh", minHeight: 460, minWidth: 0, border: `1px solid ${m3.outlineVar}`, borderRadius: 12, background: m3.scLow }}>
      <ReactFlow<Node<MapNodeData>>
        nodes={nodes} edges={edges} nodeTypes={NODE_TYPES} minZoom={0.05} maxZoom={2} fitView
        nodesDraggable={false} nodesConnectable={false} nodesFocusable={false} edgesFocusable={false}
        onInit={(instance) => { flow.current = instance; }}
        onNodeClick={(_event, node) => onSelect(node.id)}
        onPaneClick={() => onSelect(null)}
      >
        <Background gap={24} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}

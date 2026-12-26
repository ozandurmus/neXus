import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import {
  Background, Controls, Handle, Panel, Position as HandleSide, ReactFlow, useStore, type Edge, type Node, type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import { vendorLabel } from "../../../ui-kit/presenters";
import { MONO, m3 } from "../../../theme/m3Theme";
import {
  LOW_ZOOM, UNIT_HEIGHT, UNIT_WIDTH, firstViewport, type CanvasShape, type Layout, type Position,
} from "./mapLayout";
import {
  DEVICE_TYPE_WORD, OPENED_EXITS, SAME_ADDRESS_WORDS, edgeInNeighbourhood, edgeOnPath, neighbourhood, type DeviceType, type Drawing,
  type MapModel, type PathOverlay,
} from "./mapModel";

export type NodeState = "normal" | "faded" | "match" | "selected" | "neighbour" | "path" | "blocked";
type Shape = DeviceType | "network" | "exit";

/** A point is larger the more routes leave by it. */
export type PointSize = 0 | 1 | 2;
const EXIT_SIZE: readonly CanvasShape[] = [{ width: 172, height: 56 }, { width: 188, height: 64 }, { width: 204, height: 76 }];
/** The words of a merged point need two more lines. */
const MERGED_EXTRA = 24;
/** How many of the points most routes leave by keep their name at low zoom. */
export const NAMED_POINTS = 8;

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
      {shape === "router" && <ellipse cx="50" cy="50" rx="50" ry="50" {...common} />}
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
  readonly size: CanvasShape;
  readonly pointSize: PointSize;
  /** One of the points most routes leave by: its name stays at low zoom. */
  readonly named: boolean;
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
  // null: text is readable. Otherwise no text at all, except a named point's, scaled to stay 11 px on screen.
  // Asked as "below", so that a zoom that is not a number (mid-animation on an unsized canvas) leaves the text drawn.
  const far = useStore((s) => (s.transform[2] < LOW_ZOOM ? (data.named ? s.transform[2] : 0) : null));
  const look = stateStyle(data.state, data.shape);
  const exit = data.shape === "exit";
  return (
    <div data-testid={`map-node-${id}`} data-state={data.state} data-size={exit ? data.pointSize : undefined}
      title={[data.title, data.detail, data.note].filter(Boolean).join(" — ")}
      style={{ ...data.size, position: "relative", opacity: data.state === "faded" ? 0.25 : 1, color: m3.onSurface, cursor: "pointer" }}>
      <ShapeOutline shape={data.shape} {...look} />
      <Handle type="target" position={HandleSide.Top} style={centreHandle} isConnectable={false} />
      <Handle type="source" position={HandleSide.Top} style={centreHandle} isConnectable={false} />
      {far !== null ? (far > 0 ? (
        <div style={{ position: "absolute", left: "50%", top: "50%", transform: "translate(-50%, -50%)", fontFamily: MONO, fontWeight: 700, fontSize: 11 / far, whiteSpace: "nowrap" }}>
          {data.title}
        </div>
      ) : null) : data.shape === "network" ? (
        <div style={{ position: "absolute", top: 34, left: -60, width: 160, textAlign: "center", fontFamily: MONO, fontSize: 12, color: m3.onSurfaceVar, ...line }}>
          {data.title}
        </div>
      ) : (
        <div style={{ position: "relative", height: "100%", display: "flex", flexDirection: "column", justifyContent: "center", alignItems: "center", padding: "0 10px", textAlign: "center", lineHeight: 1.25 }}>
          <div style={{ fontSize: exit && data.pointSize === 2 ? 15 : 13, fontWeight: 700, fontFamily: exit ? MONO : undefined, ...line }}>{data.title}</div>
          <div style={{ fontSize: 12, color: m3.onSurfaceVar, ...line }}>{data.detail}</div>
          {data.note && <div style={{ fontSize: 12, fontWeight: 700, ...(exit ? { maxWidth: "100%" } : line) }}>{data.note}</div>}
        </div>
      )}
    </div>
  );
});

const NODE_TYPES = { map: MapNodeView };

export interface MapCanvasProps {
  readonly model: MapModel;
  /** The start drawing with what the reader opened added to it. */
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
  const shown = drawing.nodes.filter((n) => visible.has(n.id));
  const points = shown.map((n) => model.pointById.get(n.id)).filter((p): p is NonNullable<typeof p> => !!p)
    .sort((a, b) => b.routeCount - a.routeCount || (a.id < b.id ? -1 : 1));
  // Over every point of the map, so that a filter or a choice does not resize what stays.
  const most = model.points.reduce((max, p) => Math.max(max, p.routeCount), 0);
  const named = new Set(points.slice(0, NAMED_POINTS).map((p) => p.id));
  return shown.map((drawn) => {
    let state: NodeState = "normal";
    if (overlay) {
      state = overlay.blocked.has(drawn.id) ? "blocked" : overlay.lit.has(drawn.id) ? "path" : "faded";
      if (selected === drawn.id && state === "faded") state = "selected";
    } else if (selected === drawn.id) state = "selected";
    else if (lit) state = lit.has(drawn.id) ? "neighbour" : "faded";
    else if (matched.has(drawn.id)) state = "match";
    let size: CanvasShape = { width: UNIT_WIDTH, height: UNIT_HEIGHT };
    let pointSize: PointSize = 0;
    let words: Pick<MapNodeData, "shape" | "title" | "detail" | "note">;
    if (drawn.kind === "unit") {
      const unit = model.unitById.get(drawn.id)!;
      const order = overlay?.order.get(unit.id);
      const notes = [
        order ? `${order.length === 1 ? "Hop" : "Hops"} ${order.join(", ")}` : null,
        overlay?.blocked.has(unit.id) ? "BLOCKED" : null,
        overlay?.leavesAfter === unit.id ? "Leaves the known network" : null,
      ].filter(Boolean).join(" · ");
      const hidden = drawing.hidden.get(unit.id)?.length ?? 0;
      const counts = [
        unit.aloneCount ? plural(unit.aloneCount, "own network") : null,
        hidden ? plural(hidden, "exit") : null,
        selected === unit.id && hidden > OPENED_EXITS ? `+${hidden - OPENED_EXITS} more in the panel` : null,
      ].filter(Boolean).join(" · ");
      words = { shape: unit.type, title: unit.name, detail: `${DEVICE_TYPE_WORD[unit.type]} · ${vendorLabel(unit.vendor)}`,
        note: notes || counts || null };
    } else if (drawn.kind === "exit") {
      const point = model.pointById.get(drawn.id)!;
      pointSize = point.routeCount >= most * 0.5 ? 2 : point.routeCount >= most * 0.15 ? 1 : 0;
      size = { width: EXIT_SIZE[pointSize].width, height: EXIT_SIZE[pointSize].height + (point.merged ? MERGED_EXTRA : 0) };
      const note = [
        overlay?.leavesTo === drawn.id ? "Path leaves here" : null,
        point.merged ? SAME_ADDRESS_WORDS : point.vsxLink ? "VSX link" : null,
      ].filter(Boolean).join(" · ");
      words = { shape: "exit", title: point.address,
        detail: `${plural(point.routeCount, "route")} · ${plural(point.firewallCount, "firewall")}`, note: note || null };
    } else {
      const network = model.networks.get(drawn.id.replace(/^net:/, ""));
      size = { width: 40, height: 40 };
      words = { shape: "network", title: network?.network ?? "network UNKNOWN", detail: plural(network?.node_ids.length ?? 0, "unit"),
        note: null };
    }
    const data: MapNodeData = { ...words, state, size, pointSize, named: named.has(drawn.id) };
    // Centred on its cell, so that small network points sit in line with the units.
    const at = positions.get(drawn.id) ?? { x: 0, y: 0 };
    return {
      id: drawn.id, type: "map", data,
      position: { x: at.x + (UNIT_WIDTH - size.width) / 2, y: at.y + (UNIT_HEIGHT - size.height) / 2 },
      initialWidth: size.width, initialHeight: size.height,
      zIndex: state === "selected" || state === "neighbour" || state === "path" ? 2 : data.named ? 1 : 0,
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
        ...(edge.kind === "exit" ? { strokeDasharray: edge.merged ? "2 5" : "6 4" } : {}),
      },
    };
  });
}

/**
 * The node brought to the middle: the choice, else the first search match, else the first of a traced path; only one that
 * is drawn (a match in the closed group is shown there).
 */
export function focusOf({ selected, matches, overlay }: Pick<MapCanvasProps, "selected" | "matches" | "overlay">,
  positions?: ReadonlyMap<string, Position>): string | null {
  return [selected, ...matches, ...(overlay?.steps.filter((s) => s.onMap).map((s) => s.nodeId) ?? [])]
    .find((id): id is string => !!id && (!positions || positions.has(id))) ?? null;
}

/** Edge labels cannot be read at low zoom either. */
function HideFarLabels() {
  const far = useStore((s) => s.transform[2] < LOW_ZOOM);
  return far ? <style>{"[data-testid=network-map-canvas] .react-flow__edge-textwrapper{display:none}"}</style> : null;
}

export function MapCanvas(props: MapCanvasProps & { readonly layout: Layout; readonly shape: CanvasShape }) {
  const { model, drawing, positions, visible, selected, matches, overlay, onSelect, layout, shape } = props;
  const nodes = useMemo(() => mapNodes({ model, drawing, positions, visible, selected, matches, overlay }),
    [model, drawing, positions, visible, selected, matches, overlay]);
  const edges = useMemo(() => mapEdges({ model, drawing, visible, selected, overlay }),
    [model, drawing, visible, selected, overlay]);
  const flow = useRef<ReactFlowInstance<Node<MapNodeData>> | null>(null);
  const box = useRef<HTMLDivElement | null>(null);
  // The first view is set once, from the canvas as it is on screen.
  const [first, setFirst] = useState<ReturnType<typeof firstViewport> | null>(null);
  useLayoutEffect(() => {
    setFirst(firstViewport(layout, { width: box.current?.clientWidth || shape.width, height: box.current?.clientHeight || shape.height }));
  }, [layout, shape]);
  const focus = focusOf({ selected, matches, overlay }, positions);
  const centre = useCallback(() => {
    const at = focus ? positions.get(focus) : undefined;
    if (at) void flow.current?.setCenter(at.x + UNIT_WIDTH / 2, at.y + UNIT_HEIGHT / 2, { zoom: 1, duration: 200 });
  }, [focus, positions]);
  useEffect(() => { centre(); }, [centre]);
  const centreOnInit = useRef(centre);
  centreOnInit.current = centre;
  const showAll = () => void flow.current?.fitView({ duration: 200, padding: 0.05 });
  return (
    <div ref={box} data-testid="network-map-canvas" data-centred={focus ?? ""} role="region"
      aria-label="Network map drawing. The List view holds the same data for the keyboard."
      style={{ height: "70vh", minHeight: 460, minWidth: 0, border: `1px solid ${m3.outlineVar}`, borderRadius: 12, background: m3.scLow }}>
      {first ? (
        <ReactFlow<Node<MapNodeData>>
          nodes={nodes} edges={edges} nodeTypes={NODE_TYPES} minZoom={0.02} maxZoom={2} defaultViewport={first}
          zoomOnScroll zoomOnPinch panOnScroll={false} preventScrolling
          nodesDraggable={false} nodesConnectable={false} nodesFocusable={false} edgesFocusable={false}
          onInit={(instance) => { flow.current = instance; centreOnInit.current(); }}
          onNodeClick={(_event, node) => onSelect(node.id)}
          onPaneClick={() => onSelect(null)}
        >
          <Background gap={24} />
          <Controls showInteractive={false} showFitView={false} />
          <Panel position="top-right">
            <button type="button" onClick={showAll} title={`Fit the whole map; names are hidden below ${Math.round(LOW_ZOOM * 100)} % zoom`}
              style={{ font: "inherit", fontSize: 13, cursor: "pointer", padding: "4px 12px", borderRadius: 8, border: `1px solid ${m3.outlineVar}`, background: m3.scLowest, color: m3.onSurface }}>
              Show all
            </button>
          </Panel>
          <HideFarLabels />
        </ReactFlow>
      ) : null}
    </div>
  );
}

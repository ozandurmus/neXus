/**
 * The Network map's pure model: what is drawn, where, and what a search, a filter, a choice or a traced path lights up.
 * Everything comes from `GET /api/v2/topology/map` and, for a path, from the existing path query; nothing here computes a
 * route or a verdict of its own.
 */
import type {
  PathResult, TopologyMapExit, TopologyMapLink, TopologyMapNetwork, TopologyMapNode, TopologyMapResponse,
} from "../../../auth/adminApi";
import { branchEndCode, explain } from "../pathanalysis/pathWords";

export type DeviceType = "firewall" | "switch" | "router" | "aci" | "load_balancer" | "other";

export const DEVICE_TYPE_WORD: Readonly<Record<DeviceType, string>> = {
  firewall: "Firewall", switch: "Switch", router: "Router", aci: "ACI fabric", load_balancer: "Load balancer", other: "Other device",
};

const TYPE_BY_VENDOR: Readonly<Record<string, DeviceType>> = {
  check_point: "firewall", palo_alto: "firewall", cisco_asa: "firewall", fortinet: "firewall", fortigate: "firewall",
  cisco_nxos: "switch", cisco_iosxr: "router", cisco_ios: "router", cisco_apic: "aci", f5: "load_balancer", f5_bigip: "load_balancer", citrix_adc: "load_balancer",
};

/** A vendor this list does not name is "Other device", never guessed to be a firewall. */
export const deviceType = (vendor: string): DeviceType => TYPE_BY_VENDOR[vendor] ?? "other";

export interface MapUnit {
  readonly id: string;
  readonly name: string;
  /** Every member's name: what a name search matches. */
  readonly names: readonly string[];
  readonly type: DeviceType;
  readonly vendor: string;
  readonly node: TopologyMapNode;
  readonly links: readonly TopologyMapLink[];
  /** Networks only this unit is on: folded into a count on it. */
  readonly aloneCount: number;
  readonly sharedCount: number;
  /** The points this unit's routes leave the known network by, shared or its own. */
  readonly exitCount: number;
  /** The oldest inventory read among the members; null when none says (UNKNOWN). */
  readonly collectedAt: string | null;
  readonly deviceIds: readonly string[];
  readonly sortKey: string;
}

export interface MapExit extends TopologyMapExit {
  readonly id: string;
}

/** What is said of one point that stands for the same address on several networks. */
export const SAME_ADDRESS_WORDS = "same address; not proven to be one device";

/**
 * One drawable place where paths leave: one server row, or the rows with an equal address on different networks when two or
 * more units use them. The address is compared as the text the server sent (masked for a masked session); an equal private
 * address is not identity, so a merged point says so and the server data and the path query are not changed by it.
 */
export interface ExitPoint {
  readonly id: string;
  readonly address: string;
  readonly rows: readonly MapExit[];
  readonly nodeIds: readonly string[];
  readonly routeCount: number;
  /** Counted as the server counts them: a cluster once, whatever the number of its routing contexts or networks. */
  readonly firewallCount: number;
  readonly sharePercent: number;
  readonly defaultRoute: boolean;
  /** Every row lies on a VSX internal link. */
  readonly vsxLink: boolean;
  /** More than one row: drawn as one although the rows are on different networks. */
  readonly merged: boolean;
}

export interface MapModel {
  readonly units: readonly MapUnit[];
  readonly unitById: ReadonlyMap<string, MapUnit>;
  readonly networks: ReadonlyMap<string, TopologyMapNetwork>;
  readonly exits: readonly MapExit[];
  readonly points: readonly ExitPoint[];
  readonly pointById: ReadonlyMap<string, ExitPoint>;
  /** Server row id -> the point that draws it. */
  readonly pointByRow: ReadonlyMap<string, ExitPoint>;
}

export const junctionId = (segmentId: string) => `net:${segmentId}`;
export const exitId = (segmentId: string, address: string) => `exit:${segmentId}|${address}`;

export function unitName(node: TopologyMapNode): string {
  const active = node.members.find((m) => m.device_id === node.active_member_device_id);
  const named = (active ?? node.members[0])?.hostname ?? node.members.find((m) => m.hostname)?.hostname;
  const more = node.members.length > 1 ? ` +${node.members.length - 1}` : "";
  const context = node.context && node.context !== "physical" ? ` · ${node.context}` : "";
  return `${named ?? "Name UNKNOWN"}${more}${context}`;
}

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

function pointOf(id: string, rows: readonly MapExit[], units: ReadonlyMap<string, TopologyMapNode>,
  firewallOf: (nodeId: string) => string): ExitPoint {
  const nodeIds = [...new Set(rows.flatMap((r) => r.node_ids).filter((n) => units.has(n)))].sort(byText);
  const sum = (value: (r: MapExit) => number) => rows.reduce((total, r) => total + value(r), 0);
  return {
    id, address: rows[0].address, rows, nodeIds,
    routeCount: sum((r) => r.route_count),
    firewallCount: rows.length === 1 ? rows[0].firewall_count : new Set(nodeIds.map(firewallOf)).size,
    sharePercent: Math.round(sum((r) => r.share_percent) * 10) / 10,
    defaultRoute: rows.some((r) => r.default_route),
    vsxLink: rows.every((r) => r.vsx_link),
    merged: rows.length > 1,
  };
}

function buildPoints(exits: readonly MapExit[], nodes: ReadonlyMap<string, TopologyMapNode>): ExitPoint[] {
  const firewallOf = (nodeId: string) => {
    const node = nodes.get(nodeId)!;
    return node.cluster_member_ref ?? node.members[0]?.device_id ?? nodeId;
  };
  const byAddress = new Map<string, MapExit[]>();
  for (const e of [...exits].sort((a, b) => byText(`${a.address}|${a.network ?? ""}|${a.segment_id}`, `${b.address}|${b.network ?? ""}|${b.segment_id}`))) {
    // Only an address written in full is ever compared with another: a withheld one stays on its own.
    const key = IPV4.test(e.address) ? e.address : e.id;
    const list = byAddress.get(key);
    if (list) list.push(e); else byAddress.set(key, [e]);
  }
  const points: ExitPoint[] = [];
  for (const rows of byAddress.values()) {
    const users = new Set(rows.flatMap((r) => r.node_ids).filter((id) => nodes.has(id)));
    if (rows.length > 1 && users.size > 1) points.push(pointOf(`exit:*|${rows[0].address}`, rows, nodes, firewallOf));
    else for (const row of rows) points.push(pointOf(row.id, [row], nodes, firewallOf));
  }
  return points;
}

export function buildModel(data: TopologyMapResponse): MapModel {
  const networks = new Map(data.networks.map((n) => [n.segment_id, n]));
  const linksByNode = new Map<string, TopologyMapLink[]>();
  for (const link of data.links) {
    const list = linksByNode.get(link.node_id);
    if (list) list.push(link); else linksByNode.set(link.node_id, [link]);
  }
  const alone = new Map<string, number>();
  const shared = new Map<string, number>();
  for (const n of data.networks) {
    const target = n.node_ids.length > 1 ? shared : alone;
    for (const id of n.node_ids) target.set(id, (target.get(id) ?? 0) + 1);
  }
  const exits: MapExit[] = data.exits.map((e) => ({ ...e, id: exitId(e.segment_id, e.address) }));
  const points = buildPoints(exits, new Map(data.nodes.map((n) => [n.node_id, n])));
  const exitCount = new Map<string, number>();
  for (const p of points) for (const id of p.nodeIds) exitCount.set(id, (exitCount.get(id) ?? 0) + 1);

  const units = data.nodes.map((node): MapUnit => {
    const name = unitName(node);
    const reads = node.members.map((m) => m.collected_at).filter((at): at is string => !!at).sort(byText);
    const deviceIds = node.members.map((m) => m.device_id);
    return {
      id: node.node_id,
      name,
      names: [name, ...node.members.map((m) => m.hostname).filter((h): h is string => !!h)],
      type: deviceType(node.vendor),
      vendor: node.vendor,
      node,
      links: linksByNode.get(node.node_id) ?? [],
      aloneCount: alone.get(node.node_id) ?? 0,
      sharedCount: shared.get(node.node_id) ?? 0,
      exitCount: exitCount.get(node.node_id) ?? 0,
      collectedAt: reads[0] ?? null,
      deviceIds,
      // Stable across rebuilds: node ids are re-salted on every build, names and device ids are not.
      sortKey: `${name}|${node.context ?? ""}|${node.routing_context ?? ""}|${[...deviceIds].sort(byText).join(",")}`,
    };
  }).sort((a, b) => byText(a.sortKey, b.sortKey));
  return {
    units, unitById: new Map(units.map((u) => [u.id, u])), networks, exits, points,
    pointById: new Map(points.map((p) => [p.id, p])),
    pointByRow: new Map(points.flatMap((p) => p.rows.map((r) => [r.id, p] as const))),
  };
}

// ---- drawing ------------------------------------------------------------------------------------------------------

export interface DrawnNode { readonly id: string; readonly kind: "unit" | "network" | "exit"; readonly sortKey: string }
export interface DrawnEdge {
  readonly id: string;
  readonly a: string;
  readonly b: string;
  readonly segmentIds: readonly string[];
  readonly kind: "pair" | "junction" | "exit";
  /** A line to a point that stands for the same address on several networks. */
  readonly merged?: boolean;
}
export interface Drawing {
  readonly nodes: readonly DrawnNode[];
  readonly edges: readonly DrawnEdge[];
  /** Units with no drawn line at the start: listed in a closed group below the map. */
  readonly closed: readonly string[];
  /** unit id -> the points only it uses that are not drawn at the start, most routes first. */
  readonly hidden: ReadonlyMap<string, readonly string[]>;
}

/** At most this many of a chosen unit's own exits are added to the drawing; the side panel lists them all. */
export const OPENED_EXITS = 20;

const exitNode = (point: ExitPoint): DrawnNode =>
  ({ id: point.id, kind: "exit", sortKey: `~exit|${point.address}|${point.rows[0].network ?? ""}` });

/** A point hangs on the junction of a row's network when that is drawn, else on every unit that points at it. */
function pointEdges(model: MapModel, point: ExitPoint, junctions: ReadonlySet<string>): DrawnEdge[] {
  const edges = new Map<string, { a: string; segmentIds: string[] }>();
  const join = (id: string, a: string, segment: string) => {
    const edge = edges.get(id);
    if (edge) edge.segmentIds.push(segment);
    else edges.set(id, { a, segmentIds: [segment] });
  };
  for (const row of point.rows) {
    if (junctions.has(row.segment_id)) {
      join(`${point.id}--net:${row.segment_id}`, junctionId(row.segment_id), row.segment_id);
    } else {
      for (const unit of row.node_ids.filter((id) => model.unitById.has(id))) join(`${point.id}--${unit}`, unit, row.segment_id);
    }
  }
  return [...edges].map(([id, e]) => ({ id, a: e.a, b: point.id, segmentIds: e.segmentIds, kind: "exit", merged: point.merged }));
}

const byRoutes = (a: ExitPoint, b: ExitPoint) => b.routeCount - a.routeCount || byText(a.address, b.address) || byText(a.id, b.id);

/**
 * The start drawing. Units and the links between them: a network of two units is one line (several such networks between
 * the same two are one line), one of three or more is a small junction, one of a single unit is not drawn (the unit counts
 * it). A point where paths leave is drawn when two or more units use it; one a single unit uses is counted on the unit,
 * except that a unit with no drawn point keeps the one of its default route. A unit left with no line is not drawn.
 */
export function buildDrawing(model: MapModel): Drawing {
  const edges: DrawnEdge[] = [];
  const nodes: DrawnNode[] = [];
  const pairs = new Map<string, { a: string; b: string; segmentIds: string[] }>();
  const junctions = new Set<string>();
  const sorted = [...model.networks.values()].sort((a, b) =>
    byText(`${a.network ?? ""}|${a.segment_id}`, `${b.network ?? ""}|${b.segment_id}`));
  for (const network of sorted) {
    const ids = network.node_ids.filter((id) => model.unitById.has(id))
      .sort((x, y) => byText(model.unitById.get(x)!.sortKey, model.unitById.get(y)!.sortKey));
    if (ids.length === 2) {
      const key = `${ids[0]}|${ids[1]}`;
      const pair = pairs.get(key);
      if (pair) pair.segmentIds.push(network.segment_id);
      else pairs.set(key, { a: ids[0], b: ids[1], segmentIds: [network.segment_id] });
    } else if (ids.length > 2) {
      const id = junctionId(network.segment_id);
      junctions.add(network.segment_id);
      nodes.push({ id, kind: "network", sortKey: `~net|${network.network ?? ""}|${model.unitById.get(ids[0])!.sortKey}` });
      for (const unit of ids) edges.push({ id: `${id}--${unit}`, a: id, b: unit, segmentIds: [network.segment_id], kind: "junction" });
    }
  }
  for (const [key, pair] of pairs) edges.push({ id: `pair:${key}`, ...pair, kind: "pair" });

  const own = new Map<string, ExitPoint[]>();
  const onDrawnPoint = new Set<string>();
  const drawn: ExitPoint[] = [];
  for (const point of model.points) {
    if (point.nodeIds.length > 1) {
      drawn.push(point);
      point.nodeIds.forEach((id) => onDrawnPoint.add(id));
    } else if (point.nodeIds.length === 1) {
      const list = own.get(point.nodeIds[0]);
      if (list) list.push(point); else own.set(point.nodeIds[0], [point]);
    }
  }
  const hidden = new Map<string, readonly string[]>();
  for (const [unit, points] of own) {
    points.sort(byRoutes);
    const kept = onDrawnPoint.has(unit) ? undefined : points.find((p) => p.defaultRoute);
    if (kept) drawn.push(kept);
    const rest = points.filter((p) => p !== kept).map((p) => p.id);
    if (rest.length) hidden.set(unit, rest);
  }
  for (const point of drawn) {
    nodes.push(exitNode(point));
    edges.push(...pointEdges(model, point, junctions));
  }

  const lined = new Set(edges.flatMap((e) => [e.a, e.b]));
  nodes.push(...model.units.filter((u) => lined.has(u.id)).map((u): DrawnNode => ({ id: u.id, kind: "unit", sortKey: u.sortKey })));
  return { nodes, edges, closed: model.units.filter((u) => !lined.has(u.id)).map((u) => u.id), hidden };
}

/**
 * The start drawing with what the reader opened added to it: the chosen unit's own exits, hidden points that were chosen,
 * searched or reached by the traced path, and closed units any of those need. The start drawing itself does not change.
 */
export function openDrawing(model: MapModel, drawing: Drawing, wanted: {
  readonly ids: readonly string[];
  readonly chosen: string | null;
}): Drawing {
  const drawn = new Set(drawing.nodes.map((n) => n.id));
  const closed = new Set(drawing.closed);
  const units = new Set<string>();
  const points = new Set<string>();
  const want = (id: string) => {
    if (drawn.has(id)) return;
    if (closed.has(id)) units.add(id);
    const point = model.pointById.get(id);
    if (point) {
      points.add(id);
      point.nodeIds.forEach((unit) => { if (closed.has(unit)) units.add(unit); });
    }
  };
  wanted.ids.forEach(want);
  if (wanted.chosen) {
    want(wanted.chosen);
    (drawing.hidden.get(wanted.chosen) ?? []).slice(0, OPENED_EXITS).forEach(want);
  }
  if (units.size === 0 && points.size === 0) return drawing;
  const junctions = new Set(drawing.nodes.filter((n) => n.kind === "network").map((n) => n.id.replace(/^net:/, "")));
  const added = [...points].map((id) => model.pointById.get(id)!);
  return {
    ...drawing,
    nodes: [
      ...drawing.nodes,
      ...[...units].map((id): DrawnNode => ({ id, kind: "unit", sortKey: model.unitById.get(id)!.sortKey })),
      ...added.map(exitNode),
    ],
    edges: [...drawing.edges, ...added.flatMap((p) => pointEdges(model, p, junctions))],
  };
}

// ---- search, filters, choice --------------------------------------------------------------------------------------

/** The host part of `a.b.c.d/len`, compared as text: an address is never converted or normalized. */
export const hostOf = (address: string) => address.split("/")[0];

function contains(network: string, host: string): number | null {
  const [base, length] = network.split("/");
  const bits = Number(length);
  const number = (ip: string) => ip.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
  if (!IPV4.test(base) || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const block = 2 ** (32 - bits);
  return Math.floor(number(base) / block) === Math.floor(number(host) / block) ? bits : null;
}

export interface SearchResult {
  /** Drawn node ids, the one to centre on first. */
  readonly matches: readonly string[];
  readonly summary: string;
}

/**
 * A device name (part of it), an address (an interface address, a place routes leave to, or the narrowest network holding
 * it) or a network written `a.b.c.d/len`. A network with one unit points at that unit, one with two at both.
 */
export function search(model: MapModel, query: string): SearchResult {
  const q = query.trim();
  if (!q) return { matches: [], summary: "" };
  const units = new Set<string>();
  const others: string[] = [];
  const addNetwork = (n: TopologyMapNetwork) => {
    if (n.node_ids.length > 2) others.push(junctionId(n.segment_id));
    else n.node_ids.forEach((id) => units.add(id));
  };
  let what = "";
  if (IPV4.test(q)) {
    for (const u of model.units) if (u.links.some((l) => l.address && hostOf(l.address) === q)) units.add(u.id);
    for (const p of model.points) if (hostOf(p.address) === q) others.push(p.id);
    if (units.size === 0 && others.length === 0) {
      let best = -1;
      let holding: TopologyMapNetwork[] = [];
      for (const n of model.networks.values()) {
        const bits = n.network ? contains(n.network, q) : null;
        if (bits === null || bits < best) continue;
        if (bits > best) { best = bits; holding = []; }
        holding.push(n);
      }
      holding.forEach(addNetwork);
      what = holding.length ? `no unit holds the address; it lies in ${holding[0].network}` : "";
    }
  } else if (q.includes("/")) {
    for (const n of model.networks.values()) if (n.network === q) addNetwork(n);
  } else {
    const wanted = q.toLowerCase();
    for (const u of model.units) if (u.names.some((name) => name.toLowerCase().includes(wanted))) units.add(u.id);
  }
  const matches = [...model.units.filter((u) => units.has(u.id)).map((u) => u.id), ...others];
  if (matches.length === 0) return { matches, summary: "No device, address or network on the map matches." };
  const summary = `${matches.length} match${matches.length === 1 ? "" : "es"}${what ? `: ${what}` : ""}`;
  return { matches, summary };
}

/** The chosen node with what touches it: a unit's networks, the units on them and the places it routes to. */
export function neighbourhood(model: MapModel, id: string): ReadonlySet<string> {
  const lit = new Set<string>([id]);
  const unit = model.unitById.get(id);
  if (unit) {
    for (const n of model.networks.values()) {
      if (!n.node_ids.includes(id)) continue;
      if (n.node_ids.length > 2) lit.add(junctionId(n.segment_id));
      n.node_ids.forEach((other) => lit.add(other));
    }
    for (const p of model.points) if (p.nodeIds.includes(id)) lit.add(p.id);
    return lit;
  }
  const point = model.pointById.get(id);
  if (point) {
    point.nodeIds.forEach((other) => lit.add(other));
    point.rows.forEach((row) => lit.add(junctionId(row.segment_id)));
    return lit;
  }
  const network = model.networks.get(id.replace(/^net:/, ""));
  if (network) {
    network.node_ids.forEach((other) => lit.add(other));
    for (const e of model.exits) if (e.segment_id === network.segment_id) lit.add(model.pointByRow.get(e.id)!.id);
  }
  return lit;
}

/** Edges that stay lit for a choice: both ends lit, and the line touches the choice or a lit network point. */
export function edgeInNeighbourhood(edge: DrawnEdge, chosen: string, lit: ReadonlySet<string>): boolean {
  return lit.has(edge.a) && lit.has(edge.b)
    && (edge.a === chosen || edge.b === chosen || edge.a.startsWith("net:") || edge.b.startsWith("net:"));
}

/**
 * What the vendor and label filters leave: units that pass (drawn or in the closed group), the networks that still join
 * them and the places they route to. {@code keep} units (those of a traced path) stay whatever the filters say.
 */
export function visibleIds(model: MapModel, passes: (unit: MapUnit) => boolean,
  keep: ReadonlySet<string> = new Set()): ReadonlySet<string> {
  const units = new Set(model.units.filter((u) => keep.has(u.id) || passes(u)).map((u) => u.id));
  const out = new Set<string>(units);
  for (const n of model.networks.values()) {
    if (n.node_ids.length > 2 && n.node_ids.some((id) => units.has(id))) out.add(junctionId(n.segment_id));
  }
  for (const p of model.points) if (p.nodeIds.some((id) => units.has(id))) out.add(p.id);
  return out;
}

// ---- the traced path ------------------------------------------------------------------------------------------------

export interface PathStep {
  readonly hopIndex: number;
  readonly nodeId: string;
  readonly name: string;
  readonly onMap: boolean;
  readonly verdict: string;
  readonly reason: string;
  readonly blocked: boolean;
  /** Where this unit's route sends the packet next, as the query gave it; null when it did not. */
  readonly nextHop: string | null;
}
export interface PathOverlay {
  readonly steps: readonly PathStep[];
  readonly segments: ReadonlySet<string>;
  /** Units, network points and places lit by the path. */
  readonly lit: ReadonlySet<string>;
  readonly unitIds: ReadonlySet<string>;
  /** unit id -> the hop numbers it is, in order. */
  readonly order: ReadonlyMap<string, readonly number[]>;
  readonly blocked: ReadonlySet<string>;
  /** The unit after which the path leaves the known network, and the place it leaves to when that is on the map. */
  readonly leavesAfter: string | null;
  readonly leavesTo: string | null;
  readonly missing: number;
  readonly end: string;
}

/** The path query's answer laid over the map: its hops in order, where it stops and why, in the engine's own words. */
export function pathOverlay(model: MapModel, result: PathResult, branchId: string | null): PathOverlay {
  const branch = result.branches.find((b) => b.branch_id === branchId) ?? result.branches[0];
  const segments = new Set<string>();
  const unitIds = new Set<string>();
  const order = new Map<string, number[]>();
  const blocked = new Set<string>();
  const steps: PathStep[] = [];
  let missing = 0;
  for (const c of result.ingress.candidates) if (c.segment_id) segments.add(c.segment_id);
  if (!branch) {
    const candidates = result.ingress.candidates.map((c) => c.node_id).filter((id) => model.unitById.has(id));
    return {
      steps, segments, unitIds: new Set(candidates), lit: new Set(candidates), order, blocked,
      leavesAfter: null, leavesTo: null, missing, end: explain(result.verdict_reason || result.ingress.ingress_status),
    };
  }
  for (const hop of branch.hops) {
    const unit = model.unitById.get(hop.node_id);
    const isBlocked = branch.blocking_hop_index === hop.hop_index;
    if (hop.ingress.segment_id) segments.add(hop.ingress.segment_id);
    if (hop.egress.segment_id) segments.add(hop.egress.segment_id);
    if (unit) {
      unitIds.add(unit.id);
      order.set(unit.id, [...(order.get(unit.id) ?? []), hop.hop_index]);
      if (isBlocked) blocked.add(unit.id);
    } else missing += 1;
    steps.push({
      hopIndex: hop.hop_index, nodeId: hop.node_id, name: unit?.name ?? "a unit that is not on the map", onMap: !!unit,
      verdict: hop.verdict, reason: hop.verdict_reason, blocked: isBlocked, nextHop: hop.route?.next_hop ?? null,
    });
  }
  const lit = new Set<string>(unitIds);
  for (const segment of segments) {
    const network = model.networks.get(segment);
    if (network && network.node_ids.length > 2 && network.node_ids.some((id) => unitIds.has(id))) lit.add(junctionId(segment));
  }
  let leavesAfter: string | null = null;
  let leavesTo: string | null = null;
  let end: string;
  const last = branch.hops[branch.hops.length - 1];
  const blockedStep = steps.find((s) => s.blocked);
  if (blockedStep) end = `Blocked at ${blockedStep.name} (hop ${blockedStep.hopIndex}).`;
  else if (branch.termination === "DELIVERED") end = "Reaches the destination network.";
  else if (branch.termination === "EXITS_KNOWN_TOPOLOGY" && last) {
    leavesAfter = last.node_id;
    const onSegment = model.exits.filter((e) => e.segment_id === last.egress.segment_id);
    const nextHop = last.route?.next_hop ? hostOf(last.route.next_hop) : null;
    const exit = onSegment.find((e) => hostOf(e.address) === nextHop) ?? (onSegment.length === 1 ? onSegment[0] : null);
    if (exit) { leavesTo = model.pointByRow.get(exit.id)!.id; lit.add(leavesTo); }
    const name = model.unitById.get(last.node_id)?.name ?? "the last unit";
    end = `Leaves the known network after ${name}${exit ? ` (to ${exit.address})` : ""}.`;
  } else end = explain(branchEndCode(branch));
  return { steps, segments, unitIds, lit, order, blocked, leavesAfter, leavesTo, missing, end };
}

/** A line of the drawing is on the path when both ends are lit and it carries one of the path's networks. */
export function edgeOnPath(edge: DrawnEdge, overlay: PathOverlay): boolean {
  return overlay.lit.has(edge.a) && overlay.lit.has(edge.b) && edge.segmentIds.some((s) => overlay.segments.has(s));
}

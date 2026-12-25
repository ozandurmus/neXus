/**
 * The Network map's pure model: what is drawn, where, and what a search, a filter, a choice or a traced path lights up.
 * Everything comes from `GET /api/v2/topology/map` and, for a path, from the existing path query; nothing here computes a
 * route or a verdict of its own.
 */
import type {
  PathResult, TopologyMapExit, TopologyMapLink, TopologyMapNetwork, TopologyMapNode, TopologyMapResponse,
} from "../../../auth/adminApi";
import { branchEndCode, explain } from "../pathanalysis/pathWords";

export type DeviceType = "firewall" | "switch" | "aci" | "load_balancer" | "other";

export const DEVICE_TYPE_WORD: Readonly<Record<DeviceType, string>> = {
  firewall: "Firewall", switch: "Switch", aci: "ACI fabric", load_balancer: "Load balancer", other: "Other device",
};

const TYPE_BY_VENDOR: Readonly<Record<string, DeviceType>> = {
  check_point: "firewall", palo_alto: "firewall", cisco_asa: "firewall", fortinet: "firewall", fortigate: "firewall",
  cisco_nxos: "switch", cisco_apic: "aci", f5: "load_balancer", f5_bigip: "load_balancer", citrix_adc: "load_balancer",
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
  readonly exitCount: number;
  /** The oldest inventory read among the members; null when none says (UNKNOWN). */
  readonly collectedAt: string | null;
  readonly deviceIds: readonly string[];
  readonly sortKey: string;
}

export interface MapExit extends TopologyMapExit {
  readonly id: string;
}

export interface MapModel {
  readonly units: readonly MapUnit[];
  readonly unitById: ReadonlyMap<string, MapUnit>;
  readonly networks: ReadonlyMap<string, TopologyMapNetwork>;
  readonly exits: readonly MapExit[];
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
  const exitCount = new Map<string, number>();
  for (const e of exits) for (const id of e.node_ids) exitCount.set(id, (exitCount.get(id) ?? 0) + 1);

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
  return { units, unitById: new Map(units.map((u) => [u.id, u])), networks, exits };
}

// ---- drawing ------------------------------------------------------------------------------------------------------

export interface DrawnNode { readonly id: string; readonly kind: "unit" | "network" | "exit"; readonly sortKey: string }
export interface DrawnEdge {
  readonly id: string;
  readonly a: string;
  readonly b: string;
  readonly segmentIds: readonly string[];
  readonly kind: "pair" | "junction" | "exit";
}
export interface Drawing { readonly nodes: readonly DrawnNode[]; readonly edges: readonly DrawnEdge[] }

/**
 * Units and the links between them. A network of two units is one line (several such networks between the same two are one
 * line), one of three or more is a small junction, one of a single unit is not drawn (the unit counts it). A place where
 * routes leave hangs on the junction of its network, else on every unit that points at it.
 */
export function buildDrawing(model: MapModel): Drawing {
  const nodes: DrawnNode[] = model.units.map((u) => ({ id: u.id, kind: "unit", sortKey: u.sortKey }));
  const edges: DrawnEdge[] = [];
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
  for (const exit of model.exits) {
    nodes.push({ id: exit.id, kind: "exit", sortKey: `~exit|${exit.address}|${exit.network ?? ""}` });
    if (junctions.has(exit.segment_id)) {
      edges.push({ id: `${exit.id}--net`, a: junctionId(exit.segment_id), b: exit.id, segmentIds: [exit.segment_id], kind: "exit" });
    } else {
      for (const unit of exit.node_ids.filter((id) => model.unitById.has(id))) {
        edges.push({ id: `${exit.id}--${unit}`, a: unit, b: exit.id, segmentIds: [exit.segment_id], kind: "exit" });
      }
    }
  }
  return { nodes, edges };
}

// ---- layout -------------------------------------------------------------------------------------------------------

export const COLUMN_WIDTH = 210;
export const ROW_HEIGHT = 130;
const COMPONENT_GAP = 80;

export interface Position { readonly x: number; readonly y: number }

/**
 * The same input gives the same positions, whatever order it arrives in: connected groups, each laid out in rows by
 * distance from its most connected node, rows ordered by where their neighbours above sit, long rows wrapped; groups are
 * then shelved largest first. No random start and no iteration until it settles.
 */
export function layoutDrawing(drawing: Drawing): ReadonlyMap<string, Position> {
  const key = new Map(drawing.nodes.map((n) => [n.id, `${n.sortKey}|${n.id}`]));
  const order = (a: string, b: string) => byText(key.get(a)!, key.get(b)!);
  const next = new Map<string, Set<string>>(drawing.nodes.map((n) => [n.id, new Set<string>()]));
  for (const e of drawing.edges) {
    next.get(e.a)?.add(e.b);
    next.get(e.b)?.add(e.a);
  }
  const degree = (id: string) => next.get(id)!.size;
  const seen = new Set<string>();
  const groups: { rows: string[][]; width: number; height: number; size: number; root: string }[] = [];
  const roots = [...key.keys()].sort((a, b) => degree(b) - degree(a) || order(a, b));
  for (const root of roots) {
    if (seen.has(root)) continue;
    seen.add(root);
    const layers: string[][] = [[root]];
    for (let depth = 0; depth < layers.length; depth++) {
      const place = new Map(layers[depth].map((id, i) => [id, i]));
      const found: string[] = [];
      for (const id of layers[depth]) {
        for (const other of next.get(id)!) {
          if (!seen.has(other)) { seen.add(other); found.push(other); }
        }
      }
      if (found.length === 0) break;
      const centre = (id: string) => {
        const above = [...next.get(id)!].map((o) => place.get(o)).filter((i): i is number => i !== undefined);
        return above.reduce((sum, i) => sum + i, 0) / above.length;
      };
      const centres = new Map(found.map((id) => [id, centre(id)]));
      layers.push(found.sort((a, b) => centres.get(a)! - centres.get(b)! || order(a, b)));
    }
    const size = layers.reduce((sum, l) => sum + l.length, 0);
    const perRow = Math.max(6, Math.ceil(Math.sqrt(size) * 1.6));
    const rows: string[][] = [];
    for (const layer of layers) {
      for (let i = 0; i < layer.length; i += perRow) rows.push(layer.slice(i, i + perRow));
    }
    const width = Math.max(...rows.map((r) => r.length)) * COLUMN_WIDTH;
    groups.push({ rows, width, height: rows.length * ROW_HEIGHT, size, root });
  }
  groups.sort((a, b) => b.size - a.size || order(a.root, b.root));
  const area = groups.reduce((sum, g) => sum + (g.width + COMPONENT_GAP) * (g.height + COMPONENT_GAP), 0);
  const shelfWidth = Math.max(Math.sqrt(area) * 1.5, ...groups.map((g) => g.width), 0);
  const out = new Map<string, Position>();
  let x = 0;
  let y = 0;
  let shelfHeight = 0;
  for (const group of groups) {
    if (x > 0 && x + group.width > shelfWidth) {
      x = 0;
      y += shelfHeight + COMPONENT_GAP;
      shelfHeight = 0;
    }
    group.rows.forEach((row, r) => {
      const inset = (group.width - row.length * COLUMN_WIDTH) / 2;
      row.forEach((id, c) => out.set(id, { x: x + inset + c * COLUMN_WIDTH, y: y + r * ROW_HEIGHT }));
    });
    x += group.width + COMPONENT_GAP;
    shelfHeight = Math.max(shelfHeight, group.height);
  }
  return out;
}

// ---- search, filters, choice --------------------------------------------------------------------------------------

/** The host part of `a.b.c.d/len`, compared as text: an address is never converted or normalized. */
export const hostOf = (address: string) => address.split("/")[0];

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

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
    for (const e of model.exits) if (hostOf(e.address) === q) others.push(e.id);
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
    for (const e of model.exits) if (e.node_ids.includes(id)) lit.add(e.id);
    return lit;
  }
  const exit = model.exits.find((e) => e.id === id);
  if (exit) {
    exit.node_ids.forEach((other) => lit.add(other));
    lit.add(junctionId(exit.segment_id));
    return lit;
  }
  const network = model.networks.get(id.replace(/^net:/, ""));
  if (network) {
    network.node_ids.forEach((other) => lit.add(other));
    for (const e of model.exits) if (e.segment_id === network.segment_id) lit.add(e.id);
  }
  return lit;
}

/** Edges that stay lit for a choice: both ends lit, and the line touches the choice or a lit network point. */
export function edgeInNeighbourhood(edge: DrawnEdge, chosen: string, lit: ReadonlySet<string>): boolean {
  return lit.has(edge.a) && lit.has(edge.b)
    && (edge.a === chosen || edge.b === chosen || edge.a.startsWith("net:") || edge.b.startsWith("net:"));
}

/**
 * What the vendor and label filters leave: units that pass, the networks that still join them and the places they route
 * to. {@code keep} units (those of a traced path) stay whatever the filters say.
 */
export function visibleIds(model: MapModel, drawing: Drawing, passes: (unit: MapUnit) => boolean,
  keep: ReadonlySet<string> = new Set()): ReadonlySet<string> {
  const units = new Set(model.units.filter((u) => keep.has(u.id) || passes(u)).map((u) => u.id));
  const out = new Set<string>(units);
  for (const n of model.networks.values()) {
    if (n.node_ids.length > 2 && n.node_ids.some((id) => units.has(id))) out.add(junctionId(n.segment_id));
  }
  for (const e of model.exits) if (e.node_ids.some((id) => units.has(id))) out.add(e.id);
  return new Set(drawing.nodes.filter((n) => out.has(n.id)).map((n) => n.id));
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
      verdict: hop.verdict, reason: hop.verdict_reason, blocked: isBlocked,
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
    if (exit) { leavesTo = exit.id; lit.add(exit.id); }
    const name = model.unitById.get(last.node_id)?.name ?? "the last unit";
    end = `Leaves the known network after ${name}${exit ? ` (to ${exit.address})` : ""}.`;
  } else end = explain(branchEndCode(branch));
  return { steps, segments, unitIds, lit, order, blocked, leavesAfter, leavesTo, missing, end };
}

/** A line of the drawing is on the path when both ends are lit and it carries one of the path's networks. */
export function edgeOnPath(edge: DrawnEdge, overlay: PathOverlay): boolean {
  return overlay.lit.has(edge.a) && overlay.lit.has(edge.b) && edge.segmentIds.some((s) => overlay.segments.has(s));
}

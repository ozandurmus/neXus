/**
 * What a search, a filter or a traced path lights on the simple Network map. Pure: it reads the simple map's model, the
 * detailed map's search and the path query's answer, and computes no route or verdict of its own.
 */
import { hostOf, search, type MapModel, type PathOverlay } from "./mapModel";
import type { SwitchTarget } from "./SwitchCard";
import { byText, plural, portKey, type FwBox, type SiteGroup, type SwitchModel } from "./switchModel";

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/** What stays when something is pointed at: ids `dev:`, `fw:` and `gw:`. */
export function litIds(model: SwitchModel, target: SwitchTarget): ReadonlySet<string> {
  const lit = new Set<string>();
  const whole = (box: FwBox) => {
    lit.add(`fw:${box.key}`);
    for (const c of box.connections) {
      lit.add(`dev:${c.deviceId}`);
      lit.add(`gw:${portKey(c.deviceId, c.gatewayId)}`);
    }
  };
  const linked = (id: string) => {
    for (const l of model.links) if (l.a === id || l.b === id) lit.add(`dev:${l.a === id ? l.b : l.a}`);
  };
  const device = (id: string) => {
    lit.add(`dev:${id}`);
    linked(id);
    const host = model.hosted.get(id);
    if (host) lit.add(host);
    for (const h of model.nextHops.get(id) ?? []) if (h.isDefault && h.holder) lit.add(`${h.holder.kind === "box" ? "fw" : "dev"}:${h.holder.id}`);
    for (const g of model.gateways.values()) if (g.device_id === id) lit.add(`gw:${g.id}`);
    for (const key of model.connected.get(id) ?? []) {
      lit.add(`fw:${key}`);
      for (const c of model.boxByKey.get(key)!.connections) if (c.deviceId === id) lit.add(`gw:${portKey(id, c.gatewayId)}`);
    }
  };
  if (target.kind === "firewall") {
    const box = model.boxByKey.get(target.key);
    if (box) whole(box);
  } else if (target.kind === "gateway") {
    lit.add(`dev:${target.deviceId}`);
    lit.add(`gw:${target.port}`);
    for (const box of model.boxes) {
      if (box.connections.some((c) => portKey(c.deviceId, c.gatewayId) === target.port)) whole(box);
    }
  } else if (target.kind === "device") device(target.id);
  else if (target.kind === "link") lit.add(`dev:${target.a}`).add(`dev:${target.b}`);
  else target.deviceIds.forEach(device);
  return lit;
}

// ---- search ---------------------------------------------------------------------------------------------------------

export interface Hit {
  readonly kind: "firewall" | "device" | "gateway";
  /** The box key, the middle device id or the gateway id. */
  readonly id: string;
  readonly name: string;
}

export interface SwitchSearch {
  readonly hits: readonly Hit[];
  readonly summary: string;
}

/**
 * A firewall or a middle device (part of a name), a gateway or an interface address, or a gateway's network. An address
 * nothing holds falls back to the detailed map's search, which names the narrowest network it lies in.
 */
export function searchSwitches(model: SwitchModel, mapModel: MapModel, query: string): SwitchSearch {
  const q = query.trim();
  if (!q) return { hits: [], summary: "" };
  const wanted = q.toLowerCase();
  const boxes = new Set<string>();
  const devices: Hit[] = [];
  const gateways: Hit[] = [];
  const byName = !IPV4.test(q) && !q.includes("/");
  const has = (names: readonly string[]) => names.some((n) => n.toLowerCase().includes(wanted));
  const gatewayHit = (id: string) => {
    const g = model.gateways.get(id)!;
    gateways.push({ kind: "gateway", id, name: `gateway ${g.address} on ${model.devices.get(g.device_id)!.name}` });
  };
  if (byName) {
    for (const box of model.boxes) if (has([box.name, ...box.memberNames, ...(box.standby?.names ?? [])])) boxes.add(box.key);
    for (const d of model.devices.values()) if (has([d.name, ...d.members])) devices.push({ kind: "device", id: d.id, name: d.name });
  } else {
    for (const [id, stands] of model.stands) {
      if (stands.some((s) => s.network === q)) devices.push({ kind: "device", id, name: model.devices.get(id)!.name });
    }
    for (const g of model.gateways.values()) if (IPV4.test(q) ? hostOf(g.address) === q : g.network === q) gatewayHit(g.id);
    if (IPV4.test(q)) {
      for (const box of model.boxes) {
        if (box.connections.some((c) => [c.address, ...c.otherAddresses].some((a) => !!a && hostOf(a) === q))) boxes.add(box.key);
      }
      for (const [id, stands] of model.stands) {
        if (stands.some((s) => hostOf(s.address) === q)) devices.push({ kind: "device", id, name: model.devices.get(id)!.name });
      }
      for (const unit of mapModel.units) {
        const key = model.boxOfNode.get(unit.id);
        if (key && unit.links.some((l) => l.address && hostOf(l.address) === q)) boxes.add(key);
      }
    }
  }
  let what = "";
  if (!byName && boxes.size === 0 && gateways.length === 0 && devices.length === 0) {
    const found = search(mapModel, q);
    for (const id of found.matches) {
      const key = model.boxOfNode.get(id);
      if (key) boxes.add(key);
    }
    what = boxes.size ? found.summary.split(": ").slice(1).join(": ") : "";
  }
  const hits: Hit[] = [
    ...model.boxes.filter((b) => boxes.has(b.key)).map((b): Hit => ({ kind: "firewall", id: b.key, name: b.name })),
    ...devices, ...gateways,
  ];
  if (!hits.length) return { hits, summary: "No firewall, device, gateway or address on the map matches." };
  const parts = [
    boxes.size ? plural(boxes.size, "firewall") : null,
    devices.length ? plural(devices.length, "device") + " in between" : null,
    gateways.length ? plural(gateways.length, "gateway") : null,
  ].filter(Boolean).join(", ");
  return { hits, summary: `${plural(hits.length, "match", "matches")}: ${parts}${what ? `; ${what}` : ""}` };
}

/** The ids a search lights (`lit`) and the ids it rings (`match`). */
export function searchLight(model: SwitchModel, hits: readonly Hit[]): { readonly lit: ReadonlySet<string>; readonly match: ReadonlySet<string> } {
  const lit = new Set<string>();
  const match = new Set<string>();
  /** A load balancer held by a card rings that card. */
  const holder = (id: string) => {
    const host = model.hosted.get(id);
    if (host) { match.add(host); lit.add(host); }
  };
  for (const hit of hits) {
    if (hit.kind === "device") holder(hit.id);
    if (hit.kind === "gateway") holder(model.gateways.get(hit.id)!.device_id);
    if (hit.kind === "firewall") {
      match.add(`fw:${hit.id}`);
      litIds(model, { kind: "firewall", key: hit.id }).forEach((id) => lit.add(id));
    } else if (hit.kind === "device") {
      match.add(`dev:${hit.id}`);
      lit.add(`dev:${hit.id}`);
      for (const g of model.gateways.values()) if (g.device_id === hit.id) lit.add(`gw:${g.id}`);
    } else {
      match.add(`gw:${hit.id}`);
      lit.add(`gw:${hit.id}`);
      lit.add(`dev:${model.gateways.get(hit.id)!.device_id}`);
    }
  }
  return { lit, match };
}

/** The site a hit is drawn in; `unknown` for a firewall with no known middle device (it is in the closed box). */
export function placeOf(model: SwitchModel, sites: readonly SiteGroup[], hit: Hit): SiteGroup | "unknown" {
  const deviceId = hit.kind === "gateway" ? model.gateways.get(hit.id)!.device_id : hit.id;
  return sites.find((s) => (hit.kind === "firewall" ? s.boxKeys.has(hit.id) : s.deviceIds.has(deviceId))) ?? "unknown";
}

// ---- filters --------------------------------------------------------------------------------------------------------

export type ProductType = "firewall" | "switch" | "router" | "aci" | "load_balancer";

export const TYPE_CHIPS: readonly (readonly [ProductType, string])[] = [
  ["firewall", "Firewall"], ["switch", "Switch"], ["router", "Router"], ["aci", "ACI fabric"], ["load_balancer", "Load balancer"],
];

export interface SwitchPass {
  readonly boxes: ReadonlySet<string>;
  readonly devices: ReadonlySet<string>;
}

/**
 * What the vendor, label and type filters leave. Labels are given to firewalls only, so a middle device passes a vendor
 * or label filter when a firewall on it does, or when its own vendor is chosen and no label is.
 */
export function filterSwitches(model: SwitchModel, filters: {
  readonly vendors: readonly string[];
  readonly types: readonly ProductType[];
  /** Null: no label filter is set. */
  readonly labelled: ((box: FwBox) => boolean) | null;
}): SwitchPass {
  const { vendors, types, labelled } = filters;
  const typed = (type: string) => types.length === 0 || (types as readonly string[]).includes(type);
  const own = (box: FwBox) => (vendors.length === 0 || vendors.includes(box.vendor)) && (!labelled || labelled(box));
  const narrowed = vendors.length > 0 || !!labelled;
  return {
    boxes: new Set(model.boxes.filter((b) => typed("firewall") && own(b)).map((b) => b.key)),
    devices: new Set([...model.devices.values()].filter((d) => typed(d.kind) && (!narrowed
      || (!labelled && vendors.includes(d.vendor))
      || (model.connected.get(d.id) ?? []).some((key) => own(model.boxByKey.get(key)!)))).map((d) => d.id)),
  };
}

// ---- the traced path ------------------------------------------------------------------------------------------------

/** From one firewall of the path to the next: the middle device between them, when its gateway is the next hop. */
export interface SwitchStep {
  readonly from: string;
  readonly to: string;
  readonly deviceId: string | null;
  readonly gatewayId: string | null;
}

export interface SwitchPath {
  readonly lit: ReadonlySet<string>;
  /** box key -> its hop numbers. */
  readonly hops: ReadonlyMap<string, readonly number[]>;
  readonly blocked: ReadonlySet<string>;
  readonly leavesAfter: string | null;
  readonly steps: readonly SwitchStep[];
}

/** "hop 2–4" for consecutive hops through one device, "hop 1, 5" when the path comes back to it. */
export function hopWords(hops: readonly number[]): string {
  const runs: number[][] = [];
  for (const hop of [...hops].sort((a, b) => a - b)) {
    const last = runs[runs.length - 1];
    if (last && hop <= last[1] + 1) last[1] = hop;
    else runs.push([hop, hop]);
  }
  return `hop ${runs.map(([a, b]) => (a === b ? `${a}` : `${a}–${b}`)).join(", ")}`;
}

export function pathOnSwitches(model: SwitchModel, overlay: PathOverlay): SwitchPath {
  const lit = new Set<string>();
  const hops = new Map<string, number[]>();
  const blocked = new Set<string>();
  const visits: { key: string; nodeId: string; nextHop: string | null }[] = [];
  for (const id of overlay.unitIds) {
    const key = model.boxOfNode.get(id);
    if (key) lit.add(`fw:${key}`);
  }
  for (const step of overlay.steps) {
    const key = model.boxOfNode.get(step.nodeId);
    if (!key) continue;
    hops.set(key, [...(hops.get(key) ?? []), step.hopIndex]);
    if (step.blocked) blocked.add(key);
    const last = visits[visits.length - 1];
    // Units of one device in a row are one visit; the last of them says where the packet goes next.
    if (last?.key === key) { last.nodeId = step.nodeId; last.nextHop = step.nextHop; }
    else visits.push({ key, nodeId: step.nodeId, nextHop: step.nextHop });
  }
  const steps = visits.slice(1).map((next, i): SwitchStep => {
    const from = visits[i];
    const nextHop = from.nextHop ? hostOf(from.nextHop) : null;
    // Only a gateway this firewall connects to: an equal address elsewhere is not the same gateway.
    const on = model.boxByKey.get(from.key)!.connections
      .filter((c) => c.gatewayId && hostOf(model.gateways.get(c.gatewayId)!.address) === nextHop)
      .sort((a, b) => Number(b.nodeId === from.nodeId) - Number(a.nodeId === from.nodeId) || byText(a.gatewayId!, b.gatewayId!))[0];
    if (on) {
      lit.add(`dev:${on.deviceId}`);
      lit.add(`gw:${on.gatewayId}`);
      for (const key of [from.key, next.key]) {
        const drawn = model.boxByKey.get(key)!.connections.find((c) => c.deviceId === on.deviceId);
        if (drawn) lit.add(`gw:${portKey(on.deviceId, drawn.gatewayId)}`);
      }
    }
    return { from: from.key, to: next.key, deviceId: on?.deviceId ?? null, gatewayId: on?.gatewayId ?? null };
  });
  return {
    lit, hops, blocked, steps,
    leavesAfter: overlay.leavesAfter ? model.boxOfNode.get(overlay.leavesAfter) ?? null : null,
  };
}

/** What a box says of the path: its hops, where it is blocked and where it leaves. */
export function pathNote(path: SwitchPath, key: string): string | null {
  const hops = path.hops.get(key);
  if (!hops) return null;
  return [hopWords(hops), path.blocked.has(key) ? "BLOCKED" : null, path.leavesAfter === key ? "path leaves" : null]
    .filter(Boolean).join(" · ");
}

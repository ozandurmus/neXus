/**
 * The simple Network map's pure model: one box per firewall device or cluster, the switches, load balancers and ACI
 * fabrics between them, and which firewall connects where. Everything is read from `middle` and `nodes` of the map
 * answer; nothing here infers a connection or a name of its own. A box is keyed by `cluster_member_ref`, else the first
 * member's device id, never by a hostname.
 */
import type {
  TopologyMapNode, TopologyMapResponse, TopologyMiddle, TopologyMiddleDevice, TopologyMiddleGateway, TopologyUnreadLink,
} from "../../../auth/adminApi";
import { foldCorePairs, hopOnly, type SwitchDevice } from "./corePair";

export const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** The middle part of the answer when it can be drawn; null for NONE, absent (an older server) or a shape that is not it. */
export function usableMiddle(data: TopologyMapResponse): TopologyMiddle | null {
  const m = data.middle;
  const lists = m && [m.devices, m.gateways, m.attachments, m.links, m.unit_sites, m.standby_copies];
  return m && m.status === "BUILT" && lists!.every(Array.isArray) ? m : null;
}

/** A gateway that firewalls send to and that nothing names a device for: a box of its own with no name or vendor. */
export const UNKNOWN_KIND = "unknown";

/** One connection of a firewall box to a middle device. */
export interface FwConnection {
  readonly deviceId: string;
  /** Null: a link without a gateway address. */
  readonly gatewayId: string | null;
  readonly nodeId: string;
  readonly address: string | null;
  readonly otherAddresses: readonly string[];
  readonly interfaceName: string | null;
  readonly routeCount: number;
  readonly defaultRoute: boolean;
  readonly records: number;
}

export interface FwUnit {
  readonly nodeId: string;
  readonly context: string | null;
}

export interface StandbyNote {
  readonly names: readonly string[];
  readonly sameAddresses: number;
  readonly addresses: number;
}

export interface FwBox {
  readonly key: string;
  readonly name: string;
  readonly vendor: string;
  readonly memberNames: readonly string[];
  readonly memberCount: number;
  /** The members' device ids: what a label filter is asked about. */
  readonly deviceIds: readonly string[];
  readonly clustered: boolean;
  readonly units: readonly FwUnit[];
  readonly site: string | null;
  readonly standby: StandbyNote | null;
  readonly connections: readonly FwConnection[];
}

/** `networks`: connected networks both devices hold an address in; absent when none was read. */
export interface DeviceLink { readonly a: string; readonly b: string; readonly records: number; readonly networks?: number }

/** A network of the map a read device stands on with an address of its own (`networks_of`). */
export interface Stand {
  readonly segmentId: string;
  /** Null: the map answer names no prefix for it. */
  readonly network: string | null;
  readonly address: string;
  readonly floating: boolean;
  /** A management address: it draws no line of its own. */
  readonly management: boolean;
  /** The firewall units on the network. */
  readonly nodeIds: readonly string[];
}

/** A next hop of a read device's routes and, when known, what drawn thing holds it. */
export interface NextHop {
  readonly address: string;
  readonly holder: { readonly kind: "device" | "box"; readonly id: string } | null;
  readonly isDefault: boolean;
}

export interface SwitchModel {
  readonly boxes: readonly FwBox[];
  readonly boxByKey: ReadonlyMap<string, FwBox>;
  /** map node id -> key of the box that draws it; a hidden standby copy belongs to the box it copies. */
  readonly boxOfNode: ReadonlyMap<string, string>;
  readonly devices: ReadonlyMap<string, SwitchDevice>;
  readonly gateways: ReadonlyMap<string, TopologyMiddleGateway>;
  /** Links between two middle devices, once per pair. */
  readonly links: readonly DeviceLink[];
  /** middle device id -> keys of the firewall boxes connected to it, in box order. */
  readonly connected: ReadonlyMap<string, readonly string[]>;
  /** middle device id -> the networks it stands on, the one of its default next hop first. */
  readonly stands: ReadonlyMap<string, readonly Stand[]>;
  /** middle device id -> its next hops. */
  readonly nextHops: ReadonlyMap<string, readonly NextHop[]>;
  /** load balancer id -> the `fw:` or `dev:` id of the card that holds it instead of a box of its own. */
  readonly hosted: ReadonlyMap<string, string>;
  /** middle device id -> its point-to-point ends whose other side no read device holds. */
  readonly unread: ReadonlyMap<string, readonly TopologyUnreadLink[]>;
  /** Switches with no firewall and no known link: not drawn, listed in one box, found by search and in the list. */
  readonly lonely: ReadonlySet<string>;
}

/**
 * Stands between firewalls as a switch does: a switch, a fabric, or a router that was read from the device. A router only
 * path records name stays beside the middle column.
 */
export const standsAsSwitch = (d: Pick<TopologyMiddleDevice, "kind" | "evidence">) =>
  d.kind === "switch" || d.kind === "aci" || (d.kind === "router" && d.evidence === "DEVICE_READ");

/** The port a connection ends on: its gateway, or the device's "gateway unknown" port. */
export const portKey = (deviceId: string, gatewayId: string | null) => gatewayId ?? `none:${deviceId}`;

const boxKeyOf = (node: TopologyMapNode) => node.cluster_member_ref ?? node.members[0]?.device_id ?? node.node_id;

function nameOf(node: TopologyMapNode): string | null {
  const active = node.members.find((m) => m.device_id === node.active_member_device_id);
  return (active ?? node.members[0])?.hostname ?? node.members.find((m) => m.hostname)?.hostname ?? null;
}

export function buildSwitchModel(data: TopologyMapResponse, answered: TopologyMiddle): SwitchModel {
  const middle = foldCorePairs(answered);
  // A device nothing names is called by the gateway it stands for.
  const named = [...middle.devices, ...(middle.other_switches ?? [])].map((d) => (d.kind === UNKNOWN_KIND
    ? { ...d, name: `Device not known: gateway ${middle.gateways.find((g) => g.device_id === d.id)?.address ?? "UNKNOWN"}` } : d));
  const devices = new Map(named.sort((a, b) => byText(`${a.name}|${a.id}`, `${b.name}|${b.id}`)).map((d) => [d.id, d]));
  const gateways = new Map([...middle.gateways].filter((g) => devices.has(g.device_id))
    .sort((a, b) => byText(`${a.address}|${a.id}`, `${b.address}|${b.id}`)).map((g) => [g.id, g]));
  const nodes = [...data.nodes].sort((a, b) =>
    byText(`${a.context ?? ""}|${a.routing_context ?? ""}|${a.node_id}`, `${b.context ?? ""}|${b.routing_context ?? ""}|${b.node_id}`));
  const nodeById = new Map(nodes.map((n) => [n.node_id, n]));

  // A standby copy is not drawn, unless none of the units it copies is on the map: then it stays visible.
  const copies = middle.standby_copies.filter((c) => c.of_node_ids.some((id) => nodeById.has(id) && !c.node_ids.includes(id)));
  const hidden = new Set(copies.flatMap((c) => c.node_ids));
  const grouped = new Map<string, TopologyMapNode[]>();
  for (const node of nodes) {
    // A switch, router or load balancer unit that is not drawn as a middle device is never a firewall box.
    if (hidden.has(node.node_id) || node.node_kind === "ROUTER" || node.node_kind === "LOAD_BALANCER") continue;
    const key = boxKeyOf(node);
    const list = grouped.get(key);
    if (list) list.push(node); else grouped.set(key, [node]);
  }
  const keyOfNode = new Map([...grouped].flatMap(([key, list]) => list.map((n) => [n.node_id, key] as const)));

  const boxOfNode = new Map(keyOfNode);
  for (const copy of copies) {
    const key = copy.of_node_ids.map((id) => keyOfNode.get(id)).find((k) => !!k);
    if (key) for (const id of copy.node_ids) boxOfNode.set(id, key);
  }

  const standby = new Map<string, StandbyNote>();
  for (const copy of copies) {
    const names = [...new Set(copy.node_ids.map((id) => nodeById.get(id)).filter((n): n is TopologyMapNode => !!n)
      .map((n) => nameOf(n) ?? "name UNKNOWN"))].sort(byText);
    for (const id of copy.of_node_ids) {
      const key = keyOfNode.get(id);
      if (key) standby.set(key, { names, sameAddresses: copy.same_addresses, addresses: copy.addresses });
    }
  }

  const connections = new Map<string, FwConnection[]>();
  const add = (nodeId: string, connection: FwConnection) => {
    const key = keyOfNode.get(nodeId);
    if (!key) return;
    const list = connections.get(key);
    if (list) list.push(connection); else connections.set(key, [connection]);
  };
  for (const a of middle.attachments) {
    const gateway = gateways.get(a.gateway_id);
    if (!gateway) continue;
    add(a.node_id, {
      deviceId: gateway.device_id, gatewayId: gateway.id, nodeId: a.node_id, address: a.address, otherAddresses: a.other_addresses ?? [],
      interfaceName: a.interface_name, routeCount: a.route_count, defaultRoute: a.default_route, records: gateway.records,
    });
  }
  // A link no record says, only a read device's default next hop, is no permanent line: it is shown when pointed at.
  const skipped = hopOnly(middle);
  const pairs = new Map<string, DeviceLink>();
  for (const link of middle.links) {
    const networks = link.shared_networks ?? 0;
    if (!devices.has(link.a) || skipped(link)) continue;
    if (devices.has(link.b)) {
      if (link.a === link.b) continue;
      const [a, b] = [link.a, link.b].sort(byText);
      const before = pairs.get(`${a}|${b}`);
      const shared = Math.max(before?.networks ?? 0, networks);
      pairs.set(`${a}|${b}`, { a, b, records: (before?.records ?? 0) + link.records, ...(shared ? { networks: shared } : {}) });
    } else {
      const key = keyOfNode.get(link.b);
      // A link that only repeats an attachment adds no connection.
      if (key && !(connections.get(key) ?? []).some((c) => c.deviceId === link.a)) {
        add(link.b, {
          deviceId: link.a, gatewayId: null, nodeId: link.b, address: null, otherAddresses: [], interfaceName: null,
          routeCount: 0, defaultRoute: false, records: link.records,
        });
      }
    }
  }

  const nextHops = new Map<string, NextHop[]>();
  for (const h of middle.next_hops ?? []) {
    if (!devices.has(h.device_id)) continue;
    const box = h.holder_id ? keyOfNode.get(h.holder_id) ?? boxOfNode.get(h.holder_id) : undefined;
    const holder = h.holder_id && devices.has(h.holder_id) ? { kind: "device" as const, id: h.holder_id }
      : box ? { kind: "box" as const, id: box } : null;
    const list = nextHops.get(h.device_id) ?? [];
    list.push({ address: h.address, holder, isDefault: h.default });
    nextHops.set(h.device_id, list);
  }
  const segments = new Map(data.networks.map((n) => [n.segment_id, n]));
  const stands = new Map<string, Stand[]>();
  for (const s of middle.networks_of ?? []) {
    if (!devices.has(s.device_id)) continue;
    const segment = segments.get(s.network_id);
    const list = stands.get(s.device_id) ?? [];
    list.push({
      segmentId: s.network_id, network: segment?.network ?? null, address: s.address, floating: s.floating, management: !!s.management,
      nodeIds: segment?.node_ids ?? [],
    });
    stands.set(s.device_id, list);
  }
  for (const [id, list] of stands) {
    const gateways = (nextHops.get(id) ?? []).filter((h) => h.isDefault).map((h) => h.address);
    const leads = (s: Stand) => gateways.some((a) => inNetwork(a, s.network));
    list.sort((a, b) => Number(leads(b)) - Number(leads(a)) || byText(`${a.network ?? "~"}|${a.segmentId}`, `${b.network ?? "~"}|${b.segmentId}`));
  }
  // A switch, router or fabric that only stands in a network gets one line per network, to the device that holds its gateway.
  for (const [id, list] of stands) {
    if (!standsAsSwitch(devices.get(id)!) || [...pairs.values()].some((l) => l.a === id || l.b === id)
      || [...connections.values()].some((cs) => cs.some((c) => c.deviceId === id))) continue;
    for (const stand of list) {
      // The management network is not a way between two devices.
      if (stand.management) continue;
      const holder = [...gateways.values()].find((g) => g.network === stand.network && g.device_id !== id)?.device_id;
      if (!holder) continue;
      const [a, b] = [id, holder].sort(byText);
      pairs.set(`${a}|${b}`, { a, b, records: 0 });
    }
  }

  const siteOfNode = new Map([...middle.unit_sites].sort((a, b) => byText(a.site, b.site)).reverse().map((s) => [s.node_id, s.site]));
  const boxes = [...grouped].map(([key, list]): FwBox => {
    const members = new Map(list.flatMap((n) => n.members).map((m) => [m.device_id, m.hostname]));
    const named = list.map(nameOf).find((n): n is string => !!n);
    return {
      key,
      name: named ?? "Name UNKNOWN",
      vendor: list[0].vendor,
      memberNames: [...new Set([...members.values()].filter((h): h is string => !!h))].sort(byText),
      memberCount: members.size,
      deviceIds: [...members.keys()],
      clustered: members.size > 1 || list.some((n) => !!n.cluster_member_ref),
      units: list.map((n) => ({ nodeId: n.node_id, context: n.context && n.context !== "physical" ? n.context : null })),
      site: list.map((n) => siteOfNode.get(n.node_id)).filter((s): s is string => !!s).sort(byText)[0] ?? null,
      standby: standby.get(key) ?? null,
      connections: (connections.get(key) ?? []).sort((a, b) => b.routeCount - a.routeCount
        || byText(`${gateways.get(a.gatewayId ?? "")?.address ?? "~"}|${a.address ?? ""}`, `${gateways.get(b.gatewayId ?? "")?.address ?? "~"}|${b.address ?? ""}`)
        || byText(a.nodeId, b.nodeId)),
    };
  }).sort((a, b) => byText(`${a.name}|${a.key}`, `${b.name}|${b.key}`));

  const connected = new Map<string, string[]>();
  for (const box of boxes) {
    for (const id of new Set(box.connections.map((c) => c.deviceId))) {
      const list = connected.get(id);
      if (list) list.push(box.key); else connected.set(id, [box.key]);
    }
  }
  const links = [...pairs.values()].sort((x, y) => byText(`${x.a}|${x.b}`, `${y.a}|${y.b}`));
  const boxByKey = new Map(boxes.map((b) => [b.key, b]));
  const hosted = hostsOfBalancers(devices, boxByKey, boxOfNode, connected, stands, nextHops);
  const unread = new Map<string, TopologyUnreadLink[]>();
  for (const end of middle.unread_links ?? []) {
    const list = unread.get(end.device_id);
    if (list) list.push(end); else unread.set(end.device_id, [end]);
  }
  // Any link of the answer counts, also a default next hop that is drawn only when pointed at.
  const withLink = new Set([...middle.links, ...links].flatMap((l) => [l.a, l.b]));
  for (const [id, hops] of nextHops) {
    for (const h of hops) {
      if (h.holder) withLink.add(id).add(h.holder.id);
    }
  }
  for (const host of hosted.values()) withLink.add(host.slice(host.indexOf(":") + 1));
  const lonely = new Set([...devices.values()]
    .filter((d) => d.kind !== "aci" && standsAsSwitch(d) && !connected.get(d.id)?.length && !withLink.has(d.id)).map((d) => d.id));
  return { boxes, boxByKey, boxOfNode, devices, gateways, links, connected, stands, nextHops, hosted, unread, lonely };
}

/**
 * The load balancers that are a line in another card: attached by their default gateway to a switch, a fabric or a
 * firewall, or with every network they are on held by one firewall box. One that is the only way of a firewall (that
 * firewall connects to nothing but load balancers and routers) stays drawn, so that its firewall keeps its place.
 */
function hostsOfBalancers(
  devices: SwitchModel["devices"], boxByKey: SwitchModel["boxByKey"], boxOfNode: SwitchModel["boxOfNode"],
  connected: SwitchModel["connected"], stands: SwitchModel["stands"], nextHops: SwitchModel["nextHops"],
): ReadonlyMap<string, string> {
  const onlyWay = (key: string) => boxByKey.get(key)!.connections.map((c) => devices.get(c.deviceId)!)
    .every((d) => d.kind === "load_balancer" || (d.kind === "router" && !standsAsSwitch(d)));
  const out = new Map<string, string>();
  for (const device of devices.values()) {
    if (device.kind !== "load_balancer") continue;
    const routed = connected.get(device.id) ?? [];
    if (routed.some(onlyWay)) continue;
    if (device.attached_by === "DEFAULT_GATEWAY") {
      const holder = (nextHops.get(device.id) ?? []).find((h) => h.isDefault && h.holder)?.holder;
      if (holder?.kind === "device" && standsAsSwitch(devices.get(holder.id)!)) {
        out.set(device.id, `dev:${holder.id}`);
        continue;
      }
      if (holder?.kind === "box" && !routed.length) {
        out.set(device.id, `fw:${holder.id}`);
        continue;
      }
    }
    const holders = holderBoxes(device, boxByKey, boxOfNode, connected, stands);
    if (holders.length === 1) out.set(device.id, `fw:${holders[0]}`);
  }
  return out;
}

/**
 * The firewall boxes that hold a load balancer: those that connect to it or are on a network it stands in, each box once
 * however many of its units are there. When exactly one of them is in the balancer's site, a box without a site or in
 * another site does not count.
 */
function holderBoxes(
  device: TopologyMiddleDevice, boxByKey: SwitchModel["boxByKey"], boxOfNode: SwitchModel["boxOfNode"],
  connected: SwitchModel["connected"], stands: SwitchModel["stands"],
): readonly string[] {
  const all = [...new Set([...connected.get(device.id) ?? [], ...(stands.get(device.id) ?? []).flatMap((s) => s.nodeIds)
    .map((id) => boxOfNode.get(id)).filter((key): key is string => !!key)])].sort(byText);
  const here = device.site ? all.filter((key) => boxByKey.get(key)!.site === device.site) : [];
  return here.length === 1 ? here : all;
}

export const firewallHolders = (model: SwitchModel, id: string): readonly string[] =>
  holderBoxes(model.devices.get(id)!, model.boxByKey, model.boxOfNode, model.connected, model.stands);

/** Why a listed load balancer stands in no card and no box, in words. */
export function unplacedReason(model: SwitchModel, id: string): string {
  if (model.links.some((l) => l.a === id || l.b === id)) return "nothing it is linked to can be drawn beside it";
  if ((model.nextHops.get(id) ?? []).some((h) => h.isDefault)) return "its default gateway is held by nothing on the map";
  return "no network of it is on the map and no default gateway of it was read";
}

/** The load balancers held by one card (`fw:<box key>` or `dev:<device id>`), in the devices' order. */
export const balancersOn = (model: SwitchModel, host: string): readonly string[] =>
  [...model.devices.keys()].filter((id) => model.hosted.get(id) === host);

/** Whether an IPv4 address lies in a prefix; false for anything that is not IPv4. */
function inNetwork(address: string, network: string | null): boolean {
  if (!network) return false;
  const host = (text: string) => text.split("/")[0].split(".").reduce((n, part) => n * 256 + Number(part), 0);
  const size = 2 ** (32 - Number(network.split("/")[1] ?? 32));
  const a = host(address);
  const n = host(network);
  return Number.isFinite(a) && Number.isFinite(n) && Math.floor(a / size) === Math.floor(n / size);
}

// ---- names ----------------------------------------------------------------------------------------------------------

/** A device of several members by its first name and how many more: "LB-KILO-1 +1". The full name is in the card. */
export const shortName = (device: TopologyMiddleDevice) =>
  (device.members.length > 1 ? `${device.members[0]} +${device.members.length - 1}` : device.name);

/** How another box names a device: a load balancer pair in the short form, everything else in full. */
export const linkName = (device: TopologyMiddleDevice) => (device.kind === "load_balancer" ? shortName(device) : device.name);

const BREAK_AFTER = /[-_./ ]/;

/**
 * A name in at most two lines of `perLine` characters, so that it never leaves its box: broken only after a separator,
 * never inside a word, and ended with an ellipsis where it does not fit. The full text is the element's title.
 */
export function fitName(name: string, perLine: number): readonly string[] {
  const per = Math.max(4, Math.floor(perLine));
  // A trailing member count (" +1") is kept after the ellipsis.
  const short = (text: string) => {
    if (text.length <= per) return text;
    const count = / \+\d+$/.exec(text)?.[0] ?? "";
    return `${text.slice(0, Math.max(1, per - 1 - count.length))}\u2026${count}`;
  };
  if (name.length <= per) return [name];
  for (let cut = per; cut > 0; cut--) {
    if (BREAK_AFTER.test(name[cut - 1])) return [name.slice(0, cut), short(name.slice(cut))];
  }
  return [short(name)];
}

/**
 * Load balancers with nothing drawn to stand beside: no firewall on them, and no link to another kind of device or to a
 * load balancer that has one. They are listed in one closed box, never drawn loose.
 */
export function unplacedBalancers(model: SwitchModel): ReadonlySet<string> {
  const serves = (id: string) => !!model.connected.get(id)?.length;
  return new Set([...model.devices.values()].filter((d) => d.kind === "load_balancer" && !model.hosted.has(d.id)
    && !serves(d.id) && !model.stands.has(d.id) && !model.links.some((l) => {
    const other = l.a === d.id ? l.b : l.b === d.id ? l.a : null;
    return other !== null && (model.devices.get(other)!.kind !== "load_balancer" || serves(other));
  })).map((d) => d.id));
}

// ---- sites ----------------------------------------------------------------------------------------------------------

/** One site with what is drawn in it; `site` null when no record names one. */
export interface SiteGroup {
  readonly site: string | null;
  readonly boxKeys: ReadonlySet<string>;
  readonly deviceIds: ReadonlySet<string>;
}

export const SITE_UNKNOWN = "Site unknown";
export const siteWord = (site: string | null) => site ?? SITE_UNKNOWN;

/**
 * The sites, the one with the most devices first. A device without a site takes the site most of its firewalls name. A
 * firewall belongs to the site of a device it connects to: its own site when one is there, else its busiest device's.
 * Firewalls with no known middle device are in no site: they stand in their own box.
 */
export function siteGroups(model: SwitchModel): readonly SiteGroup[] {
  const siteOfDevice = new Map<string, string | null>();
  for (const device of model.devices.values()) {
    let site = device.site;
    if (!site) {
      const votes = new Map<string, number>();
      for (const key of model.connected.get(device.id) ?? []) {
        const s = model.boxByKey.get(key)!.site;
        if (s) votes.set(s, (votes.get(s) ?? 0) + 1);
      }
      if (!votes.size) {
        for (const nodeId of (model.stands.get(device.id) ?? []).flatMap((s) => s.nodeIds)) {
          const s = model.boxByKey.get(model.boxOfNode.get(nodeId) ?? "")?.site;
          if (s) votes.set(s, (votes.get(s) ?? 0) + 1);
        }
      }
      site = [...votes].sort((a, b) => b[1] - a[1] || byText(a[0], b[0]))[0]?.[0] ?? null;
    }
    siteOfDevice.set(device.id, site);
  }
  // A device that nothing else places is where its linked neighbours are, when those that have a site all agree.
  const placedBy = new Map(siteOfDevice);
  for (const [id, site] of placedBy) {
    if (site) continue;
    const around = new Set(model.links.flatMap((l) => (l.a === id ? [placedBy.get(l.b)] : l.b === id ? [placedBy.get(l.a)] : []))
      .filter((s): s is string => !!s));
    if (around.size === 1) siteOfDevice.set(id, [...around][0]);
  }
  const groups = new Map<string | null, { boxKeys: Set<string>; deviceIds: Set<string> }>();
  const group = (site: string | null) => {
    let g = groups.get(site);
    if (!g) groups.set(site, g = { boxKeys: new Set(), deviceIds: new Set() });
    return g;
  };
  const unplaced = unplacedBalancers(model);
  for (const [id, site] of siteOfDevice) {
    if (!unplaced.has(id) && !model.hosted.has(id) && !model.lonely.has(id)) group(site).deviceIds.add(id);
  }
  for (const box of model.boxes) {
    const drawn = box.connections.filter((c) => !model.hosted.has(c.deviceId));
    if (drawn.length === 0) continue;
    const here = box.site && drawn.some((c) => siteOfDevice.get(c.deviceId) === box.site);
    group(here ? box.site : siteOfDevice.get(drawn[0].deviceId) ?? null).boxKeys.add(box.key);
  }
  // A load balancer held by a card is where that card is.
  for (const [id, host] of model.hosted) {
    const at = host.slice(host.indexOf(":") + 1);
    for (const g of groups.values()) if (host.startsWith("fw:") ? g.boxKeys.has(at) : g.deviceIds.has(at)) g.deviceIds.add(id);
  }
  const size = (g: SiteGroup) => g.boxKeys.size + g.deviceIds.size;
  return [...groups].map(([site, g]) => ({ site, ...g }))
    .sort((a, b) => Number(a.site === null) - Number(b.site === null) || size(b) - size(a) || byText(a.site ?? "", b.site ?? ""));
}

// ---- words ----------------------------------------------------------------------------------------------------------

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** "switch pair", "ACI fabric": what a middle device is called. Two or more members drawn together are not called a pair. */
export function kindWord(device: SwitchDevice): string {
  if (device.core_pair) return "core pair";
  const base = device.kind === "switch" ? "switch" : device.kind === "router" ? "router"
    : device.kind === "aci" ? "ACI fabric" : device.kind === "load_balancer" ? "load balancer" : "device";
  if (device.kind === "aci" || device.members.length !== 2) return base;
  return device.shown_together ? base : `${base} pair`;
}

/** The networks of a device's links to devices that are not read, `cap` of them, the rest counted. */
export function unreadNetworks(model: SwitchModel, id: string, cap: number): string {
  const listed = (model.unread.get(id) ?? []).slice(0, cap).map((u) => u.network);
  const more = (model.devices.get(id)?.unread_links ?? 0) - listed.length;
  return [...listed, ...(more > 0 ? [`+${more} more`] : [])].join(", ");
}

/** What a core pair box stands for, wherever it is described. */
export const CORE_PAIR_BASIS = "drawn as one: the two are linked and join the same switches";

/** What hangs on a middle device: "2 switches, 15 firewalls, 3 load balancer pairs". */
export function hangsOn(model: SwitchModel, device: TopologyMiddleDevice): string {
  const linked = model.links.filter((l) => l.a === device.id || l.b === device.id)
    .map((l) => model.devices.get(l.a === device.id ? l.b : l.a)!);
  const balancers = linked.filter((d) => d.kind === "load_balancer");
  const pairs = balancers.length > 0 && balancers.every((d) => d.members.length === 2 && !d.shown_together);
  const fabrics = linked.filter((d) => d.kind === "aci").length;
  const members = device.members.length;
  const memberNoun = device.kind === "switch" ? ["switch", "switches"] : device.kind === "router" ? ["router", "routers"]
    : device.kind === "load_balancer" ? ["load balancer", "load balancers"] : ["device", "devices"];
  return [
    members > 1 ? plural(members, memberNoun[0], memberNoun[1]) : null,
    plural(model.connected.get(device.id)?.length ?? 0, "firewall"),
    balancers.length ? plural(balancers.length, pairs ? "load balancer pair" : "load balancer") : null,
    fabrics ? plural(fabrics, "ACI fabric") : null,
  ].filter(Boolean).join(", ");
}

/** The short form of an address at a firewall's end of a line: ".139". An address that is not IPv4 is shown as it came. */
export function shortAddress(address: string | null): string {
  if (!address) return "?";
  const host = address.split("/")[0];
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? host.slice(host.lastIndexOf(".")) : host;
}

/** The addresses of one box towards one device, those on the drawn port first, each once. */
export function addressesTowards(box: FwBox, deviceId: string, port: string): readonly (string | null)[] {
  const mine = box.connections.filter((c) => c.deviceId === deviceId);
  const ordered = [...mine.filter((c) => portKey(deviceId, c.gatewayId) === port), ...mine.filter((c) => portKey(deviceId, c.gatewayId) !== port)];
  const seen = [...new Set(ordered.map((c) => c.address).filter((a): a is string => !!a))];
  return seen.length ? seen : [null];
}

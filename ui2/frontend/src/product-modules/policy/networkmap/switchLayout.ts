/**
 * Where the simple Network map's boxes, ports and lines go. Pure, no drawing code: the same model, site and width give
 * the same places, whatever order the data arrived in.
 *
 * From the top: the middle devices with an outside gateway and the gateways no device is known for; the firewalls that hang on them; the middle device with the
 * most firewalls; the firewalls that hang only on it; then the other switches and ACI fabrics with their own firewalls.
 * A site with a core pair (`corePair.ts`) has it in the middle at full width, and directly under it in one row the
 * switches and fabrics joined to it, each with its firewalls, the core's own firewalls in a column of that row; the drawing
 * grows wider rather than wrap that row. What has no link to the core stands after it.
 * Load balancers stand left, beside what they serve (those with nothing drawn to stand beside are only listed), routers
 * and the other sites right. Every box keeps the frame's margin. A connection that would need a line across a box is a
 * mark naming it instead. A row that wraps repeats its port as a rail fed from the box's side, so that no line crosses
 * a box.
 */
import {
  UNKNOWN_KIND, byText, firewallHolders, linkName, portKey, siteGroups, siteWord, unplacedBalancers, type FwBox, type SiteGroup, type SwitchModel,
} from "./switchModel";

export const CARD_WIDTH = 136;
export const CARD_HEIGHT = 96;
export const PORT_HEIGHT = 22;
export const DEVICE_HEIGHT = 72;
export const SIDE_WIDTH = 150;
export const RIGHT_WIDTH = 204;
export const SIDE_HEIGHT = 66;
export const PITCH = 150;
const CARD_GAP = PITCH - CARD_WIDTH;
/** Free strip on each side inside a column of cards: the lines that feed a wrapped row run there. */
const GUTTER = 18;
/** From a port to its card: the firewall's own address stands on this stretch. */
const STEM = 58;
const ROW_GAP = 22;
const CHANNEL = 44;
const SIDE_GAP = 36;
const GROUP_GAP = 16;
const TOP_MARGIN = 20;
/** The frame's margin: nothing is drawn nearer to the left or right edge. */
export const MARGIN = 16;
const BLOCK_MIN = 282;
const NAMING_WIDTH = 440;
/** A port reaches a little past its cards, so that an address fits on a port of one card. */
export const PORT_REACH = 6;
const MIN_MAIN = 2 * PITCH + 2 * GUTTER;
/** In the row under a core pair a column of firewalls gets another card beside it before it grows past this many. */
const CORE_ROW_DEPTH = 6;
/** A box of that row is not widened past this. */
const CORE_ROW_WIDEST = 520;
const columnWidth = (columns: number) => columns * PITCH - CARD_GAP + 2 * GUTTER;

export type Tone = "outside" | "inside" | "aci" | "lb" | "plain";

export interface Rect { readonly x: number; readonly y: number; readonly width: number; readonly height: number }

export interface PlacedDevice extends Rect {
  readonly id: string;
  /** Gateways of this device no line ends on: shown inside its box. */
  readonly extraPorts: readonly string[];
  /** Linked devices no line is drawn to. */
  readonly linkedTo: readonly string[];
  /** The firewalls on this device when none of them hangs under it, so that its box is not empty. */
  readonly elsewhere: readonly string[];
}
export interface PlacedPort extends Rect {
  readonly id: string;
  /** The gateway's id, or `none:<device>` for a connection without a gateway address. */
  readonly port: string;
  readonly deviceId: string;
  readonly tone: Tone;
  /** A port repeated for a wrapped row. */
  readonly rail: boolean;
}
export interface PlacedFirewall extends Rect {
  readonly key: string;
  /** Devices this firewall also connects to where no line could be drawn. */
  readonly alsoOn: readonly string[];
}
export interface PlacedSide extends Rect {
  readonly id: string;
  readonly kind: "load_balancer" | "router";
  readonly deviceIds: readonly string[];
  /** Set for the one box of a network's load balancers: the network's prefix, or "network UNKNOWN". */
  readonly network?: string;
  /** Set for a box that stands in a row of firewall cards: the holding firewalls no line reaches, by name. */
  readonly alsoOn?: readonly string[];
}
export interface PlacedSite extends Rect {
  readonly site: string | null;
  readonly firewalls: number;
  /** Devices of the open site linked into this one without a drawn line. */
  readonly linkedFrom: readonly string[];
}
export interface PlacedLine {
  readonly id: string;
  /** A path of horizontal and vertical stretches. */
  readonly points: readonly (readonly [number, number])[];
  readonly tone: Tone;
  /** The ids of the boxes the line starts and ends on. */
  readonly ends: readonly string[];
  /** Lit when all of these are, and one of `any` when that is not empty. Ids are `dev:`, `fw:` and `gw:`. */
  readonly needs: readonly string[];
  readonly any: readonly string[];
  /** A link between two middle devices that share this many networks, when more than one. */
  readonly count?: number;
  /** The two middle devices of a link line. */
  readonly link?: { readonly a: string; readonly b: string };
  /** A link whose two boxes are not neighbours: it runs round the others, and each end names the other side. */
  readonly routed?: boolean;
  /** Drawn only while one of these middle devices is pointed at or kept. */
  readonly whilePointed?: readonly string[];
}
export interface PlacedPill {
  readonly id: string;
  readonly x: number;
  readonly y: number;
  readonly boxKey: string;
  readonly deviceId: string;
  readonly port: string;
  readonly tone: Tone;
}
export interface SwitchLayout {
  readonly width: number;
  readonly height: number;
  readonly site: string | null;
  readonly sites: readonly SiteGroup[];
  readonly devices: readonly PlacedDevice[];
  readonly ports: readonly PlacedPort[];
  readonly firewalls: readonly PlacedFirewall[];
  readonly sides: readonly PlacedSide[];
  /** Load balancers with nothing drawn here to stand beside: listed under the drawing, not drawn. */
  readonly unplaced: readonly string[];
  /** Switches without a firewall or a known link, of every site: listed under the drawing, not drawn. */
  readonly lonely: readonly string[];
  readonly closedSites: readonly PlacedSite[];
  readonly lines: readonly PlacedLine[];
  readonly pills: readonly PlacedPill[];
}

/** A firewall in its column: the device it hangs on from above, the one below, and a device under it to try a line to. */
interface Hung {
  readonly box: FwBox;
  readonly upper: string;
  readonly lower: string | null;
  readonly below: string | null;
  readonly also: string[];
  /** Boxes of load balancers that stand between this firewall and another: each takes the slot right of the card. */
  readonly between?: Between[];
}

/** The load balancers of one network that two or more firewalls hold. */
interface Between {
  readonly id: string;
  readonly ids: readonly string[];
  readonly network: string;
  readonly holders: readonly string[];
}

/** One place in a row: a firewall's card, or a box of load balancers between two. */
type Slot = { readonly hung: Hung } | { readonly between: Between };

const slotCount = (hung: readonly Hung[]) => hung.reduce((n, h) => n + 1 + (h.between?.length ?? 0), 0);

/** The rows of a column: a firewall, its boxes and the partner that follows it stay in one row where they fit. */
function slotRows(hung: readonly Hung[], columns: number): Slot[][] {
  const units: Slot[][] = [];
  let joined = false;
  hung.forEach((h, i) => {
    const slots: Slot[] = [{ hung: h }, ...(h.between ?? []).map((between) => ({ between }))];
    if (joined) units[units.length - 1].push(...slots);
    else units.push(slots);
    const next = hung[i + 1];
    joined = !!next && !!h.between?.some((b) => b.holders.includes(next.box.key));
  });
  const rows: Slot[][] = [];
  for (const unit of units) {
    const last = rows[rows.length - 1];
    if (last && last.length + unit.length <= columns) { last.push(...unit); continue; }
    for (let k = 0; k < unit.length; k += columns) rows.push(unit.slice(k, k + columns));
  }
  return rows;
}

interface Draft {
  ports: PlacedPort[];
  lines: PlacedLine[];
  pills: PlacedPill[];
  firewalls: (PlacedFirewall & { readonly alsoOn: string[] })[];
  /** Load balancer boxes in the rows of cards. */
  between: { readonly box: PlacedSide; readonly holders: readonly string[] }[];
  /** Lines from a column's last row down to the device below, finished when that device's height is known. */
  down: { card: Rect; hung: Hung; group: number }[];
}

const outsidePort = (model: SwitchModel, port: string) => model.gateways.get(port)?.outside === true;

export function toneOf(model: SwitchModel, deviceId: string, port: string | null): Tone {
  const kind = model.devices.get(deviceId)?.kind;
  if (port && outsidePort(model, port)) return "outside";
  return kind === "aci" ? "aci" : kind === "load_balancer" ? "lb" : "inside";
}

/** The port of a box's busiest connection to a device. */
const primaryPort = (box: FwBox, deviceId: string) =>
  portKey(deviceId, box.connections.find((c) => c.deviceId === deviceId)?.gatewayId ?? null);

const portOrder = (model: SwitchModel, box: FwBox, deviceId: string | null) =>
  deviceId ? model.gateways.get(primaryPort(box, deviceId))?.address ?? "~" : "~~";

/** Neighbouring cards of one row that hang on the same port, as one bar each. */
function runs(cards: readonly { x: number; port: string }[]): { port: string; left: number; right: number; centres: number[] }[] {
  const out: { port: string; left: number; right: number; centres: number[] }[] = [];
  for (const card of cards) {
    const last = out[out.length - 1];
    if (last && last.port === card.port) {
      last.right = card.x + CARD_WIDTH;
      last.centres.push(card.x + CARD_WIDTH / 2);
    } else out.push({ port: card.port, left: card.x, right: card.x + CARD_WIDTH, centres: [card.x + CARD_WIDTH / 2] });
  }
  return out;
}

const barOf = (run: { readonly left: number; readonly right: number }, y: number): Rect =>
  ({ x: run.left - PORT_REACH, y, width: run.right - run.left + 2 * PORT_REACH, height: PORT_HEIGHT });

/**
 * The cards under one device, `columns` in a row. Returns the bottom of what was placed.
 * The first row hangs on the device's own bottom edge; a later row on a rail fed down the left gutter. A card that also
 * connects to the device below goes straight down from the last row, else by a rail fed down the right gutter.
 */
function hangColumn(model: SwitchModel, draft: Draft, hung: readonly Hung[], at: {
  readonly x: number; readonly width: number; readonly top: number; readonly columns: number; readonly group: number;
}, pendingRails: ((lowerTop: number) => void)[]): number {
  let bottom = at.top;
  const inner = at.width - 2 * GUTTER;
  const rows = slotRows(hung, at.columns);
  for (let k = 0; k < rows.length; k++) {
    const row = rows[k];
    const last = k === rows.length - 1;
    const rowWidth = row.length * PITCH - CARD_GAP;
    const start = at.x + GUTTER + Math.max(0, (inner - rowWidth) / 2);
    const railY = k === 0 ? at.top - PORT_HEIGHT / 2 : bottom + ROW_GAP;
    const portBottom = railY + PORT_HEIGHT;
    const cardY = portBottom + STEM;
    const cards = row.flatMap((slot, i) => ("hung" in slot
      ? [{ hung: slot.hung, x: start + i * PITCH, port: primaryPort(slot.hung.box, slot.hung.upper) }] : []));
    row.forEach((slot, i) => {
      if (!("between" in slot)) return;
      const { id, ids, network, holders } = slot.between;
      draft.between.push({
        holders,
        box: { id, kind: "load_balancer", deviceIds: ids, network, x: start + i * PITCH, y: cardY, width: CARD_WIDTH, height: CARD_HEIGHT },
      });
    });
    for (const run of runs(cards)) {
      const upper = cards[0].hung.upper;
      const tone = toneOf(model, upper, run.port);
      const id = `port:${upper}:${run.port}:${at.group}:${k}:${run.left}`;
      draft.ports.push({ id, port: run.port, deviceId: upper, tone, rail: k > 0, ...barOf(run, railY) });
      if (k > 0) {
        const feed = at.x + GUTTER / 2;
        const over = railY - 8;
        const centre = run.centres[0];
        draft.lines.push({
          id: `feed:${id}`, tone, ends: [`dev:${upper}`, id], needs: [`dev:${upper}`], any: [`gw:${run.port}`],
          points: [[feed, at.top], [feed, over], [centre, over], [centre, railY]],
        });
      }
    }
    const underRail: { x: number; port: string; key: string; device: string }[] = [];
    for (const card of cards) {
      const { box, upper, lower } = card.hung;
      const centre = card.x + CARD_WIDTH / 2;
      const tone = toneOf(model, upper, card.port);
      const rect = { x: card.x, y: cardY, width: CARD_WIDTH, height: CARD_HEIGHT };
      draft.firewalls.push({ key: box.key, alsoOn: card.hung.also, ...rect });
      draft.lines.push({
        id: `up:${box.key}`, tone, ends: [`fw:${box.key}`, `dev:${upper}`], needs: [`dev:${upper}`, `fw:${box.key}`, `gw:${card.port}`], any: [],
        points: [[centre, portBottom], [centre, cardY]],
      });
      draft.pills.push({ id: `pill:${box.key}:${upper}`, x: centre, y: cardY - 16, boxKey: box.key, deviceId: upper, port: card.port, tone });
      if (lower) {
        const port = primaryPort(box, lower);
        if (last) draft.down.push({ card: rect, hung: card.hung, group: at.group });
        else underRail.push({ x: card.x, port, key: box.key, device: lower });
      }
    }
    bottom = cardY + CARD_HEIGHT;
    if (underRail.length) {
      const y = bottom + STEM;
      for (const run of runs(underRail)) {
        const device = underRail[0].device;
        const tone = toneOf(model, device, run.port);
        const id = `port:${device}:${run.port}:${at.group}:${k}:under:${run.left}`;
        draft.ports.push({ id, port: run.port, deviceId: device, tone, rail: true, ...barOf(run, y) });
        const feed = at.x + at.width - GUTTER / 2;
        const under = y + PORT_HEIGHT + 8;
        const centre = run.centres[run.centres.length - 1];
        pendingRails.push((lowerTop) => draft.lines.push({
          id: `feed:${id}`, tone, ends: [id, `dev:${device}`], needs: [`dev:${device}`], any: [`gw:${run.port}`],
          points: [[centre, y + PORT_HEIGHT], [centre, under], [feed, under], [feed, lowerTop]],
        }));
      }
      for (const card of underRail) {
        const centre = card.x + CARD_WIDTH / 2;
        const tone = toneOf(model, card.device, card.port);
        draft.lines.push({
          id: `down:${card.key}`, tone, ends: [`fw:${card.key}`, `dev:${card.device}`], needs: [`dev:${card.device}`, `fw:${card.key}`, `gw:${card.port}`], any: [],
          points: [[centre, bottom], [centre, y]],
        });
        draft.pills.push({ id: `pill:${card.key}:${card.device}`, x: centre, y: bottom + 16, boxKey: card.key, deviceId: card.device, port: card.port, tone });
      }
      bottom = y + PORT_HEIGHT;
    }
  }
  return bottom;
}

/** Columns for the groups that stand side by side under the top devices: each at least two when there is room. */
function shareColumns(counts: readonly number[], columns: number): number[] {
  const least = columns >= 2 * counts.length ? 2 : 1;
  const out = counts.map(() => least);
  let left = columns - least * counts.length;
  while (left > 0) {
    let best = -1;
    let need = 1;
    counts.forEach((n, i) => {
      if (n > out[i] && n / out[i] > need) { best = i; need = n / out[i]; }
    });
    if (best < 0) break;
    out[best] += 1;
    left -= 1;
  }
  return out;
}

export function layoutSwitches(model: SwitchModel, options: { readonly width: number; readonly site?: string | null }): SwitchLayout {
  const sites = siteGroups(model);
  const open = sites.find((s) => s.site === options.site) ?? sites[0] ?? { site: null, boxKeys: new Set<string>(), deviceIds: new Set<string>() };
  const devices = [...model.devices.values()].filter((d) => open.deviceIds.has(d.id) && !model.hosted.has(d.id));
  const here = new Set(devices.map((d) => d.id));
  const boxes = model.boxes.filter((b) => open.boxKeys.has(b.key));
  const name = (id: string) => linkName(model.devices.get(id)!);
  const nameFrom = (id: string) => {
    if (here.has(id)) return name(id);
    const site = sites.find((s) => s.deviceIds.has(id));
    return `${name(id)} (${siteWord(site?.site ?? null)})`;
  };

  // ---- what each device is here ----
  // A load balancer held by a card has no line, no port and no mark of its own.
  const towards = (box: FwBox) => [...new Set(box.connections.map((c) => c.deviceId))].filter((id) => here.has(id));
  const fwCount = new Map(devices.map((d) => [d.id, boxes.filter((b) => towards(b).includes(d.id)).length]));
  const balancerOrRouter = (id: string) => ["load_balancer", "router"].includes(model.devices.get(id)!.kind);
  const outside = (id: string) => [...model.gateways.values()].some((g) => g.device_id === id && g.outside);
  // A load balancer or router that is the only way of some firewall is drawn with its firewalls, not at the side.
  const promoted = new Set(boxes.map(towards).filter((ids) => ids.length && ids.every(balancerOrRouter)).map((ids) => ids[0]));
  const side = (id: string) => balancerOrRouter(id) && !promoted.has(id)
    && !(model.devices.get(id)!.kind === "router" && outside(id) && fwCount.get(id)! > 0);
  const byFirewalls = (a: string, b: string) => fwCount.get(b)! - fwCount.get(a)! || byText(`${name(a)}|${a}`, `${name(b)}|${b}`);
  const unnamed = (id: string) => model.devices.get(id)!.kind === UNKNOWN_KIND;
  const neighbours = (id: string) => model.links.filter((l) => l.a === id || l.b === id)
    .map((l) => ({ id: l.a === id ? l.b : l.a, records: l.records }))
    .sort((a, b) => b.records - a.records || byText(a.id, b.id));
  const switching = (id: string) => ["switch", "aci"].includes(model.devices.get(id)!.kind);
  /** How many switches and fabrics drawn here a switch or fabric joins; two or more make it one that stands between. */
  const joins = (id: string) => {
    const n = switching(id) ? neighbours(id).filter((other) => here.has(other.id) && switching(other.id)).length : 0;
    return n >= 2 ? n : 0;
  };
  /** The core pair that joins the most here; it stands in the middle even with an outside gateway of its own. */
  const pairCore = devices.map((d) => d.id).filter((id) => model.devices.get(id)!.core_pair && joins(id) > 0)
    .sort((a, b) => joins(b) - joins(a) || byFirewalls(a, b))[0] ?? null;
  let tops = devices.map((d) => d.id).filter((id) => id !== pairCore && !side(id) && (outside(id) || unnamed(id)) && fwCount.get(id)! > 0
    && model.devices.get(id)!.kind !== "load_balancer").sort(byFirewalls);

  const pairs: [string, string][] = [];

  // ---- columns and widths ----
  const otherSites = sites.filter((s) => s !== open);
  const balancers = devices.filter((d) => d.kind === "load_balancer" && side(d.id));
  const routers = devices.filter((d) => d.kind === "router" && side(d.id));
  const hasLeft = balancers.length > 0;
  const hasRight = routers.length > 0 || otherSites.length > 0;
  const mainX = MARGIN + (hasLeft ? SIDE_WIDTH + SIDE_GAP : 0);
  const rightSpace = hasRight ? RIGHT_WIDTH + SIDE_GAP + 8 : 40;
  let mainWidth = Math.max(options.width - mainX - rightSpace - MARGIN, MIN_MAIN);
  const columnsIn = (width: number) => Math.max(1, Math.floor((width - 2 * GUTTER + CARD_GAP) / PITCH));
  let columns = columnsIn(mainWidth);
  tops = tops.slice(0, Math.max(1, Math.floor((mainWidth + GROUP_GAP) / (PITCH + 2 * GUTTER - CARD_GAP + GROUP_GAP))));
  const rest = devices.map((d) => d.id).filter((id) => !tops.includes(id) && !side(id));
  const core = pairCore ?? [...rest].filter((id) => fwCount.get(id)! > 0 || joins(id) > 0)
    .sort((a, b) => Number(unnamed(a)) - Number(unnamed(b)) || Number(balancerOrRouter(a)) - Number(balancerOrRouter(b))
      || joins(b) - joins(a) || byFirewalls(a, b))[0] ?? null;
  const bottoms = rest.filter((id) => id !== core).sort(byFirewalls);

  // ---- which firewall hangs where ----
  const attachedBalancer = (box: FwBox) => towards(box).some((id) => side(id) && model.devices.get(id)!.kind === "load_balancer");
  const topGroups = new Map(tops.map((id) => [id, [] as Hung[]]));
  const coreHung: Hung[] = [];
  const bottomHung = new Map(bottoms.map((id) => [id, [] as Hung[]]));
  for (const box of boxes) {
    const mine = towards(box);
    const foreign = [...new Set(box.connections.map((c) => c.deviceId))].filter((id) => !here.has(id) && !model.hosted.has(id));
    const also = (drawn: readonly (string | null)[]) => [...mine.filter((id) => !drawn.includes(id) && !side(id)), ...foreign,
      ...mine.filter((id) => side(id))];
    const top = mine.find((id) => topGroups.has(id));
    if (top) {
      const lower = core && mine.includes(core) ? core : null;
      topGroups.get(top)!.push({ box, upper: top, lower, below: null, also: also([top, lower]) });
    } else if (core && mine.includes(core)) {
      const below = mine.find((id) => bottomHung.has(id)) ?? null;
      coreHung.push({ box, upper: core, lower: null, below, also: also([core]) });
    } else {
      const primary = mine.find((id) => bottomHung.has(id));
      if (primary) bottomHung.get(primary)!.push({ box, upper: primary, lower: null, below: null, also: also([primary]) });
    }
  }

  // ---- load balancers between two firewalls take a slot beside one of them, a partner of the same column next to it ----
  const onNetwork = new Map<string, { network: string | null; nodeIds: readonly string[]; ids: string[] }>();
  for (const d of balancers) {
    const home = model.stands.get(d.id)?.[0];
    if (!home) continue;
    const group = onNetwork.get(home.segmentId) ?? { network: home.network, nodeIds: home.nodeIds, ids: [] };
    group.ids.push(d.id);
    onNetwork.set(home.segmentId, group);
  }
  const columnsOfCards = [...topGroups.values(), coreHung, ...bottomHung.values()];
  for (const [segmentId, group] of onNetwork) {
    const holders = [...new Set(group.ids.flatMap((id) => firewallHolders(model, id)))].sort(byText);
    if (holders.length < 2) continue;
    // The column with most of the holders.
    const mine = (list: readonly Hung[]) => list.filter((h) => holders.includes(h.box.key));
    const list = [...columnsOfCards].sort((a, b) => mine(b).length - mine(a).length)[0];
    const [first, second] = mine(list);
    if (!first) continue;
    const box = { id: `side:lb:net:${segmentId}`, ids: group.ids, network: group.network ?? "network UNKNOWN", holders };
    const host = list[list.indexOf(first)];
    list[list.indexOf(first)] = { ...host, between: [...(host.between ?? []), box] };
    onNetwork.delete(segmentId);
    if (second) pairs.push([first.box.key, second.box.key]);
  }
  /** The partner of a box is moved next to it, after the sorting of its column. */
  const together = (list: Hung[]) => {
    for (const [a, b] of pairs) {
      const from = list.findIndex((h) => h.box.key === b);
      if (from < 0 || !list.some((h) => h.box.key === a)) continue;
      const [partner] = list.splice(from, 1);
      list.splice(list.findIndex((h) => h.box.key === a) + 1, 0, partner);
    }
    return list;
  };

  // ---- the one row under a core pair: what is joined to it, and last the core's own firewalls (`id` null) ----
  const joined = pairCore ? bottoms.filter((id) => neighbours(pairCore).some((n) => n.id === id)) : [];
  const coreRow = (pairCore ? [...joined, ...(coreHung.length ? [null] : [])] : []).map((id) => {
    const count = slotCount(id === null ? coreHung : bottomHung.get(id)!);
    const cols = Math.max(1, Math.ceil(count / CORE_ROW_DEPTH));
    return { id, count, cols, x: 0, width: columnWidth(cols) };
  });
  if (coreRow.length) {
    const used = () => coreRow.reduce((sum, item) => sum + item.width, GROUP_GAP * (coreRow.length - 1));
    mainWidth = Math.max(mainWidth, used());
    columns = columnsIn(mainWidth);
    // Room that is left goes first to more cards beside each other where a column is deepest, then to the boxes' names.
    while (mainWidth - used() >= PITCH) {
      const deepest = coreRow.filter((i) => i.count > i.cols).sort((a, b) => b.count / b.cols - a.count / a.cols)[0];
      if (!deepest) break;
      deepest.cols += 1;
      deepest.width += PITCH;
    }
    const spare = Math.floor((mainWidth - used()) / coreRow.length);
    let x = mainX;
    for (const item of coreRow) {
      item.width += Math.max(0, Math.min(spare, CORE_ROW_WIDEST - item.width));
      item.x = x;
      x += item.width + GROUP_GAP;
    }
  }

  const draft: Draft = { ports: [], lines: [], pills: [], firewalls: [], between: [], down: [] };
  const placedDevices = new Map<string, Rect>();
  const rails: ((lowerTop: number) => void)[] = [];

  // ---- the top devices and their firewalls ----
  let y = TOP_MARGIN;
  const groupColumns = shareColumns(tops.map((id) => slotCount(topGroups.get(id)!)), Math.floor(
    (mainWidth - tops.length * (2 * GUTTER - CARD_GAP) - GROUP_GAP * Math.max(0, tops.length - 1)) / PITCH));
  let groupX = mainX;
  let topBottom = y;
  let coreTop = 0;
  tops.forEach((id, i) => {
    const width = i === tops.length - 1 ? mainX + mainWidth - groupX : groupColumns[i] * PITCH - CARD_GAP + 2 * GUTTER;
    placedDevices.set(id, { x: groupX, y, width, height: DEVICE_HEIGHT });
    const hung = topGroups.get(id)!.sort((a, b) => Number(attachedBalancer(b.box)) - Number(attachedBalancer(a.box))
      || byText(portOrder(model, a.box, a.lower), portOrder(model, b.box, b.lower))
      || byText(portOrder(model, a.box, id), portOrder(model, b.box, id))
      || byText(`${a.box.name}|${a.box.key}`, `${b.box.name}|${b.box.key}`));
    topBottom = Math.max(topBottom, hangColumn(model, draft, together(hung), {
      x: groupX, width, top: y + DEVICE_HEIGHT, columns: Math.max(1, groupColumns[i]), group: i,
    }, rails));
    groupX += width + GROUP_GAP;
  });

  // ---- the core device and the firewalls that hang only on it ----
  let bottom = tops.length ? topBottom : TOP_MARGIN - CHANNEL;
  if (core) {
    coreTop = tops.length ? topBottom + STEM + PORT_HEIGHT / 2 : TOP_MARGIN;
    placedDevices.set(core, { x: mainX, y: coreTop, width: mainWidth, height: DEVICE_HEIGHT });
    for (const finish of rails) finish(coreTop);
    for (const group of [...new Set(draft.down.map((d) => d.group))]) {
      const lastRow = draft.down.filter((d) => d.group === group)
        .map((d) => ({ x: d.card.x, port: primaryPort(d.hung.box, core), key: d.hung.box.key, bottom: d.card.y + d.card.height }));
      const barY = coreTop - PORT_HEIGHT / 2;
      for (const run of runs(lastRow)) {
        draft.ports.push({
          id: `port:${core}:${run.port}:${group}:down:${run.left}`, port: run.port, deviceId: core, tone: toneOf(model, core, run.port), rail: false,
          ...barOf(run, barY),
        });
      }
      for (const card of lastRow) {
        const centre = card.x + CARD_WIDTH / 2;
        const tone = toneOf(model, core, card.port);
        draft.lines.push({
          id: `down:${card.key}`, tone, ends: [`fw:${card.key}`, `dev:${core}`], needs: [`dev:${core}`, `fw:${card.key}`, `gw:${card.port}`], any: [],
          points: [[centre, card.bottom], [centre, barY]],
        });
        draft.pills.push({ id: `pill:${card.key}:${core}`, x: centre, y: card.bottom + 16, boxKey: card.key, deviceId: core, port: card.port, tone });
      }
    }
    // Those with a device below come last, so that they stand in the last row.
    const wrapped = slotCount(coreHung) > columns;
    coreHung.sort((a, b) => (wrapped ? Number(!!a.below) - Number(!!b.below) : 0)
      || byText(portOrder(model, a.box, core), portOrder(model, b.box, core))
      || byText(`${a.below ?? ""}|${a.box.name}|${a.box.key}`, `${b.below ?? ""}|${b.box.name}|${b.box.key}`));
    together(coreHung);
    bottom = pairCore ? coreTop + DEVICE_HEIGHT : Math.max(coreTop + DEVICE_HEIGHT, hangColumn(model, draft, coreHung, {
      x: mainX, width: mainWidth, top: coreTop + DEVICE_HEIGHT, columns, group: tops.length,
    }, rails));
  }

  // ---- the other switches and fabrics, each with its firewalls ----
  const cardOf = new Map(draft.firewalls.map((f) => [f.key, f]));
  const lastRow = new Set((slotRows(coreHung, columns).at(-1) ?? []).flatMap((s) => ("hung" in s ? [s.hung] : [])));
  const parents = new Map<string, Hung[]>();
  // Under a core pair the card names its second device; no line runs from the core's column into another box.
  coreHung.forEach((h) => {
    if (!h.below || pairCore) return;
    if (!lastRow.has(h)) { h.also.unshift(h.below); return; }
    const list = parents.get(h.below);
    if (list) list.push(h); else parents.set(h.below, [h]);
  });
  const centreOf = (h: Hung) => cardOf.get(h.box.key)!.x + CARD_WIDTH / 2;
  const blockColumns = (id: string) => Math.max(1, Math.min(slotCount(bottomHung.get(id)!), bottoms.length > 1 ? Math.min(3, columns) : columns));
  /** Room for the box's own name in two lines, so that a fabric's title is not cut. */
  const titleWidth = (id: string) => Math.min(520, 130 + Math.ceil(model.devices.get(id)!.name.length / 2) * 11
    + ([...model.gateways.values()].filter((g) => g.device_id === id).length > 1 ? 110 : 0));
  /** A device with no firewall under it names them in its box, which needs the room. */
  const blockWidth = (id: string) => Math.min(mainWidth, Math.max(BLOCK_MIN, blockColumns(id) * PITCH - CARD_GAP + 2 * GUTTER, titleWidth(id),
    bottomHung.get(id)!.length === 0 && model.connected.get(id)?.length ? NAMING_WIDTH : 0));
  const rows: { id: string; x: number; width: number }[][] = [coreRow.flatMap(({ id, x, width }) => (id ? [{ id, x, width }] : []))];
  /** The first row another box may be packed into. */
  const firstPacked = pairCore ? 1 : 0;
  const parented = bottoms.filter((id) => parents.has(id))
    .sort((a, b) => centreOf(parents.get(a)![0]) - centreOf(parents.get(b)![0]) || byText(a, b));
  const loose = bottoms.filter((id) => !parents.has(id) && !joined.includes(id));
  let cursor = mainX;
  parented.forEach((id, i) => {
    const centre = centreOf(parents.get(id)![0]);
    const width = blockWidth(id);
    // Centred under its firewall, moved left where the next one needs the room, never off the line from above.
    const next = i + 1 < parented.length ? centreOf(parents.get(parented[i + 1])![0]) : Number.POSITIVE_INFINITY;
    const wanted = Math.min(centre - width / 2, mainX + mainWidth - width, next - 8 - GROUP_GAP - width);
    const x = Math.max(cursor, wanted, Math.min(centre - width + 16, mainX + mainWidth - width));
    if (x + width > mainX + mainWidth) { loose.push(id); return; }
    rows[0].push({ id, x, width });
    cursor = x + width + GROUP_GAP;
  });
  for (const id of loose) {
    const width = blockWidth(id);
    let placed = false;
    for (let r = firstPacked; r < rows.length && !placed; r++) {
      let x = mainX;
      for (const other of [...rows[r]].sort((a, b) => a.x - b.x)) {
        if (x + width + GROUP_GAP <= other.x) break;
        x = Math.max(x, other.x + other.width + GROUP_GAP);
      }
      if (x + width <= mainX + mainWidth) { rows[r].push({ id, x, width }); placed = true; }
    }
    if (!placed) rows.push([{ id, x: mainX, width }]);
  }
  const rowOf = new Map<string, number>();
  let group = tops.length + 1;
  const own = coreRow.find((item) => item.id === null);
  const ownBottom = own ? hangColumn(model, draft, coreHung, {
    x: own.x, width: own.width, top: coreTop + DEVICE_HEIGHT, columns: own.cols, group: tops.length,
  }, rails) : 0;
  if (!joined.length) bottom = Math.max(bottom, ownBottom);
  let rowTop = bottom + CHANNEL;
  rows.filter((row) => row.length).forEach((row, r) => {
    let rowBottom = Math.max(rowTop + DEVICE_HEIGHT, r === 0 && joined.length ? ownBottom : 0);
    for (const block of [...row].sort((a, b) => a.x - b.x)) {
      rowOf.set(block.id, r);
      placedDevices.set(block.id, { x: block.x, y: rowTop, width: block.width, height: DEVICE_HEIGHT });
      const hung = bottomHung.get(block.id)!.sort((a, b) => byText(portOrder(model, a.box, block.id), portOrder(model, b.box, block.id))
        || byText(`${a.box.name}|${a.box.key}`, `${b.box.name}|${b.box.key}`));
      rowBottom = Math.max(rowBottom, hangColumn(model, draft, together(hung), {
        x: block.x, width: block.width, top: rowTop + DEVICE_HEIGHT,
        columns: coreRow.find((item) => item.id === block.id)?.cols ?? blockColumns(block.id), group: group++,
      }, rails));
    }
    bottom = rowBottom;
    rowTop = rowBottom + CHANNEL;
  });

  // The second connection of a firewall that hangs only on the core: straight down when its device stands under it.
  for (const [device, list] of parents) {
    const at = placedDevices.get(device)!;
    for (const h of list) {
      const card = cardOf.get(h.box.key)!;
      const centre = centreOf(h);
      if (rowOf.get(device) !== 0 || centre < at.x + 8 || centre > at.x + at.width - 8) { h.also.unshift(device); continue; }
      const port = primaryPort(h.box, device);
      const tone = toneOf(model, device, port);
      draft.lines.push({
        id: `below:${h.box.key}`, tone, ends: [`fw:${h.box.key}`, `dev:${device}`], needs: [`dev:${device}`, `fw:${h.box.key}`, `gw:${port}`], any: [],
        points: [[centre, card.y + CARD_HEIGHT], [centre, at.y]],
      });
      draft.pills.push({ id: `pill:${h.box.key}:${device}`, x: centre, y: card.y + CARD_HEIGHT + 16, boxKey: h.box.key, deviceId: device, port, tone });
    }
  }

  // ---- links between middle devices: one line for each linked pair that is drawn here ----
  const mainRight = mainX + mainWidth;
  const lane = mainRight + 16;
  /** An x at which a straight line from the lower edge of one box to the upper edge of another crosses no box. */
  const straight = (one: Rect, two: Rect): number | null => {
    const from = one.y + one.height;
    const left = Math.max(one.x, two.x) + 16;
    const right = Math.min(one.x + one.width, two.x + two.width) - 16;
    if (left > right || two.y <= from) return null;
    const boxed = [...draft.firewalls, ...draft.between.map((b) => b.box), ...draft.ports, ...placedDevices.values()].filter((r) => r !== one && r !== two);
    const free = (x: number) => !boxed.some((r) => r.x - 2 < x && x < r.x + r.width + 2 && r.y < two.y && r.y + r.height > from);
    const centre = (left + right) / 2;
    for (let step = 0; centre - step >= left; step += 8) {
      if (free(centre - step)) return centre - step;
      if (free(centre + step)) return centre + step;
    }
    return null;
  };
  /** From a box to the free lane right of the main column: the full-width ones by their side, the others over their top. */
  const toLane = (id: string): [number, number][] => {
    const box = placedDevices.get(id)!;
    if (id === core || id === tops[tops.length - 1]) return [[mainRight, box.y + 46], [lane, box.y + 46]];
    const x = box.x + box.width - 24;
    return [[x, box.y], [x, box.y - 14], [lane, box.y - 14]];
  };
  for (const l of model.links) {
    const a = placedDevices.get(l.a);
    const b = placedDevices.get(l.b);
    if (!a || !b) continue;
    const [first, second] = a.y < b.y || (a.y === b.y && a.x <= b.x) ? [l.a, l.b] : [l.b, l.a];
    const one = placedDevices.get(first)!;
    const two = placedDevices.get(second)!;
    let points: [number, number][];
    let routed: boolean;
    if (one.y === two.y) {
      const over = one.y - 8;
      points = [[one.x + one.width - 12, one.y], [one.x + one.width - 12, over], [two.x + 12, over], [two.x + 12, two.y]];
      routed = [...placedDevices.values()].some((r) => r.y === one.y && r.x > one.x && r.x < two.x);
    } else {
      const x = straight(one, two);
      points = x === null ? [...toLane(first), ...toLane(second).reverse()] : [[x, one.y + one.height], [x, two.y]];
      routed = x === null;
    }
    draft.lines.push({
      id: `link:${first}:${second}`, tone: toneOf(model, second, null), ends: [`dev:${first}`, `dev:${second}`],
      needs: [`dev:${first}`, `dev:${second}`], any: [], points, ...((l.networks ?? 0) > 1 ? { count: l.networks } : {}),
      link: { a: first, b: second }, ...(routed ? { routed } : {}),
    });
  }

  /** Devices a box names as linked, where no line could be drawn to them. */
  const linkedTo = new Map<string, string[]>();
  const note = (at: string, other: string) => {
    const list = linkedTo.get(at);
    if (list) list.push(other); else linkedTo.set(at, [other]);
  };

  // ---- load balancers left, each beside what it serves ----
  const sides: PlacedSide[] = [];
  const sideLine = (from: PlacedSide, to: string, x: number, y: number) => draft.lines.push({
    id: `side:${from.id}:${to}`, tone: "lb", ends: [from.id, to], needs: [], any: from.deviceIds.map((id) => `dev:${id}`),
    points: [[from.x + from.width, y], [x, y]],
  });
  /** Only what has nothing between it and the left side can be reached by a line. */
  const reachable = (x: number, y: number) => ![...draft.firewalls, ...draft.between.map((b) => b.box), ...draft.ports, ...placedDevices.values()]
    .some((r) => r.x < x && r.y < y && y < r.y + r.height);
  const anchored = new Map<string, string[]>();
  const atFirewall: { id: string; card: (typeof draft.firewalls)[number] }[] = [];
  const unplaced = [...unplacedBalancers(model)];
  // A line to each holder that stands right beside its box; the other holders are named in the box.
  for (const { box, holders } of draft.between) {
    const unlined: string[] = [];
    for (const key of holders) {
      const card = draft.firewalls.find((f) => f.key === key);
      const beside = card && card.y === box.y && Math.abs(card.x - box.x) === PITCH;
      if (!beside) { unlined.push(model.boxByKey.get(key)!.name); continue; }
      const y = box.y + 40;
      draft.lines.push({
        id: `side:${box.id}:fw:${key}`, tone: "lb", ends: [box.id, `fw:${key}`], needs: [], any: box.deviceIds.map((id) => `dev:${id}`),
        points: card.x > box.x ? [[box.x + box.width, y], [card.x, y]] : [[box.x, y], [card.x + card.width, y]],
      });
      for (const id of box.deviceIds) {
        const at = card.alsoOn.indexOf(id);
        if (at >= 0) card.alsoOn.splice(at, 1);
      }
    }
    sides.push({ ...box, alsoOn: unlined });
  }
  // The other load balancers of one network are one box at the side, beside what holds that network.
  for (const d of balancers) {
    if (model.stands.has(d.id)) continue;
    const linked = neighbours(d.id).map((n) => n.id);
    const card = draft.firewalls.find((f) => towards(model.boxByKey.get(f.key)!).includes(d.id));
    const anchor = [tops[0], core].find((id) => !!id && linked.includes(id)) ?? (card ? undefined : linked.find((id) => placedDevices.has(id)));
    if (anchor) anchored.set(anchor, [...(anchored.get(anchor) ?? []), d.id]);
    else if (card) atFirewall.push({ id: d.id, card });
    else unplaced.push(d.id);
  }
  /** One line from a network's box, bent in the free strip beside the main column when the box stands higher or lower. */
  const joinNetwork = (box: PlacedSide, to: Rect, end: string, wanted: number): boolean => {
    const own = box.y + box.height / 2;
    const level = box.y <= wanted && wanted <= box.y + box.height ? wanted : null;
    const lane = box.x + box.width + SIDE_GAP / 2;
    for (const y of level !== null ? [level] : [wanted, to.y + 12, to.y + to.height - 12]) {
      if (!reachable(to.x, y)) continue;
      draft.lines.push({
        id: `side:${box.id}:${end}`, tone: "lb", ends: [box.id, end], needs: [], any: box.deviceIds.map((id) => `dev:${id}`),
        points: level !== null ? [[box.x + box.width, y], [to.x, y]] : [[box.x + box.width, own], [lane, own], [lane, y], [to.x, y]],
      });
      return true;
    }
    return false;
  };
  /** `wanted` is the height of what is served; `join` draws the line once the box has its place. */
  const left: { id: string; ids: readonly string[]; network?: string; wanted: number; order: string; join: (box: PlacedSide) => void }[] = [
    ...[...onNetwork].map(([segmentId, group]) => {
      const holders = [...model.gateways.values()].filter((g) => !!group.network && g.network === group.network).map((g) => g.device_id);
      const anchor = [tops[0], core, ...placedDevices.keys()]
        .find((id): id is string => !!id && holders.includes(id) && placedDevices.has(id) && !group.ids.includes(id));
      const onIt = new Set(group.nodeIds.map((id) => model.boxOfNode.get(id)));
      const card = anchor ? undefined : draft.firewalls.find((f) => towards(model.boxByKey.get(f.key)!).some((id) => group.ids.includes(id)))
        ?? draft.firewalls.find((f) => onIt.has(f.key));
      const to = anchor ? placedDevices.get(anchor)! : card;
      const wanted = anchor ? to!.y + DEVICE_HEIGHT / 2 : card ? card.y + 40 : Number.MAX_SAFE_INTEGER;
      const network = group.network ?? "network UNKNOWN";
      return {
        id: `side:lb:net:${segmentId}`, ids: group.ids, network, wanted, order: network,
        join: (box: PlacedSide) => {
          if (!to || !joinNetwork(box, to, anchor ? `dev:${anchor}` : `fw:${card!.key}`, wanted) || !card) return;
          for (const id of group.ids) {
            const at = card.alsoOn.indexOf(id);
            if (at >= 0) card.alsoOn.splice(at, 1);
          }
        },
      };
    }),
    ...[...anchored].map(([anchor, ids]) => {
      const to = placedDevices.get(anchor)!;
      const middle = to.y + DEVICE_HEIGHT / 2;
      return {
        id: `side:lb:${anchor}`, ids, wanted: middle, order: anchor,
        join: (box: PlacedSide) => {
          if (box.y <= middle && middle <= box.y + box.height && reachable(to.x, middle)) sideLine(box, `dev:${anchor}`, to.x, middle);
          else for (const id of ids) note(anchor, name(id));
        },
      };
    }),
    ...atFirewall.map(({ id, card }) => {
      const middle = card.y + 40;
      return {
        id: `side:lb:${id}`, ids: [id], wanted: middle, order: `${card.x}|${id}`,
        join: (box: PlacedSide) => {
          if (!(box.y <= middle && middle <= box.y + box.height && reachable(card.x, middle))) return;
          sideLine(box, `fw:${card.key}`, card.x, middle);
          const at = card.alsoOn.indexOf(id);
          if (at >= 0) card.alsoOn.splice(at, 1);
        },
      };
    }),
  ];
  let leftFree = 0;
  for (const item of left.sort((a, b) => a.wanted - b.wanted || byText(a.order, b.order))) {
    // A network with nothing drawn here to stand beside goes under the others.
    const top = item.wanted === Number.MAX_SAFE_INTEGER ? Math.max(leftFree, TOP_MARGIN) : Math.max(item.wanted - SIDE_HEIGHT / 2, leftFree);
    const box = { id: item.id, kind: "load_balancer" as const, deviceIds: item.ids, network: item.network, x: MARGIN, y: top, width: SIDE_WIDTH, height: SIDE_HEIGHT };
    leftFree = box.y + SIDE_HEIGHT + 8;
    sides.push(box);
    item.join(box);
  }

  // ---- routers and the other sites right ----
  const anchorOf = (id: string, allowed: readonly (string | null | undefined)[]) =>
    neighbours(id).find((n) => allowed.includes(n.id))?.id ?? null;
  const rightX = mainRight + SIDE_GAP + 8;
  let rightFree = 0;
  const placeRight = (id: string, ids: string[], wanted: number): PlacedSide => {
    const placed = { id, kind: "router" as const, deviceIds: ids, x: rightX, y: Math.max(wanted, rightFree), width: RIGHT_WIDTH, height: SIDE_HEIGHT };
    rightFree = placed.y + SIDE_HEIGHT + 14;
    sides.push(placed);
    return placed;
  };
  const rightAnchored = new Map<string, string[]>();
  const rightAlone: string[] = [];
  for (const d of routers) {
    const anchor = anchorOf(d.id, [tops[tops.length - 1], core]);
    if (anchor) rightAnchored.set(anchor, [...(rightAnchored.get(anchor) ?? []), d.id]);
    // A router of a lower switch or with no link stands at the side without a line.
    else rightAlone.push(d.id);
  }
  /** Routers only path records name are tied to what they are linked to only while pointed at. */
  const whilePointed = (ids: readonly string[]) =>
    (ids.every((id) => model.devices.get(id)!.evidence === "PATH_RECORDS") ? { whilePointed: ids } : {});
  const anchorRight = (anchor: string | null | undefined): PlacedSide | null => {
    const ids = anchor ? rightAnchored.get(anchor) : undefined;
    if (!ids) return null;
    const to = placedDevices.get(anchor!)!;
    const middle = to.y + 30;
    const box = placeRight(`side:rt:${anchor}`, ids, middle - SIDE_HEIGHT / 2);
    draft.lines.push({
      id: `side:${box.id}`, tone: "plain", ends: [box.id, `dev:${anchor}`], needs: [`dev:${anchor}`], any: ids.map((id) => `dev:${id}`),
      points: [[to.x + to.width, middle], [rightX, middle]], ...whilePointed(ids),
    });
    return box;
  };
  const topRouters = anchorRight(tops[tops.length - 1]);

  const closedSites: PlacedSite[] = [];
  const siteNotes = otherSites.map((s) => ({
    site: s,
    from: model.links.flatMap((l) => (here.has(l.a) && s.deviceIds.has(l.b) ? [l.a] : here.has(l.b) && s.deviceIds.has(l.a) ? [l.b] : [])),
  }));
  const coreRouterTop = core && rightAnchored.has(core) ? placedDevices.get(core)!.y + 30 - SIDE_HEIGHT / 2 : null;
  const sitesHeight = siteNotes.length * (SIDE_HEIGHT + 14);
  const sitesStart = Math.max(rightFree + 26, TOP_MARGIN + (topRouters ? 110 : 0));
  const fitAbove = coreRouterTop !== null && sitesStart + sitesHeight + 20 <= coreRouterTop;
  let coreRouters = fitAbove || coreRouterTop === null ? null : anchorRight(core);
  let siteY = fitAbove || !coreRouters ? sitesStart : Math.max(sitesStart, rightFree + 20);
  const sitePlaced = siteNotes.map(({ site, from }) => {
    const placed = { site: site.site, firewalls: site.boxKeys.size, linkedFrom: [...new Set(from)].map(name), x: rightX, y: siteY, width: RIGHT_WIDTH, height: SIDE_HEIGHT };
    siteY += SIDE_HEIGHT + 14;
    return { placed, from };
  });
  closedSites.push(...sitePlaced.map((s) => s.placed));
  if (fitAbove) coreRouters = anchorRight(core);
  // A line into another site only where its box stands right next to the routers it is linked from.
  const neighbour = sitePlaced[fitAbove ? sitePlaced.length - 1 : 0];
  if (neighbour && coreRouters && neighbour.from.some((id) => coreRouters!.deviceIds.includes(id))) {
    const x = rightX + RIGHT_WIDTH / 2;
    const [from, to] = fitAbove ? [neighbour.placed.y + SIDE_HEIGHT, coreRouters.y] : [coreRouters.y + SIDE_HEIGHT, neighbour.placed.y];
    draft.lines.push({
      id: "site-link", tone: "plain", ends: [`site:${siteWord(neighbour.placed.site)}`, coreRouters.id], needs: [], any: coreRouters.deviceIds.map((id) => `dev:${id}`),
      points: [[x, from], [x, to]], ...whilePointed(coreRouters.deviceIds),
    });
  }
  rightFree = Math.max(rightFree, siteY);
  for (const id of rightAlone) placeRight(`side:rt:${id}`, [id], rightFree);

  // ---- devices with their leftover ports ----
  const onPort = new Set(draft.ports.map((p) => p.port));
  const hanging = new Set(draft.lines.filter((l) => l.needs.some((n) => n.startsWith("fw:")))
    .flatMap((l) => l.needs.filter((n) => n.startsWith("dev:"))));
  const placed: PlacedDevice[] = [...placedDevices].map(([id, rect]) => ({
    id, ...rect,
    elsewhere: hanging.has(`dev:${id}`) ? [] : (model.connected.get(id) ?? []).map((key) => model.boxByKey.get(key)!.name),
    extraPorts: [...model.gateways.values()].filter((g) => g.device_id === id && !onPort.has(g.id)).map((g) => g.id),
    linkedTo: [...new Set(linkedTo.get(id) ?? [])].sort(byText),
  }));
  const rects: readonly Rect[] = [...placed, ...draft.firewalls, ...draft.ports, ...sides, ...closedSites];
  return {
    // Without a right column the links between middle devices run in a lane 28 past the main column.
    width: hasRight ? rightX + RIGHT_WIDTH + MARGIN : mainRight + 28 + MARGIN,
    height: Math.max(0, ...rects.map((r) => r.y + r.height)) + 24,
    site: open.site,
    sites,
    devices: placed,
    ports: draft.ports,
    firewalls: draft.firewalls.map((f) => ({ ...f, alsoOn: f.alsoOn.map(nameFrom) })),
    sides,
    unplaced: unplaced.sort((a, b) => byText(`${name(a)}|${a}`, `${name(b)}|${b}`)),
    lonely: [...model.devices.keys()].filter((id) => model.lonely.has(id)),
    closedSites,
    lines: draft.lines,
    pills: draft.pills,
  };
}

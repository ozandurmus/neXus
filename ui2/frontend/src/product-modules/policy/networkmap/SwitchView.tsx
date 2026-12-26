/**
 * The simple Network map (PO 2026-12-25): firewalls hang on the switch pair, load balancer pair or ACI fabric between
 * them, each with its own address there. Pointing at or focusing a port, a device or a firewall keeps what belongs to it
 * and fades the rest, with nothing moving; a click or Enter keeps it, Esc clears. The places come from `switchLayout`.
 */
import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type FocusEvent, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Typography from "@mui/material/Typography";

import type { TopologyMapResponse, TopologyMiddle } from "../../../auth/adminApi";
import type { ApprovedLabelsRead } from "../../../shared-domain/LabelFilter";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { StatePanel } from "../../../ui-kit/States";
import { relativeAge } from "../../../ui-kit/time";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { Frame, MapSidePanel } from "./MapSidePanel";
import { MiddlePanel } from "./MiddlePanel";
import type { MapModel } from "./mapModel";
import { FirewallBody, HoverCard, TargetBody, cardPlace, cardTitle, type SwitchTarget } from "./SwitchCard";
import { ProductIcon, SHAPE_COLOR, SHAPE_FILL, SHAPE_INK, VendorMark, makeWord, shapeOf, vendorMark } from "../../../shared-domain/ProductIcons";
import {
  CARD_HEIGHT, CARD_WIDTH, layoutSwitches, type PlacedDevice, type PlacedLine, type PlacedSide, type SwitchLayout, type Tone,
} from "./switchLayout";
import { hopWords, litIds, pathNote, placeOf, type Hit, type SwitchPass, type SwitchPath } from "./switchFocus";
import {
  UNKNOWN_KIND, addressesTowards, balancersOn, byText, fitName, hangsOn, kindWord, linkName, plural, portKey, shortAddress, shortName, siteWord,
  unplacedReason, unreadNetworks, type FwBox, type SwitchModel,
} from "./switchModel";

/** The width drawn for when the screen cannot be measured. */
const DEFAULT_WIDTH = 1520;
const LIST_ROWS = 200;
/** The row of a firewall card that is the load balancer count's own, from the card's lower edge. */
const HOSTED_ROW = 22;
const FADED = 0.18;

const TONE_COLOR: Readonly<Record<Tone, string>> = { outside: m3.attention, inside: m3.rdw, aci: m3.vsx, lb: m3.success, plain: m3.outline };
/** The same sides as words are written: the darker ink of each line colour. */
const TONE_INK: Readonly<Record<Tone, string>> = { outside: m3.seriousInk, inside: m3.rdw, aci: m3.vsx, lb: m3.goodInk, plain: m3.onSurface };
const LEGEND: readonly (readonly [Tone, string])[] = [
  ["outside", "outside (public) side; its port has a double edge"], ["inside", "inside"], ["aci", "over an ACI fabric"], ["lb", "load balancer"],
];

/** The addresses at a firewall's end of a line: ".139 .73 +1" at the opening, the first in full when pointed at. */
export function pillText(box: FwBox, deviceId: string, port: string, full: boolean): string {
  const all = addressesTowards(box, deviceId, port);
  const shown = full ? [all[0] ?? "address UNKNOWN"] : all.slice(0, 2).map(shortAddress);
  return `${shown.join(" ")}${all.length > shown.length ? ` +${all.length - shown.length}` : ""}`;
}

/** Where the addresses and the gateway holders come from, with the age of each. */
export function evidenceLine(data: TopologyMapResponse, middle: TopologyMiddle, now: Date = new Date()): string {
  const age = (at: string | null | undefined) => (at ? relativeAge(at, now) : "UNKNOWN");
  const devices = middle.devices.filter((d) => d.kind !== UNKNOWN_KIND);
  const read = devices.filter((d) => d.evidence === "DEVICE_READ");
  const oldestRead = read.map((d) => d.read_at).filter((at): at is string => !!at).sort(byText)[0];
  const own = `Addresses come from the firewalls' own inventory (oldest read ${age(data.counts?.oldest_collected_at)}).`;
  if (middle.records === 0) {
    return `${own} Which device holds a gateway was ${read.length ? `read from the device (oldest read ${age(oldestRead)})` : "not recorded: UNKNOWN"}.`;
  }
  const records = `Which device holds a gateway comes from ${plural(middle.records, "path record")} (oldest ${age(middle.oldest_record_at)}, newest ${age(middle.newest_record_at)})`;
  return read.length
    ? `${own} ${records}; ${read.length} of ${plural(devices.length, "device")} read from the device (oldest read ${age(oldestRead)}), the others not read from the switch itself.`
    : `${own} ${records}, not read from the switch itself.`;
}

function cutLine(middle: TopologyMiddle): string | null {
  const c = middle.cut;
  if (!c || !(c.devices || c.gateways || c.attachments || c.links || c.networks_of || c.next_hops)) return null;
  const more = [
    `+${c.devices} more devices`, `+${c.gateways} more gateways`, `+${c.attachments} more firewall connections`, `+${c.links} more links`,
    c.networks_of ? `+${c.networks_of} more device networks` : null, c.next_hops ? `+${c.next_hops} more next hops` : null,
  ].filter(Boolean).join(", ");
  return `Cut to the size limit: ${more} are not shown.`;
}

const at = (x: number, y: number, width: number, height: number): CSSProperties =>
  ({ position: "absolute", left: x, top: y, width, height, boxSizing: "border-box" });
const button: CSSProperties = { font: "inherit", cursor: "pointer", color: m3.onSurface, textAlign: "left", margin: 0 };
const ellipsis: CSSProperties = { whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" };

/** What the page above asks of the drawing: the search hits, the filters and the traced path. */
export interface SwitchFocus {
  /** Null: nothing is searched or traced. Ids are `dev:`, `fw:` and `gw:`. */
  readonly lit: ReadonlySet<string> | null;
  /** The ids a search rings. */
  readonly match: ReadonlySet<string>;
  readonly hits: readonly Hit[];
  /** Null: no filter is set. */
  readonly pass: SwitchPass | null;
  readonly path: SwitchPath | null;
}

/** Whether the filters leave an id; what the traced path crosses stays whatever they say. */
function passes(model: SwitchModel, focus: SwitchFocus, id: string): boolean {
  if (!focus.pass || focus.path?.lit.has(id)) return true;
  const value = id.slice(id.indexOf(":") + 1);
  if (id.startsWith("fw:")) return focus.pass.boxes.has(value);
  if (id.startsWith("dev:")) return focus.pass.devices.has(value);
  return focus.pass.devices.has(model.gateways.get(value)?.device_id ?? value.replace(/^none:/, ""));
}

const ring = (on: boolean): CSSProperties => (on ? { outline: `3px solid ${m3.primary}`, outlineOffset: 2 } : {});

/** About what one bold character takes of its font size; a line that is wider still ends in an ellipsis inside its box. */
const GLYPH = 0.66;

/** A name in at most two lines of the width it has. */
function Name({ name, width, size, color }: { readonly name: string; readonly width: number; readonly size: number; readonly color?: string }) {
  return (
    <span data-testid="map-name" title={name} style={{ display: "block", minWidth: 0, fontSize: size, fontWeight: 700, lineHeight: `${size + 3}px`, color }}>
      {fitName(name, width / (size * GLYPH)).map((line, i) => (
        <span key={i} style={{ display: "block", whiteSpace: "pre", overflow: "hidden", textOverflow: "ellipsis" }}>{line}</span>
      ))}
    </span>
  );
}

/** What every pointable element does: the same for the pointer, the keyboard and a finger. */
interface Pointing {
  readonly onMouseEnter: (e: MouseEvent) => void;
  readonly onMouseLeave: () => void;
  readonly onFocus: (e: FocusEvent) => void;
  readonly onBlur: () => void;
  readonly onClick: () => void;
  readonly onKeyDown: (e: KeyboardEvent) => void;
}

interface DrawingProps {
  readonly model: SwitchModel;
  readonly layout: SwitchLayout;
  readonly target: SwitchTarget | null;
  readonly focus: SwitchFocus;
  readonly pointing: (target: SwitchTarget) => Pointing;
  readonly onSite: (site: string | null) => void;
}

/** What is counted on a device for its ends that no read device answers. */
export const unreadWords = (n: number) => `${plural(n, "link")} to ${n === 1 ? "a device that is" : "devices that are"} not read`;

const UNREAD_ROWS = 20;

/** At most this many firewalls are named in a device box that has none under it. */
const BOX_NAMES = 3;

/** At most this many firewalls of a box under the core are named on its short card. */
const FOLD_NAMES = 10;

/** Under this width a device box has no room for gateway buttons beside its title. */
const WIDE_DEVICE = 480;
/** Under this width, as in the row under a core pair, the box's name takes the vendor mark's room and a smaller icon. */
const NARROW_DEVICE = 240;

/** The load balancers a card holds, as a quiet line: one icon and count per vendor. No line is drawn for them. */
function HostedBalancers({ model, host, match, pointing, style }: {
  readonly model: SwitchModel; readonly host: string; readonly match: ReadonlySet<string>;
  readonly pointing: DrawingProps["pointing"]; readonly style: CSSProperties;
}) {
  const ids = balancersOn(model, host);
  if (!ids.length) return null;
  const vendors = [...new Set(ids.map((id) => model.devices.get(id)!.vendor))].sort(byText)
    .map((vendor) => ({ vendor, count: ids.filter((id) => model.devices.get(id)!.vendor === vendor).length }));
  const words = vendors.map((v) => plural(v.count, `${makeWord(v.vendor)} load balancer`)).join(", ");
  return (
    <button type="button" data-testid={`switch-lbs-${host}`} data-match={ids.some((id) => match.has(`dev:${id}`))} aria-label={words} title={words}
      {...pointing({ kind: "side", id: `in:${host}`, deviceIds: ids })}
      style={{ ...button, border: 0, background: "transparent", padding: 0, display: "flex", alignItems: "center", gap: 8, height: 18, fontSize: 11, fontWeight: 700, color: m3.onSurfaceVar, overflow: "hidden", whiteSpace: "nowrap", ...style }}>
      {vendors.map((v) => (
        <span key={v.vendor} style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
          <ProductIcon shape="load_balancer" vendor={v.vendor} size={16} />
          {v.count}
        </span>
      ))}
    </button>
  );
}

function DeviceBox({ model, placed, opacity, match, pointing }: {
  readonly model: SwitchModel; readonly placed: PlacedDevice; readonly opacity: (...ids: string[]) => number;
  readonly match: ReadonlySet<string>;
  readonly pointing: DrawingProps["pointing"];
}) {
  const device = model.devices.get(placed.id)!;
  const shape = shapeOf(device.kind);
  // Nothing names this device: a dashed box without an icon or a vendor, in the outside tone for a public address.
  const unknown = device.kind === UNKNOWN_KIND;
  const open = unknown && [...model.gateways.values()].some((g) => g.device_id === device.id && g.outside);
  const color = unknown ? (open ? TONE_COLOR.outside : m3.outline) : SHAPE_COLOR[shape];
  const count = model.connected.get(device.id)?.length ?? 0;
  const names = placed.elsewhere.length
    ? `${placed.elsewhere.slice(0, BOX_NAMES).join(", ")}${placed.elsewhere.length > BOX_NAMES ? `, +${placed.elsewhere.length - BOX_NAMES} more` : ""}`
    : null;
  const stands = count === 0 ? model.stands.get(device.id) ?? [] : [];
  const sub = [
    unknown ? `${plural(count, "firewall")} ${count === 1 ? "sends" : "send"} to it` : `${kindWord(device)} · ${hangsOn(model, device)}`,
    stands.length ? `on ${stands[0].network ?? "network UNKNOWN"}${stands.length > 1 ? ` +${stands.length - 1} more` : ""}` : null,
    placed.linkedTo.length ? `linked to ${placed.linkedTo.join(", ")}` : null,
  ].filter(Boolean).join(" · ");
  // A searched gateway comes first, so that those shown include it.
  const sorted = [...placed.extraPorts].sort((a, b) => Number(match.has(`gw:${b}`)) - Number(match.has(`gw:${a}`)));
  const extra = placed.width >= WIDE_DEVICE ? sorted.slice(0, 2) : sorted.filter((id) => match.has(`gw:${id}`)).slice(0, 1);
  const rest = sorted.length - extra.length;
  const narrow = placed.width < NARROW_DEVICE;
  const marked = !narrow && vendorMark(device.vendor) !== "?";
  const holds = balancersOn(model, `dev:${device.id}`).length > 0;
  const room = placed.width - (unknown ? 30 : narrow ? 48 : 74) - (marked ? 36 : 0) - extra.length * 140 - (rest ? 110 : 0) - (holds ? 80 : 0);
  const unread = device.unread_links ?? 0;
  const label = [`${device.name}: ${sub}`, unread ? unreadWords(unread) : null, unknown ? null : makeWord(device.vendor), names].filter(Boolean).join(" · ");
  const badge = unread ? (
    <span data-testid={`switch-unread-${device.id}`} title={`${unreadWords(unread)}: ${unreadNetworks(model, device.id, UNREAD_ROWS)}`}
      style={{ flex: "none", fontSize: 11, lineHeight: "14px", fontWeight: 700, padding: "0 5px", borderRadius: 8, border: `1px solid ${m3.outline}`, background: m3.scLowest, color: m3.onSurface }}>
      {unread} not read
    </span>
  ) : null;
  if (placed.tall) {
    const gateways = placed.extraPorts.length;
    const line: CSSProperties = { display: "block", width: "100%", fontSize: 11, lineHeight: "13px", ...ellipsis };
    return (
      <div data-testid={`switch-device-${placed.id}`} data-kind={device.kind} data-faded={opacity(`dev:${placed.id}`) < 1} data-match={match.has(`dev:${placed.id}`)} data-open={placed.fold?.open}
        style={{ ...at(placed.x, placed.y, placed.width, placed.height), opacity: opacity(`dev:${placed.id}`), background: unknown ? m3.scLowest : SHAPE_FILL[shape], border: `2px ${unknown ? "dashed" : "solid"} ${color}`, borderRadius: 12, overflow: "hidden", ...ring(match.has(`dev:${placed.id}`)) }}>
        <button type="button" {...pointing({ kind: "device", id: placed.id })} aria-expanded={placed.fold?.open}
          aria-label={[label, placed.fold ? plural(placed.fold.keys.length, "firewall") + (placed.fold.open ? " shown under it" : " not drawn") : null].filter(Boolean).join(" · ")}
          style={{ ...button, border: 0, background: "transparent", display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center", gap: 1, padding: "3px 4px", width: "100%", height: "100%" }}>
          {unknown ? null : <ProductIcon shape={shape} vendor={device.vendor} size={24} />}
          <Name name={device.name} width={placed.width - 12} size={12.5} color={open ? TONE_INK.outside : SHAPE_INK[shape]} />
          <span style={{ ...line, color: m3.onSurfaceVar }}>{unknown ? "not known" : kindWord(device)}</span>
          <span data-testid="map-box-count" style={{ ...line, fontWeight: 700 }}>
            {plural(count, "firewall")}{placed.fold ? (placed.fold.open ? " ▾" : " ▸") : ""}{gateways ? ` · ${gateways} gw` : ""}
          </span>
          {badge}
        </button>
        <HostedBalancers model={model} host={`dev:${device.id}`} match={match} pointing={pointing} style={{ position: "absolute", left: 4, top: 4 }} />
      </div>
    );
  }
  return (
    <div data-testid={`switch-device-${placed.id}`} data-kind={device.kind} data-faded={opacity(`dev:${placed.id}`) < 1} data-match={match.has(`dev:${placed.id}`)}
      style={{ ...at(placed.x, placed.y, placed.width, placed.height), opacity: opacity(`dev:${placed.id}`), background: unknown ? m3.scLowest : SHAPE_FILL[shape], border: `2px ${unknown ? "dashed" : "solid"} ${color}`, borderRadius: 14, display: "flex", alignItems: "center", gap: 6, paddingRight: 8, overflow: "hidden", ...ring(match.has(`dev:${placed.id}`)) }}>
      <button type="button" {...pointing({ kind: "device", id: placed.id })}
        aria-label={label}
        style={{ ...button, border: 0, background: "transparent", display: "flex", alignItems: "center", gap: narrow ? 6 : 12, padding: `0 4px ${names ? 0 : 4}px ${narrow ? 6 : 12}px`, flex: 1, minWidth: 0, height: "100%" }}>
        {unknown ? null : <ProductIcon shape={shape} vendor={device.vendor} size={narrow ? 24 : undefined} />}
        <span style={{ minWidth: 0, display: "block" }}>
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <Name name={device.name} width={room} size={names ? 13.5 : 16} color={open ? TONE_INK.outside : SHAPE_INK[shape]} />
            {unknown || narrow ? null : <VendorMark vendor={device.vendor} />}
          </span>
          <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: m3.onSurfaceVar }}>
            {badge}
            <span style={{ minWidth: 0, ...ellipsis }}>{sub}</span>
          </span>
          {names ? <span data-testid="map-box-firewalls" style={{ display: "block", fontSize: 11, lineHeight: "13px", fontWeight: 700, ...ellipsis }}>{names}</span> : null}
        </span>
      </button>
      <HostedBalancers model={model} host={`dev:${device.id}`} match={match} pointing={pointing} style={{ flex: "none" }} />
      {extra.map((id) => (
        <button key={id} type="button" data-port={id} {...pointing({ kind: "gateway", port: id, deviceId: placed.id })}
          style={{ ...button, fontSize: 12, fontWeight: 700, background: m3.scLowest, border: `1.500px solid ${color}`, borderRadius: 6, padding: "2px 8px", flex: "none", opacity: opacity(`gw:${id}`), ...ring(match.has(`gw:${id}`)) }}>
          gateway {model.gateways.get(id)!.address}
        </button>
      ))}
      {rest > 0 ? (
        <span title={sorted.slice(extra.length).map((id) => model.gateways.get(id)!.address).join(", ")} style={{ fontSize: 12, flex: "none" }}>
          +{rest} more {rest === 1 ? "gateway" : "gateways"}
        </span>
      ) : null}
    </div>
  );
}

function sideWords(model: SwitchModel, placed: PlacedSide, lined: boolean): { title: string; sub: string; full: string } {
  const devices = placed.deviceIds.map((id) => model.devices.get(id)!);
  const marks = [...new Set(devices.map((d) => vendorMark(d.vendor)))].filter((m) => m !== "?").sort(byText).join(" · ")
    || makeWord(devices[0].vendor);
  const linkedTo = [...new Set(model.links.flatMap((l) => (placed.deviceIds.includes(l.a) ? [l.b] : placed.deviceIds.includes(l.b) ? [l.a] : [])))]
    .filter((id) => !placed.deviceIds.includes(id)).map((id) => linkName(model.devices.get(id)!)).sort(byText);
  const where = lined ? "" : linkedTo.length ? ` · on ${linkedTo.join(", ")}` : " · no link known";
  const full = [devices.map((d) => `${d.name} (${makeWord(d.vendor)})`).join(", "),
    placed.network ? `on ${placed.networks?.join(", ") ?? placed.network}` : where.replace(/^ · /, "")].filter(Boolean).join(" · ");
  if (devices.length === 1 && !placed.network) return { title: shortName(devices[0]), sub: `${kindWord(devices[0])} · ${marks}${where}`, full };
  const pairs = devices.every((d) => d.members.length === 2 && !d.shown_together);
  const noun = placed.kind === "router" ? "router" : "load balancer";
  const title = plural(devices.length, pairs ? `${noun} pair` : noun);
  return { title, sub: `${marks}${placed.network ? ` · ${placed.network}` : where}`, full };
}

/** The drawing: lines under, boxes over them, each pointable element a button. */
export function SwitchDrawing({ model, layout, target, focus, pointing, onSite }: DrawingProps) {
  const pointed = useMemo(() => (target ? litIds(model, target) : null), [model, target]);
  const lit = pointed ?? focus.lit;
  const on = (id: string) => (!lit || lit.has(id)) && passes(model, focus, id);
  const opacity = (...ids: string[]) => (ids.every(on) ? 1 : FADED);
  const lineLit = (needs: readonly string[], any: readonly string[]) => needs.every(on) && (any.length === 0 || any.some(on));
  const cards = new Map(layout.firewalls.map((f) => [f.key, f]));
  /** The middle devices of what is pointed at or kept. */
  const pointedDevices: readonly string[] | null = target?.kind === "device" ? [target.id] : target?.kind === "side" ? target.deviceIds : null;
  const drawn = layout.lines.filter((l) => !l.whilePointed || !!pointedDevices?.some((id) => l.whilePointed!.includes(id)));
  const lineShown = (line: PlacedLine) => lineLit(line.needs, line.any)
    && (!line.link || !pointedDevices || pointedDevices.some((id) => line.ends.includes(`dev:${id}`)));
  /** Path steps with no known middle device, between two cards drawn here: a plain line under the boxes. */
  const unknown = (focus.path?.steps ?? []).flatMap((step, i) => {
    const from = cards.get(step.from);
    const to = cards.get(step.to);
    return step.deviceId || !from || !to ? [] : [{
      id: `unknown:${i}`, x1: from.x + from.width / 2, y1: from.y + from.height / 2, x2: to.x + to.width / 2, y2: to.y + to.height / 2,
    }];
  });
  /** The firewall or device a pill belongs to is the one pointed at: its address is written in full. */
  const full = (boxKey: string, deviceId: string, port: string) => !!target && lineLit([`fw:${boxKey}`, `gw:${port}`], [])
    && (target.kind === "firewall" ? target.key === boxKey : target.kind === "gateway" ? target.port === port
      : target.kind === "device" && target.id === deviceId);

  /** From what is pointed at to what holds its default next hop, where both are drawn: only while pointed at. */
  const hopLines = useMemo(() => {
    const ids = target?.kind === "device" ? [target.id] : target?.kind === "side" ? target.deviceIds : [];
    const rectOf = (kind: "device" | "box", id: string) => (kind === "box" ? layout.firewalls.find((f) => f.key === id)
      : layout.devices.find((d) => d.id === id) ?? layout.sides.find((s) => s.deviceIds.includes(id)));
    const out = new Map<string, { x1: number; y1: number; x2: number; y2: number }>();
    for (const id of ids) {
      const from = rectOf("device", id);
      for (const hop of model.nextHops.get(id) ?? []) {
        const to = hop.isDefault && hop.holder ? rectOf(hop.holder.kind, hop.holder.id) : undefined;
        if (from && to && from !== to) {
          out.set(`hop:${id}:${hop.holder!.id}`, { x1: from.x + from.width / 2, y1: from.y + from.height / 2, x2: to.x + to.width / 2, y2: to.y + to.height / 2 });
        }
      }
    }
    return [...out];
  }, [model, layout, target]);

  /** Routers at the side that no line of the layout ties to anything: to each box they are linked to, while pointed at. */
  const routerLines = useMemo(() => {
    if (target?.kind !== "side" || layout.lines.some((l) => l.ends.includes(target.id))) return [];
    const from = layout.sides.find((s) => s.id === target.id && s.kind === "router");
    if (!from) return [];
    return layout.devices.filter((to) => model.links.some((l) => (l.a === to.id && from.deviceIds.includes(l.b))
      || (l.b === to.id && from.deviceIds.includes(l.a))))
      .map((to) => ({ id: `routed:${from.id}:${to.id}`, x1: from.x + from.width / 2, y1: from.y + from.height / 2, x2: to.x + to.width / 2, y2: to.y + to.height / 2 }));
  }, [model, layout, target]);

  /** A box that only names its firewalls gets a line to each card drawn here while it is pointed at or kept. */
  const namedLines = useMemo(() => {
    const from = target?.kind === "device" ? layout.devices.find((d) => d.id === target.id && d.elsewhere.length > 0) : undefined;
    if (!from) return [];
    return (model.connected.get(from.id) ?? []).flatMap((key) => {
      const to = layout.firewalls.find((f) => f.key === key);
      return to ? [{ id: `named:${from.id}:${key}`, x1: from.x + from.width / 2, y1: from.y + from.height / 2, x2: to.x + to.width / 2, y2: to.y + to.height / 2 }] : [];
    });
  }, [model, layout, target]);

  return (
    <>
      <svg aria-hidden="true" width={layout.width} height={layout.height} style={{ position: "absolute", inset: 0, pointerEvents: "none" }}>
        {drawn.map((line) => {
          // Lines between middle devices are quiet; pointing at a device lights its own and no other.
          const between = !!line.link;
          const shown = lineShown(line);
          const strong = !!lit && shown;
          const width = between ? 1.4 + Math.min((line.count ?? 1) - 1, 3) * 0.6 : 2.2;
          const [x, y] = line.points[line.points.length - 1];
          return (
            <Fragment key={line.id}>
              <polyline data-line={line.id} data-faded={!shown} fill="none" stroke={TONE_COLOR[line.tone]}
                strokeWidth={strong ? Math.max(3.2, width) : width} opacity={!shown ? FADED : between && !strong ? 0.55 : 1}
                points={line.points.map((p) => p.join(",")).join(" ")} />
              {line.count ? (
                <text data-testid={`switch-count-${line.id}`} x={x + 4} y={y - 3} fontSize={11} fontWeight={700} fill={m3.onSurface}
                  opacity={shown ? 1 : FADED}>×{line.count}</text>
              ) : null}
            </Fragment>
          );
        })}
        {namedLines.map(({ id, ...line }) => <line key={id} data-line={id} {...line} stroke={m3.rdw} strokeWidth={2.2} />)}
        {routerLines.map(({ id, ...line }) => <line key={id} data-line={id} {...line} stroke={m3.outline} strokeWidth={2.2} />)}
        {hopLines.map(([id, line]) => <line key={id} data-line={id} {...line} stroke={m3.success} strokeWidth={2.2} strokeDasharray="6 4" />)}
        {unknown.map((u) => <line key={u.id} data-line={u.id} x1={u.x1} y1={u.y1} x2={u.x2} y2={u.y2} stroke={m3.onSurface} strokeWidth={2.2} />)}
      </svg>
      {/* What a link line is pointed at or focused by: a wider stroke nobody sees, and for a routed one a dot at each end. */}
      <svg width={layout.width} height={layout.height} style={{ position: "absolute", inset: 0, pointerEvents: "none" }}>
        {layout.lines.filter((line) => line.link).map((line) => {
          const { a, b } = line.link!;
          const name = (id: string) => model.devices.get(id)!.name;
          const pointed = pointing({ kind: "link", a, b });
          return (
            <Fragment key={line.id}>
              <polyline data-testid={`switch-${line.id}`} role="button" tabIndex={0} aria-label={`link from ${name(a)} to ${name(b)}`} {...pointed}
                fill="none" stroke="transparent" strokeWidth={10} style={{ pointerEvents: "stroke", cursor: "pointer" }}
                points={line.points.map((p) => p.join(",")).join(" ")} />
              {line.routed ? [[line.points[0], b], [line.points[line.points.length - 1], a]].map((end, i) => {
                const [[x, y], other] = end as [readonly [number, number], string];
                return (
                  <circle key={i} data-testid={`switch-end-${line.id}-${i}`} role="button" tabIndex={0} aria-label={`link to ${name(other)}`} {...pointed}
                    cx={x} cy={y} r={5} fill={TONE_COLOR[line.tone]} opacity={lineShown(line) ? 1 : FADED} style={{ pointerEvents: "all", cursor: "pointer" }}>
                    <title>to {name(other)}</title>
                  </circle>
                );
              }) : null}
            </Fragment>
          );
        })}
      </svg>
      {layout.devices.map((placed) => <DeviceBox key={placed.id} model={model} placed={placed} opacity={opacity} match={focus.match} pointing={pointing} />)}
      {layout.ports.map((port) => {
        const gateway = model.gateways.get(port.port);
        const words = gateway ? `gateway ${gateway.address}` : "gateway unknown";
        const color = TONE_COLOR[port.tone];
        const shown = opacity(`gw:${port.port}`, `dev:${port.deviceId}`);
        return (
          <button key={port.id} type="button" data-port={port.port} data-tone={port.tone} data-faded={shown < 1} data-match={focus.match.has(`gw:${port.port}`)}
            aria-label={gateway?.outside ? `${words}: outside (public) address` : words}
            {...pointing({ kind: "gateway", port: port.port, deviceId: port.deviceId })}
            style={{ ...button, ...at(port.x, port.y, port.width, port.height), opacity: shown, textAlign: "center", padding: "0 2px", fontSize: 11.5, fontWeight: 700, color: TONE_INK[port.tone], background: m3.scLowest, borderRadius: 6, border: gateway?.outside ? `4px double ${color}` : `1.600px solid ${color}`, lineHeight: gateway?.outside ? "14px" : "18px", ...ellipsis, ...ring(focus.match.has(`gw:${port.port}`)) }}>
            {words}
          </button>
        );
      })}
      {layout.firewalls.map((placed) => {
        const box = model.boxByKey.get(placed.key)!;
        const shown = opacity(`fw:${box.key}`);
        const sub = [box.clustered ? "cluster" : "single device", box.standby ? "has a standby copy" : null].filter(Boolean).join(" · ");
        const also = placed.alsoOn.length ? `also on ${placed.alsoOn[0]}${placed.alsoOn.length > 1 ? ` +${placed.alsoOn.length - 1} more` : ""}` : null;
        const note = focus.path ? pathNote(focus.path, box.key) : null;
        return (
          <Fragment key={box.key}>
          <button type="button" title={box.name} data-testid={`switch-fw-${box.key}`} data-faded={shown < 1} data-match={focus.match.has(`fw:${box.key}`)}
            aria-label={[box.name, makeWord(box.vendor), sub, note, placed.alsoOn.length ? `also on ${placed.alsoOn.join(", ")}` : null].filter(Boolean).join(" · ")}
            {...pointing({ kind: "firewall", key: box.key })}
            style={{ ...button, ...at(placed.x, placed.y, placed.width, placed.height), opacity: shown, background: m3.scLowest, border: `1.500px solid ${m3.outline}`, borderRadius: 10, padding: "5px 6px", display: "flex", flexDirection: "column", gap: 2, overflow: "hidden", ...ring(focus.match.has(`fw:${box.key}`)) }}>
            <span style={{ display: "flex", gap: 6, alignItems: "center", width: "100%", minHeight: 30, flex: "none" }}>
              <ProductIcon shape="firewall" vendor={box.vendor} size={26} />
              <Name name={box.name} width={CARD_WIDTH - 47} size={12.5} />
            </span>
            {/* One line each, so that the row kept free at the bottom for the load balancer count is never written over. */}
            <span title={note ?? sub} style={{ flex: "none", fontSize: 11, lineHeight: "13px", width: "100%", color: note ? m3.onSurface : m3.onSurfaceVar, fontWeight: note ? 800 : 400, ...ellipsis }}>{note ?? sub}</span>
            {also ? <span style={{ flex: "none", fontSize: 11, lineHeight: "13px", fontWeight: 700, width: "100%", ...ellipsis }}>{also}</span> : null}
          </button>
          <HostedBalancers model={model} host={`fw:${box.key}`} match={focus.match} pointing={pointing}
            style={{ position: "absolute", left: placed.x + 8, top: placed.y + CARD_HEIGHT - HOSTED_ROW, maxWidth: CARD_WIDTH - 16, opacity: shown }} />
          </Fragment>
        );
      })}
      {layout.sides.map((placed) => {
        const shape = placed.kind === "router" ? "router" : "load_balancer";
        const words = sideWords(model, placed, layout.lines.some((l) => !l.whilePointed && l.ends.includes(placed.id)));
        const shown = placed.deviceIds.some((id) => on(`dev:${id}`)) ? 1 : FADED;
        const matched = placed.deviceIds.some((id) => focus.match.has(`dev:${id}`));
        // In a row of cards the box is as narrow as a card: its words stand one under the other.
        const inRow = !!placed.alsoOn;
        const others = placed.alsoOn?.length ? `with ${placed.alsoOn[0]}${placed.alsoOn.length > 1 ? ` +${placed.alsoOn.length - 1} more` : ""}` : null;
        const full = [words.full, placed.alsoOn?.length ? `also held by ${placed.alsoOn.join(", ")}` : null].filter(Boolean).join(" · ");
        return (
          <button key={placed.id} type="button" data-testid={`switch-${placed.id}`} data-faded={shown < 1} data-match={matched} aria-label={`${words.title}: ${full}`} title={full}
            {...pointing({ kind: "side", id: placed.id, deviceIds: placed.deviceIds })}
            style={{ ...button, ...at(placed.x, placed.y, placed.width, placed.height), opacity: shown, background: SHAPE_FILL[shape], border: `1.500px solid ${SHAPE_COLOR[shape]}`, borderRadius: 10, padding: "3px 6px", display: "flex", flexDirection: inRow ? "column" : "row", gap: inRow ? 2 : 6, alignItems: "center", justifyContent: inRow ? "center" : undefined, overflow: "hidden", ...ring(matched) }}>
            <ProductIcon shape={shape} vendor={model.devices.get(placed.deviceIds[0])!.vendor} size={inRow ? 22 : 30} />
            <span style={{ minWidth: 0, maxWidth: "100%" }}>
              {/* A counted title is lower case words, narrower than the estimate made for names in capitals. */}
              <Name name={words.title} width={placed.width - (inRow ? 0 : placed.network || placed.deviceIds.length > 1 ? 31 : 51)} size={12.5} color={SHAPE_INK[shape]} />
              <span style={{ display: "block", fontSize: 11, color: m3.onSurfaceVar, ...ellipsis }}>{inRow ? placed.network : words.sub}</span>
              {others ? <span style={{ display: "block", fontSize: 11, fontWeight: 700, ...ellipsis }}>{others}</span> : null}
            </span>
          </button>
        );
      })}
      {layout.closedSites.map((placed) => {
        const word = siteWord(placed.site);
        const site = layout.sites.find((s) => s.site === placed.site)!;
        const crossed = [...(focus.path?.hops ?? [])].filter(([key]) => site.boxKeys.has(key)).flatMap(([, hops]) => hops);
        const found = focus.hits.filter((hit) => placeOf(model, layout.sites, hit) === site).length;
        const stays = [...site.boxKeys].some((k) => passes(model, focus, `fw:${k}`)) || [...site.deviceIds].some((id) => passes(model, focus, `dev:${id}`));
        const shown = crossed.length || found ? 1 : pointed || focus.lit || !stays ? FADED : 1;
        const says = [
          crossed.length ? `on the traced path: ${hopWords(crossed)}` : null,
          found ? plural(found, "match", "matches") : null,
          placed.linkedFrom.length ? `linked to ${placed.linkedFrom.join(", ")}` : null,
        ].filter(Boolean).join(" · ");
        return (
          <button key={word} type="button" onClick={() => onSite(placed.site)} data-faded={shown < 1}
            style={{ ...button, ...at(placed.x, placed.y, placed.width, placed.height), opacity: shown, background: m3.scLowest, border: `2px dashed ${m3.outline}`, borderRadius: 14, padding: "4px 12px" }}>
            <span style={{ display: "block", fontSize: 13.5, fontWeight: 700, ...ellipsis }}>{word}, {plural(placed.firewalls, "firewall")}</span>
            <span style={{ display: "block", fontSize: 11, color: m3.onSurfaceVar, ...ellipsis }}>
              closed; open this site{says ? ` · ${says}` : ""}
            </span>
          </button>
        );
      })}
      {layout.pills.map((pill) => {
        const box = model.boxByKey.get(pill.boxKey)!;
        return (
          <span key={pill.id} data-testid={`switch-${pill.id}`}
            style={{ position: "absolute", left: pill.x, top: pill.y, transform: "translate(-50%, -50%)", pointerEvents: "none", ...ellipsis, maxWidth: CARD_WIDTH, fontSize: 12, fontWeight: 700, padding: "1px 8px", borderRadius: 10, background: m3.scLowest, color: TONE_INK[pill.tone], border: `1px solid ${TONE_COLOR[pill.tone]}`, opacity: lineLit([`fw:${pill.boxKey}`, `gw:${pill.port}`], []) ? 1 : FADED }}>
            {pillText(box, pill.deviceId, pill.port, full(pill.boxKey, pill.deviceId, pill.port))}
          </span>
        );
      })}
      {unknown.map((u) => (
        <span key={u.id} data-testid="switch-unknown-step"
          style={{ position: "absolute", left: (u.x1 + u.x2) / 2, top: (u.y1 + u.y2) / 2, transform: "translate(-50%, -50%)", pointerEvents: "none", whiteSpace: "nowrap", fontSize: 12, fontWeight: 700, padding: "1px 8px", borderRadius: 10, background: m3.scLowest, color: m3.onSurface, border: `1px solid ${m3.onSurface}` }}>
          {UNKNOWN_STEP}
        </span>
      ))}
    </>
  );
}

/** What a box under the core says of the firewalls it can show: their number and names. */
function foldNote(model: SwitchModel, placed: PlacedDevice | undefined): string | null {
  const fold = placed?.fold;
  if (!fold) return null;
  const names = fold.keys.map((key) => model.boxByKey.get(key)!.name);
  const more = names.length > FOLD_NAMES ? `, +${names.length - FOLD_NAMES} more` : "";
  return `${plural(names.length, "firewall")} ${fold.open ? "shown under it" : "not drawn"}: ${names.slice(0, FOLD_NAMES).join(", ")}${more}`;
}

/** Why the server drew no device for a gateway (`left_out`), in words; an unnamed reason is shown as sent. */
const REASON_WORDS: Readonly<Record<string, string>> = {
  no_record: "no path record or device read names a device",
  records_disagree: "the path records disagree on the device",
  record_not_usable: "the path records cannot be used for it",
  same_ip_elsewhere: "the same address is a gateway elsewhere",
  site_differs: "what is known of it is for another site",
  device_differs: "the records name another device",
  several_fit: "several devices fit equally",
  held_by_firewall: "a firewall holds the address",
  declared_apart: "its networks are declared apart",
};

/** The reasons of the answer, one line each, with what each count counts. */
export function reasonLines(middle: TopologyMiddle): readonly string[] {
  const answer = middle as TopologyMiddle & { readonly left_out?: Readonly<Record<string, number>>; readonly records_dropped?: number };
  const lines = Object.entries(answer.left_out ?? {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1] || byText(a[0], b[0]))
    .map(([reason, n]) => `${plural(n, "gateway")} not drawn: ${REASON_WORDS[reason] ?? reason}`);
  if (answer.records_dropped) lines.push(`${plural(answer.records_dropped, "path record")} set aside: several firewalls answer one of its hops differently`);
  return lines;
}

/** A closed box under the drawing for what has no place in it: its count, and on opening each one, pointable as on the map. */
function ListBox({ title, label, ids, open, onToggle, small, children, row }: {
  readonly title: string; readonly label: string; readonly ids: readonly string[]; readonly open: boolean;
  readonly onToggle: (open: boolean) => void; readonly small?: boolean; readonly children?: ReactNode;
  readonly row: (id: string) => ReactNode;
}) {
  return (
    <Box sx={{ border: `${small ? 1 : 2}px dashed ${m3.outline}`, borderRadius: `${RADIUS.card}px`, px: 1.5, py: small ? 0.75 : 1, bgcolor: m3.scLowest, alignSelf: "flex-start", maxWidth: "100%" }}>
      <Button size="small" color="inherit" aria-expanded={open} onClick={() => onToggle(!open)}
        sx={{ textTransform: "none", fontSize: small ? 12.5 : 14, fontWeight: 700, px: 0.5 }}>
        {title}
      </Button>
      {children}
      {open ? (
        <Box component="ul" aria-label={label} sx={{ display: "flex", flexWrap: "wrap", gap: 1, m: 0, mt: 1, p: 0, listStyle: "none" }}>
          {ids.slice(0, LIST_ROWS).map((id) => <li key={id}>{row(id)}</li>)}
          {ids.length > LIST_ROWS ? <li>+{ids.length - LIST_ROWS} more</li> : null}
        </Box>
      ) : null}
    </Box>
  );
}

const listed = (on: boolean, shown: boolean): CSSProperties => ({
  ...button, ...ring(on), opacity: shown ? 1 : FADED, display: "flex", gap: 8, alignItems: "center", fontSize: 12.5,
  background: m3.scLowest, border: `1px solid ${m3.outline}`, borderRadius: 8, padding: "4px 8px", overflowWrap: "break-word",
});

const UNKNOWN_STEP = "device in between not known";
const PATH_ROWS = 40;
const ELSEWHERE_ROWS = 20;

/** The traced path's firewalls in order with what stands between each two, also for those not drawn on this site. */
function PathSteps({ model, path }: { readonly model: SwitchModel; readonly path: SwitchPath }) {
  if (!path.steps.length) return null;
  const name = (key: string) => model.boxByKey.get(key)!.name;
  return (
    <Box component="ol" aria-label="Between the firewalls of the path" sx={{ m: 0, pl: 3, fontSize: 13 }}>
      {path.steps.slice(0, PATH_ROWS).map((step, i) => (
        <li key={i}>
          {name(step.from)} — {step.deviceId
            ? `${model.devices.get(step.deviceId)!.name} (gateway ${model.gateways.get(step.gatewayId!)!.address})` : UNKNOWN_STEP} — {name(step.to)}
        </li>
      ))}
      {path.steps.length > PATH_ROWS ? <li>+{path.steps.length - PATH_ROWS} more steps</li> : null}
    </Box>
  );
}

export function SwitchView({ data, middle, mapModel, labels, model, focus }: {
  readonly data: TopologyMapResponse;
  readonly middle: TopologyMiddle;
  readonly model: SwitchModel;
  readonly focus: SwitchFocus;
  /** The detailed map's model: the side panel of a unit is the same in both views. */
  readonly mapModel: MapModel;
  readonly labels: ApprovedLabelsRead;
}) {
  const [unknownOpen, setUnknownOpen] = useState(false);
  const [balancersOpen, setBalancersOpen] = useState(false);
  const [sitedOpen, setSitedOpen] = useState(false);
  const [lonelyOpen, setLonelyOpen] = useState(false);
  const frame = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(DEFAULT_WIDTH);
  useLayoutEffect(() => {
    const measure = () => setWidth(frame.current?.clientWidth || DEFAULT_WIDTH);
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, []);
  const [site, setSite] = useState<string | null | undefined>(undefined);
  /** Boxes under the core the reader opened or closed. */
  const [toggled, setToggled] = useState<ReadonlyMap<string, boolean>>(new Map());
  // What a search or a path points at has to be drawn: the box holding it opens.
  const revealKey = [...focus.match, ...(focus.path?.lit ?? [])].filter((id) => id.startsWith("fw:") || id.startsWith("gw:")).sort().join("\n");
  const layout = useMemo(() => layoutSwitches(model, { width, site, open: toggled, reveal: new Set(revealKey.split("\n")) }),
    [model, width, site, toggled, revealKey]);
  /** Pointed at, with where the pointer (or the focused element) is. */
  const [hovered, setHovered] = useState<{ readonly target: SwitchTarget; readonly x: number; readonly y: number } | null>(null);
  const [kept, setKept] = useState<SwitchTarget | null>(null);
  /** A device or map node whose own panel is shown; null with something kept shows what is kept. */
  const [panel, setPanel] = useState<string | null>(null);
  /** The card whose searched load balancers were dismissed with Esc. */
  const [dismissed, setDismissed] = useState<string | null>(null);
  const clear = () => { setHovered(null); setKept(null); setPanel(null); };
  const target = kept ?? hovered?.target ?? null;

  useEffect(() => {
    if (!target && !panel) return undefined;
    const escape = (e: globalThis.KeyboardEvent) => { if (e.key === "Escape") clear(); };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [target, panel]);

  const keep = (next: SwitchTarget) => {
    // The short card goes: the side panel is the one panel of what is kept.
    setHovered(null);
    setKept(next);
    const fold = next.kind === "device" ? layout.devices.find((d) => d.id === next.id)?.fold : undefined;
    if (fold) setToggled((before) => new Map(before).set((next as { readonly id: string }).id, !fold.open));
    setPanel(next.kind === "firewall" ? model.boxByKey.get(next.key)?.units[0]?.nodeId ?? null
      : next.kind === "device" ? next.id : next.kind === "side" && next.deviceIds.length === 1 ? next.deviceIds[0] : null);
  };
  const pointing = (next: SwitchTarget): Pointing => ({
    onMouseEnter: (e) => setHovered({ target: next, x: e.clientX, y: e.clientY }),
    onMouseLeave: () => setHovered(null),
    onFocus: (e) => {
      const r = e.currentTarget.getBoundingClientRect();
      setHovered({ target: next, x: r.right, y: r.top });
    },
    onBlur: () => setHovered(null),
    onClick: () => keep(next),
    // Handled here, and the button's own click on Enter withheld, so that it is kept once.
    onKeyDown: (e) => { if (e.key === "Enter") { e.preventDefault(); keep(next); } },
  });

  const cut = cutLine(middle);
  // Those searched for come first, so that the cap never hides them.
  const unplaced = [...layout.unplaced].sort((a, b) => Number(focus.match.has(`dev:${b}`)) - Number(focus.match.has(`dev:${a}`)));
  // Only those without a site are without a known place; a site with nothing to hold them is said apart.
  const balancerLists = [
    { title: "Load balancers without a known place", where: "among the load balancers without a known place", on: "is on a load balancer without a known place",
      ids: unplaced.filter((id) => !model.devices.get(id)!.site), open: balancersOpen, setOpen: setBalancersOpen },
    { title: "Load balancers with a site but no known holder", where: "among the load balancers with a site but no known holder", on: "is on a load balancer with no known holder",
      ids: unplaced.filter((id) => !!model.devices.get(id)!.site), open: sitedOpen, setOpen: setSitedOpen },
  ];
  const lonely = [...layout.lonely].sort((a, b) => Number(focus.match.has(`dev:${b}`)) - Number(focus.match.has(`dev:${a}`)));
  const lonelyRouters = lonely.filter((id) => model.devices.get(id)!.kind === "router").length;
  const [lonelyOne, lonelyMany] = !lonelyRouters ? ["switch", "switches"]
    : lonelyRouters === lonely.length ? ["router", "routers"] : ["switch or router", "switches and routers"];
  const unranked = model.boxes.filter((b) => b.connections.length === 0);
  const found = (b: FwBox) => Number(focus.match.has(`fw:${b.key}`) || !!focus.path?.hops.has(b.key));
  const unknownBoxes = [...unranked].sort((a, b) => found(b) - found(a)).map((b) => b.key);
  const crossed = unknownBoxes.flatMap((key) => focus.path?.hops.get(key) ?? []);
  // A search hit that is not drawn now is named, with the button that opens the box holding it.
  const drawnDevices = new Set([...layout.devices.map((d) => d.id), ...layout.sides.flatMap((s) => s.deviceIds)]);
  const cardOfHost = (host: string) => (host.startsWith("fw:") ? layout.firewalls.find((f) => f.key === host.slice(3))
    : layout.devices.find((d) => d.id === host.slice(4)));
  for (const [id, host] of model.hosted) if (cardOfHost(host)) drawnDevices.add(id);
  // A searched load balancer that a card here holds opens that card's list without the pointer.
  const searched = focus.hits.map((hit) => (hit.kind === "gateway" ? model.gateways.get(hit.id)!.device_id : hit.kind === "device" ? hit.id : ""))
    .find((id) => { const host = model.hosted.get(id); return !!host && !!cardOfHost(host); });
  const searchedHost = searched ? model.hosted.get(searched)! : null;
  const opened = searchedHost && !hovered && !kept && !panel && dismissed !== `${searchedHost}|${searched}` ? cardOfHost(searchedHost)! : null;
  useEffect(() => {
    if (!opened) return undefined;
    const escape = (e: globalThis.KeyboardEvent) => { if (e.key === "Escape") setDismissed(`${searchedHost}|${searched}`); };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [opened, searchedHost, searched]);
  const elsewhere = focus.hits.flatMap((hit) => {
    const deviceId = hit.kind === "gateway" ? model.gateways.get(hit.id)!.device_id : hit.id;
    const details = { hit, word: "Show its details", open: () => { clear(); setPanel(deviceId); } };
    const list = hit.kind === "firewall" ? undefined : balancerLists.find((l) => l.ids.includes(deviceId));
    if (list) {
      return hit.kind === "gateway" ? [{ ...details, where: list.on }]
        : list.open ? [] : [{ hit, where: list.where, word: "Open that list", open: () => list.setOpen(true) }];
    }
    if (hit.kind !== "firewall" && layout.lonely.includes(deviceId)) {
      return lonelyOpen ? [] : [{ hit, where: `among the ${lonelyMany} without a known link`, word: "Open that list", open: () => setLonelyOpen(true) }];
    }
    const place = placeOf(model, layout.sites, hit);
    if (place !== "unknown" && place.site === layout.site) {
      return hit.kind === "firewall" || drawnDevices.has(deviceId) ? [] : [{ ...details, where: "has no box of its own here" }];
    }
    return place === "unknown"
      ? (unknownOpen ? [] : [{ hit, where: "among the firewalls whose switch is not known yet", word: "Open that list", open: () => setUnknownOpen(true) }])
      : [{ hit, where: `in ${siteWord(place.site)}`, word: `Open ${siteWord(place.site)}`, open: () => { clear(); setSite(place.site); } }];
  });

  const close = (id: string | null) => { if (id) setPanel(id); else clear(); };
  const unitBox = panel && !model.devices.has(panel) ? model.boxByKey.get(model.boxOfNode.get(panel) ?? "") : undefined;
  const hoverNote = hovered?.target.kind === "firewall" && focus.path ? pathNote(focus.path, hovered.target.key)
    : hovered?.target.kind === "device" ? foldNote(model, layout.devices.find((d) => d.id === (hovered.target as { readonly id: string }).id)) : null;
  const empty = model.boxes.length === 0 && model.devices.size === 0;
  return (
    <Box data-testid="switch-view" sx={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}>
      <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "baseline", columnGap: 2 }}>
        <Typography component="h3" variant="subtitle1" data-testid="switch-site" sx={{ fontWeight: 700 }}>
          {layout.sites.some((s) => s.site !== null) ? siteWord(layout.site) : "Between the firewalls"}
        </Typography>
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
          Firewalls connect to the switch, load balancer and ACI fabric between them. The number on a line is the firewall's own address on that side; point at a port, a device or a firewall, click it for the detail.
          {layout.devices.some((d) => d.fold) ? " A click or Enter on a narrow box under the core shows or hides its firewalls." : ""}
        </Typography>
      </Box>
      {elsewhere.length ? (
        <Box component="ul" aria-label="Matches not drawn here" sx={{ m: 0, pl: 2, fontSize: 13 }}>
          {elsewhere.slice(0, ELSEWHERE_ROWS).map(({ hit, where, word, open }) => (
            <li key={`${hit.kind}:${hit.id}`}>{hit.name} {where} <M3Button emphasis="text" onClick={open}>{word}</M3Button></li>
          ))}
          {elsewhere.length > ELSEWHERE_ROWS ? <li>+{elsewhere.length - ELSEWHERE_ROWS} more matches not drawn here</li> : null}
        </Box>
      ) : null}
      {focus.path ? <PathSteps model={model} path={focus.path} /> : null}
      {empty ? <StatePanel variant="empty" title="No unit in the snapshot" body="The topology was built from no firewall inventory, so there is nothing to draw." /> : null}
      <Box ref={frame} sx={{ display: empty ? "none" : "block", overflowX: "auto", border: `1px solid ${m3.outlineVar}`, borderRadius: 3, bgcolor: m3.scLow, minWidth: 0 }}>
        <div role="group" aria-label="Simple network map" data-testid="switch-canvas" style={{ position: "relative", width: layout.width, height: layout.height, color: m3.onSurface }}
          onClick={(e) => { if (!(e.target as Element).closest('button, [role="button"]')) clear(); }}>
          <SwitchDrawing model={model} layout={layout} target={target} focus={focus} pointing={pointing}
            onSite={(next) => { clear(); setSite(next); }} />
          {opened ? (
            <HoverCard model={model} note={null}
              target={{ kind: "side", id: `in:${searchedHost}`, deviceIds: [...balancersOn(model, searchedHost!)]
                .sort((a, b) => Number(focus.match.has(`dev:${b}`)) - Number(focus.match.has(`dev:${a}`))) }}
              place={{ position: "absolute", left: Math.max(8, Math.min(opened.x, layout.width - 328)), top: opened.y + opened.height + 8, width: 320 }} />
          ) : null}
        </div>
      </Box>
      {balancerLists.filter((l) => l.ids.length).map((list) => (
        <ListBox key={list.title} title={`${list.title} (${list.ids.length})`} label={list.title}
          ids={list.ids} open={list.open} onToggle={list.setOpen}
          row={(id) => {
            const device = model.devices.get(id)!;
            const shown = passes(model, focus, `dev:${id}`);
            return (
              <button type="button" {...pointing({ kind: "device", id })} data-match={focus.match.has(`dev:${id}`)} data-faded={!shown}
                style={listed(focus.match.has(`dev:${id}`), shown)}>
                <ProductIcon shape="load_balancer" vendor={device.vendor} size={24} />
                {device.name}
                <VendorMark vendor={device.vendor} />
                <span style={{ color: m3.onSurfaceVar }}>{device.site ? `${device.site}: ` : "no record names its site; "}{unplacedReason(model, id)}</span>
              </button>
            );
          }} />
      ))}
      {lonely.length ? (
        <ListBox small title={`${plural(lonely.length, `more ${lonelyOne}`, `more ${lonelyMany}`)} without a known link`}
          label={`${lonelyMany[0].toUpperCase()}${lonelyMany.slice(1)} without a known link`} ids={lonely} open={lonelyOpen} onToggle={setLonelyOpen}
          row={(id) => {
            const device = model.devices.get(id)!;
            const shown = passes(model, focus, `dev:${id}`);
            return (
              <button type="button" {...pointing({ kind: "device", id })} data-match={focus.match.has(`dev:${id}`)} data-faded={!shown}
                style={listed(focus.match.has(`dev:${id}`), shown)}>
                <ProductIcon shape={shapeOf(device.kind)} vendor={device.vendor} size={24} />
                {device.name}{device.unread_links ? ` · ${unreadWords(device.unread_links)}` : ""}
              </button>
            );
          }} />
      ) : null}
      <Box component="ul" aria-label="Legend" sx={{ display: "flex", flexWrap: "wrap", gap: 2, m: 0, p: 0, listStyle: "none" }}>
        {LEGEND.map(([tone, word]) => (
          <Box component="li" key={tone} sx={{ display: "flex", alignItems: "center", gap: 0.75, fontSize: 12 }}>
            <span aria-hidden="true" style={{ width: 28, borderTop: `3px solid ${TONE_COLOR[tone]}`, height: 0 }} />
            {word}
          </Box>
        ))}
      </Box>
      <Typography variant="caption" data-testid="switch-evidence" sx={{ color: m3.onSurfaceVar }}>{evidenceLine(data, middle)}</Typography>
      {cut ? <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{cut}</Typography> : null}
      {unknownBoxes.length ? (
        <ListBox small title={`${plural(unknownBoxes.length, "firewall")} whose switch is not known yet`} label="Firewalls whose switch is not known yet"
          ids={unknownBoxes} open={unknownOpen} onToggle={setUnknownOpen}
          row={(key) => {
            const box = model.boxByKey.get(key)!;
            const shown = passes(model, focus, `fw:${key}`);
            const note = focus.path ? pathNote(focus.path, key) : null;
            return (
              <Box sx={{ display: "flex", alignItems: "center", gap: 0.75 }}>
                <button type="button" {...pointing({ kind: "firewall", key })} data-match={focus.match.has(`fw:${key}`)} data-faded={!shown}
                  style={listed(focus.match.has(`fw:${key}`), shown)}>
                  <ProductIcon shape="firewall" vendor={box.vendor} size={24} />
                  {box.name}{box.standby ? " · has a standby copy" : ""}{note ? ` · ${note}` : ""}
                </button>
                <HostedBalancers model={model} host={`fw:${key}`} match={focus.match} pointing={pointing} style={{}} />
              </Box>
            );
          }}>
          {crossed.length ? <Typography variant="caption" sx={{ display: "block", fontWeight: 700 }}>on the traced path: {hopWords(crossed)}</Typography> : null}
          <Box component="ul" aria-label="Why" sx={{ m: 0, pl: 2.5, fontSize: 12, color: m3.onSurfaceVar }}>
            {(reasonLines(middle).length ? reasonLines(middle) : ["The answer gives no reason."]).map((line) => <li key={line}>{line}</li>)}
          </Box>
        </ListBox>
      ) : null}
      {hovered ? (
        <HoverCard model={model} target={hovered.target} note={hoverNote}
          place={cardPlace(hovered, { width: window.innerWidth, height: window.innerHeight }, frame.current?.getBoundingClientRect().left ?? 0)} />
      ) : null}
      {kept || panel ? (
        <Box data-testid="switch-panel" sx={{ position: "fixed", top: 72, right: 16, width: "min(420px, calc(100vw - 32px))", zIndex: 1240, boxShadow: m3.e2 }}>
          {panel && model.devices.has(panel) ? <MiddlePanel model={model} middle={middle} deviceId={panel} onSelect={close} />
            : panel ? (
              <MapSidePanel model={mapModel} selected={panel} labels={labels} onSelect={close}
                intro={unitBox ? <FirewallBody model={model} box={unitBox} onOpenUnit={setPanel} /> : null} />
            ) : (
              <Frame title={cardTitle(model, kept!)} onClose={clear}>
                <TargetBody model={model} target={kept!} onOpenUnit={setPanel} />
              </Frame>
            )}
        </Box>
      ) : null}
    </Box>
  );
}

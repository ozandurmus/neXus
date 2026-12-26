/**
 * What the simple map says of a gateway, a firewall or a middle device: a short card near the pointer for the one pointed
 * at, and the full tables for the side panel of the one kept. Both float over the page, so that nothing on the map moves.
 */
import { type CSSProperties, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import type { TopologyMiddleDevice, TopologyMiddleGateway } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { relativeAge } from "../../../ui-kit/time";
import { MONO, m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { Table } from "./MapSidePanel";
import { makeWord } from "../../../shared-domain/ProductIcons";
import {
  CORE_PAIR_BASIS, UNKNOWN_KIND, hangsOn, kindWord, plural, portKey, unreadNetworks, type FwBox, type FwConnection, type SwitchModel,
} from "./switchModel";

/** At most this many rows of one list in the card; the rest is said as "+N more". */
export const CARD_ROWS = 20;

export type SwitchTarget =
  | { readonly kind: "gateway"; readonly port: string; readonly deviceId: string }
  | { readonly kind: "device"; readonly id: string }
  | { readonly kind: "firewall"; readonly key: string }
  | { readonly kind: "link"; readonly a: string; readonly b: string }
  | { readonly kind: "side"; readonly id: string; readonly deviceIds: readonly string[] };

const muted = { color: m3.onSurfaceVar };
const Line = ({ children, strong }: { readonly children: ReactNode; readonly strong?: boolean }) =>
  <Typography variant="body2" sx={strong ? { fontWeight: 600 } : muted}>{children}</Typography>;
const More = ({ n, what }: { readonly n: number; readonly what: string }) =>
  n > 0 ? <Typography variant="caption" sx={{ display: "block", ...muted }}>+{n} more {what}</Typography> : null;
const Mono = ({ children }: { readonly children: ReactNode }) => <span style={{ fontFamily: MONO }}>{children}</span>;
const age = (at: string | null) => (at ? relativeAge(at) : "UNKNOWN");

/** Where "this device holds the gateway" comes from. */
export function holderWords(device: TopologyMiddleDevice, records: number, gatewayEvidence?: string): string {
  if (device.kind === UNKNOWN_KIND) return "no path record or device read names a device for this gateway";
  return device.evidence === "DEVICE_READ" && gatewayEvidence !== "PATH_RECORDS" ? `read from the device ${age(device.read_at)}`
    : `${plural(records, "path record")} ${records === 1 ? "names" : "name"} this device; not read from the switch itself`;
}

const SHOWN_TOGETHER = "shown together; not proven to be a pair";

const firewallName = (box: FwBox, nodeId: string) => {
  const context = box.units.find((u) => u.nodeId === nodeId)?.context;
  return context ? `${box.name} · ${context}` : box.name;
};
const connectionCells = (c: FwConnection) => [
  <Mono key="a">{c.address ?? "UNKNOWN"}</Mono>,
  <Mono key="i">{c.interfaceName ?? "UNKNOWN"}</Mono>,
  <Mono key="m">{c.otherAddresses.length ? c.otherAddresses.join(", ") : "none read"}</Mono>,
  `${plural(c.routeCount, "route")}${c.defaultRoute ? " · default route" : ""}`,
];
const HEAD = ["Address", "Interface", "Member addresses", "Routes"] as const;

function GatewayBody({ model, port, deviceId }: { readonly model: SwitchModel; readonly port: string; readonly deviceId: string }) {
  const gateway = model.gateways.get(port);
  const device = model.devices.get(deviceId)!;
  const rows = model.boxes.flatMap((box) => box.connections
    .filter((c) => c.deviceId === deviceId && portKey(deviceId, c.gatewayId) === port)
    .map((c) => ({ box, c })));
  return (
    <>
      {gateway ? <Line>network <Mono>{gateway.network ?? "UNKNOWN"}</Mono>{gateway.outside ? " · outside (public) address" : ""}</Line>
        : <Line>These firewalls connect to this device; no gateway address is known for it.</Line>}
      <Line>On {device.name} ({kindWord(device)})</Line>
      {device.shown_together ? <Line strong>{SHOWN_TOGETHER}</Line> : null}
      {gateway ? <Line>{holderWords(device, gateway.records, gateway.evidence)}</Line> : null}
      {gateway && gateway.against > 0 ? (
        <Line strong>{plural(gateway.against, "path record")} {gateway.against === 1 ? "names" : "name"} another device for this gateway.</Line>
      ) : null}
      <Table label="Firewalls on this gateway" head={["Firewall", ...HEAD]}
        rows={rows.slice(0, CARD_ROWS).map(({ box, c }) => [firewallName(box, c.nodeId), ...connectionCells(c)])} />
      <More n={rows.length - CARD_ROWS} what="connections" />
    </>
  );
}

export function FirewallBody({ model, box, onOpenUnit }: { readonly model: SwitchModel; readonly box: FwBox; readonly onOpenUnit: (nodeId: string) => void }) {
  return (
    <>
      <Line>
        {box.clustered ? `cluster of ${box.memberCount}` : "single device"}
        {box.memberNames.length > 1 ? `: ${box.memberNames.join(", ")}` : ""}
      </Line>
      {box.standby ? (
        <Line>has a standby copy: {box.standby.names.join(", ")} ({box.standby.sameAddresses} of {box.standby.addresses} addresses the same)</Line>
      ) : null}
      {box.connections.length === 0 ? <Line>Its switch is not known yet.</Line> : (
        <>
          <Table label="Connections of this firewall" head={["Connects to", "Gateway", ...HEAD]}
            rows={box.connections.slice(0, CARD_ROWS).map((c) => [
              `${model.devices.get(c.deviceId)!.name}${box.units.length > 1 ? ` (${firewallName(box, c.nodeId)})` : ""}`,
              <Mono key="g">{model.gateways.get(c.gatewayId ?? "")?.address ?? "UNKNOWN"}</Mono>,
              ...connectionCells(c),
            ])} />
          <More n={box.connections.length - CARD_ROWS} what="connections" />
        </>
      )}
      {box.units.length > 1 ? (
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1 }} aria-label="Units of this box">
          {box.units.slice(0, CARD_ROWS).map((u) => (
            <M3Button key={u.nodeId} emphasis="outlined" onClick={() => onOpenUnit(u.nodeId)}>Panel: {u.context ?? "main"}</M3Button>
          ))}
          <More n={box.units.length - CARD_ROWS} what="units" />
        </Box>
      ) : null}
    </>
  );
}

function gatewayLine(g: TopologyMiddleGateway, device: TopologyMiddleDevice) {
  return (
    <li key={g.id}>
      <Line>
        gateway <Mono>{g.address}</Mono> · network <Mono>{g.network ?? "UNKNOWN"}</Mono>{g.outside ? " · outside" : ""}
        {g.against > 0 ? ` · ${plural(g.against, "path record")} against` : ""}
        {device.evidence === "DEVICE_READ" && g.evidence === "PATH_RECORDS" ? " · known from path records only" : ""}
      </Line>
    </li>
  );
}

/** "192.0.2.64/27 as 192.0.2.66", one per network the device stands on. */
export const standWords = (model: SwitchModel, id: string) => (model.stands.get(id) ?? [])
  .map((s) => `${s.network ?? "network UNKNOWN"} as ${s.address}${s.floating ? " (floating)" : ""}`);

/** "192.0.2.65 on SW-BRAVO": where the default route goes, and who holds that address when it is known. */
export const defaultHopWords = (model: SwitchModel, id: string) => (model.nextHops.get(id) ?? []).filter((h) => h.isDefault)
  .map((h) => `${h.address} on ${h.holder ? (h.holder.kind === "box" ? model.boxByKey.get(h.holder.id)!.name : model.devices.get(h.holder.id)!.name) : "a device not known"}`);

const standLines = (model: SwitchModel, id: string): readonly string[] => {
  const on = standWords(model, id);
  const hops = defaultHopWords(model, id);
  return [
    ...(on.length ? [`on ${on.slice(0, SHORT_ROWS).join(", ")}${on.length > SHORT_ROWS ? `, +${on.length - SHORT_ROWS} more networks` : ""}`] : []),
    ...(hops.length ? [`default next hop ${hops.slice(0, SHORT_ROWS).join(", ")}${hops.length > SHORT_ROWS ? `, +${hops.length - SHORT_ROWS} more` : ""}`] : []),
  ];
};

function DeviceBody({ model, device }: { readonly model: SwitchModel; readonly device: TopologyMiddleDevice }) {
  const gateways = [...model.gateways.values()].filter((g) => g.device_id === device.id);
  const linked = model.links.filter((l) => l.a === device.id || l.b === device.id)
    .map((l) => model.devices.get(l.a === device.id ? l.b : l.a)!.name);
  return (
    <>
      <Line>{kindWord(device)} · {hangsOn(model, device)}</Line>
      {model.devices.get(device.id)?.core_pair ? <Line strong>{CORE_PAIR_BASIS}</Line> : null}
      {device.members.length ? <Line>{device.members.slice(0, CARD_ROWS).join(", ")}</Line> : null}
      <More n={device.members.length - CARD_ROWS} what="members" />
      {device.shown_together ? <Line strong>{SHOWN_TOGETHER}</Line> : null}
      <Line>{holderWords(device, device.records)}</Line>
      {gateways.length ? <Box component="ul" sx={{ m: 0, pl: 2 }}>{gateways.slice(0, CARD_ROWS).map((g) => gatewayLine(g, device))}</Box> : null}
      <More n={gateways.length - CARD_ROWS} what="gateways" />
      {standLines(model, device.id).map((line) => <Line key={line}>{line}</Line>)}
      {linked.length ? <Line>Linked to {linked.slice(0, CARD_ROWS).join(", ")}</Line> : null}
      <More n={linked.length - CARD_ROWS} what="linked devices" />
      {device.unread_links ? <Line>{device.unread_links} {device.unread_links === 1 ? "link to a device that is" : "links to devices that are"} not read</Line> : null}
    </>
  );
}

export function cardTitle(model: SwitchModel, target: SwitchTarget): string {
  if (target.kind === "gateway") return `gateway ${model.gateways.get(target.port)?.address ?? "unknown"}`;
  if (target.kind === "firewall") return model.boxByKey.get(target.key)?.name ?? "Not on the map";
  if (target.kind === "link") return `${model.devices.get(target.a)!.name} to ${model.devices.get(target.b)!.name}`;
  if (target.kind === "device") return model.devices.get(target.id)?.name ?? "Not on the map";
  if (target.deviceIds.length === 1) return model.devices.get(target.deviceIds[0])!.name;
  const balancers = target.deviceIds.every((id) => model.devices.get(id)!.kind === "load_balancer");
  return `${target.deviceIds.length} ${balancers ? "load balancers" : "devices"}`;
}

/** The full account of what is kept, inside the side panel. A group of devices offers each one's own panel. */
export function TargetBody({ model, target, onOpenUnit }: {
  readonly model: SwitchModel; readonly target: SwitchTarget; readonly onOpenUnit: (id: string) => void;
}) {
  if (target.kind === "gateway") return <GatewayBody model={model} port={target.port} deviceId={target.deviceId} />;
  if (target.kind === "firewall") {
    const box = model.boxByKey.get(target.key);
    return box ? <FirewallBody model={model} box={box} onOpenUnit={onOpenUnit} /> : null;
  }
  if (target.kind === "device") return <DeviceBody model={model} device={model.devices.get(target.id)!} />;
  const ids = target.kind === "link" ? [target.a, target.b] : target.deviceIds;
  return (
    <>
      {target.kind === "link" ? <Line strong>{linkWords(model, target.a, target.b)}</Line> : null}
      {ids.slice(0, CARD_ROWS).map((id) => (
        <Box key={id}>
          <Line strong>{model.devices.get(id)!.name}</Line>
          <M3Button emphasis="text" onClick={() => onOpenUnit(id)}>Panel: {model.devices.get(id)!.name}</M3Button>
          <DeviceBody model={model} device={model.devices.get(id)!} />
        </Box>
      ))}
      <More n={ids.length - CARD_ROWS} what="devices" />
    </>
  );
}

/** What a link between two middle devices rests on. */
function linkWords(model: SwitchModel, a: string, b: string): string {
  const link = model.links.find((l) => (l.a === a && l.b === b) || (l.a === b && l.b === a));
  return [
    link?.networks ? `${plural(link.networks, "network")} both hold an address in` : null,
    link?.records ? plural(link.records, "path record") : null,
  ].filter(Boolean).join(" · ") || "linked; no shared network or path record is counted";
}

// ---- the short card -------------------------------------------------------------------------------------------------

const CARD_WIDTH_PX = 320;
/** Connections or devices named on the short card; the rest is counted. */
const SHORT_ROWS = 3;
const GAP = 16;

/**
 * Where the short card stands: beside the pointer, on the side with room, and never left of the drawing's own frame, so
 * that it never covers the menu.
 */
export function cardPlace(pointer: { readonly x: number; readonly y: number }, view: { readonly width: number; readonly height: number }, frameLeft: number): CSSProperties {
  const floor = Math.max(frameLeft, 0) + 8;
  const width = Math.max(160, Math.min(CARD_WIDTH_PX, view.width - floor - 8));
  const beside = pointer.x + GAP + width <= view.width - 8 ? pointer.x + GAP : pointer.x - GAP - width;
  const below = pointer.y <= view.height / 2;
  return {
    left: Math.max(beside, floor), width,
    ...(below ? { top: pointer.y + GAP } : { bottom: view.height - pointer.y + GAP }),
  };
}

const vendorOf = (device: TopologyMiddleDevice) => (device.kind === UNKNOWN_KIND ? null : makeWord(device.vendor));
const deviceLine = (model: SwitchModel, device: TopologyMiddleDevice) =>
  [kindWord(device), vendorOf(device), hangsOn(model, device)].filter(Boolean).join(" · ");

/** The few lines of the short card, one fact each. */
export function shortLines(model: SwitchModel, target: SwitchTarget): readonly string[] {
  const more = (n: number, what: string) => (n > SHORT_ROWS ? [`+${n - SHORT_ROWS} more ${what}`] : []);
  if (target.kind === "gateway") {
    const gateway = model.gateways.get(target.port);
    const device = model.devices.get(target.deviceId)!;
    const firewalls = model.boxes.filter((b) => b.connections.some((c) => portKey(c.deviceId, c.gatewayId) === target.port)).length;
    return [
      gateway ? `network ${gateway.network ?? "UNKNOWN"}${gateway.outside ? " · outside (public) address" : ""}` : "no gateway address is known",
      `on ${device.name} (${kindWord(device)})`,
      ...(device.shown_together ? [SHOWN_TOGETHER] : []),
      plural(firewalls, "firewall") + " on it",
      ...(gateway && gateway.against > 0 ? [`${plural(gateway.against, "path record")} ${gateway.against === 1 ? "names" : "name"} another device`] : []),
    ];
  }
  if (target.kind === "firewall") {
    const box = model.boxByKey.get(target.key);
    if (!box) return [];
    return [
      `${makeWord(box.vendor)} · ${box.clustered ? `cluster of ${box.memberCount}` : "single device"}`,
      ...(box.standby ? [`has a standby copy: ${box.standby.names.join(", ")}`] : []),
      ...(box.connections.length === 0 ? ["Its switch is not known yet."] : box.connections.slice(0, SHORT_ROWS).map((c) =>
        `${model.devices.get(c.deviceId)!.name} · gateway ${model.gateways.get(c.gatewayId ?? "")?.address ?? "UNKNOWN"} · ${c.address ?? "address UNKNOWN"}`)),
      ...more(box.connections.length, "connections"),
    ];
  }
  if (target.kind === "link") return [linkWords(model, target.a, target.b)];
  if (target.kind === "device") {
    const device = model.devices.get(target.id)!;
    return [
      deviceLine(model, device),
      ...(device.core_pair ? [CORE_PAIR_BASIS] : []),
      ...(device.members.length > 1 ? [device.members.join(", ")] : []),
      ...(device.shown_together ? [SHOWN_TOGETHER] : []),
      ...standLines(model, device.id),
      ...(device.unread_links ? [`${device.unread_links} not read: ${unreadNetworks(model, device.id, CARD_ROWS)}`] : []),
    ];
  }
  const devices = target.deviceIds.map((id) => model.devices.get(id)!);
  return [...devices.slice(0, SHORT_ROWS).flatMap((d) => [
    `${d.name}: ${[kindWord(d), vendorOf(d), d.members.length > 1 ? d.members.join(", ") : null].filter(Boolean).join(" · ")}`, ...standLines(model, d.id),
  ]), ...more(devices.length, "devices")];
}

export function HoverCard({ model, target, note, place }: {
  readonly model: SwitchModel;
  readonly target: SwitchTarget;
  /** What the drawing itself says of it: the path, or where else it is connected. */
  readonly note: string | null;
  readonly place: CSSProperties;
}) {
  return (
    <Box data-testid="switch-card" role="tooltip"
      style={place}
      sx={{
        position: "fixed", zIndex: 1250, p: 1.5, bgcolor: m3.scLowest, color: m3.onSurface, border: `1px solid ${m3.outline}`,
        borderRadius: `${RADIUS.card}px`, boxShadow: m3.e2, pointerEvents: "none", overflowWrap: "break-word",
      }}>
      <Typography component="p" variant="subtitle2">{cardTitle(model, target)}</Typography>
      {shortLines(model, target).map((line, i) => <Line key={i}>{line}</Line>)}
      {note ? <Line strong>{note}</Line> : null}
      <Typography variant="caption" sx={{ display: "block", ...muted }}>Click or press Enter for the details.</Typography>
    </Box>
  );
}

/**
 * What the simple map says of the thing pointed at or kept: a gateway with its firewalls, a firewall with all its
 * connections, or a middle device. It floats over the page, so that nothing on the map moves.
 */
import { type ReactNode } from "react";
import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import type { TopologyMiddleDevice, TopologyMiddleGateway } from "../../../auth/adminApi";
import { relativeAge } from "../../../ui-kit/time";
import { MONO, m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { Table } from "./MapSidePanel";
import { hangsOn, kindWord, plural, portKey, type FwBox, type FwConnection, type SwitchModel } from "./switchModel";

/** At most this many rows of one list in the card; the rest is said as "+N more". */
export const CARD_ROWS = 20;

export type SwitchTarget =
  | { readonly kind: "gateway"; readonly port: string; readonly deviceId: string }
  | { readonly kind: "device"; readonly id: string }
  | { readonly kind: "firewall"; readonly key: string }
  | { readonly kind: "side"; readonly id: string; readonly deviceIds: readonly string[] };

const muted = { color: m3.onSurfaceVar };
const Line = ({ children, strong }: { readonly children: ReactNode; readonly strong?: boolean }) =>
  <Typography variant="body2" sx={strong ? { fontWeight: 600 } : muted}>{children}</Typography>;
const More = ({ n, what }: { readonly n: number; readonly what: string }) =>
  n > 0 ? <Typography variant="caption" sx={{ display: "block", ...muted }}>+{n} more {what}</Typography> : null;
const Mono = ({ children }: { readonly children: ReactNode }) => <span style={{ fontFamily: MONO }}>{children}</span>;
const age = (at: string | null) => (at ? relativeAge(at) : "UNKNOWN");

/** Where "this device holds the gateway" comes from. */
export function holderWords(device: TopologyMiddleDevice, records: number): string {
  return device.evidence === "DEVICE_READ" ? `read from the device ${age(device.read_at)}`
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
      {gateway ? <Line>{holderWords(device, gateway.records)}</Line> : null}
      {gateway && gateway.against > 0 ? (
        <Line strong>{plural(gateway.against, "path record")} {gateway.against === 1 ? "names" : "name"} another device for this gateway.</Line>
      ) : null}
      <Table label="Firewalls on this gateway" head={["Firewall", ...HEAD]}
        rows={rows.slice(0, CARD_ROWS).map(({ box, c }) => [firewallName(box, c.nodeId), ...connectionCells(c)])} />
      <More n={rows.length - CARD_ROWS} what="connections" />
    </>
  );
}

function FirewallBody({ model, box, onOpenUnit }: { readonly model: SwitchModel; readonly box: FwBox; readonly onOpenUnit: (nodeId: string) => void }) {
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
            <button key={u.nodeId} type="button" onClick={() => onOpenUnit(u.nodeId)}>Panel: {u.context ?? "main"}</button>
          ))}
          <More n={box.units.length - CARD_ROWS} what="units" />
        </Box>
      ) : null}
    </>
  );
}

function gatewayLine(g: TopologyMiddleGateway) {
  return (
    <li key={g.id}>
      <Line>
        gateway <Mono>{g.address}</Mono> · network <Mono>{g.network ?? "UNKNOWN"}</Mono>{g.outside ? " · outside" : ""}
        {g.against > 0 ? ` · ${plural(g.against, "path record")} against` : ""}
      </Line>
    </li>
  );
}

function DeviceBody({ model, device }: { readonly model: SwitchModel; readonly device: TopologyMiddleDevice }) {
  const gateways = [...model.gateways.values()].filter((g) => g.device_id === device.id);
  const linked = model.links.filter((l) => l.a === device.id || l.b === device.id)
    .map((l) => model.devices.get(l.a === device.id ? l.b : l.a)!.name);
  return (
    <>
      <Line>{kindWord(device)} · {hangsOn(model, device)}</Line>
      {device.members.length ? <Line>{device.members.slice(0, CARD_ROWS).join(", ")}</Line> : null}
      <More n={device.members.length - CARD_ROWS} what="members" />
      {device.shown_together ? <Line strong>{SHOWN_TOGETHER}</Line> : null}
      <Line>{holderWords(device, device.records)}</Line>
      {gateways.length ? <Box component="ul" sx={{ m: 0, pl: 2 }}>{gateways.slice(0, CARD_ROWS).map(gatewayLine)}</Box> : null}
      <More n={gateways.length - CARD_ROWS} what="gateways" />
      {linked.length ? <Line>Linked to {linked.slice(0, CARD_ROWS).join(", ")}</Line> : null}
      <More n={linked.length - CARD_ROWS} what="linked devices" />
    </>
  );
}

export function cardTitle(model: SwitchModel, target: SwitchTarget): string {
  if (target.kind === "gateway") return `gateway ${model.gateways.get(target.port)?.address ?? "unknown"}`;
  if (target.kind === "firewall") return model.boxByKey.get(target.key)?.name ?? "Not on the map";
  if (target.kind === "device") return model.devices.get(target.id)?.name ?? "Not on the map";
  return target.deviceIds.length === 1 ? model.devices.get(target.deviceIds[0])!.name : `${target.deviceIds.length} devices`;
}

export function SwitchCard({ model, target, kept, left, onClose, onOpenUnit }: {
  readonly model: SwitchModel;
  readonly target: SwitchTarget;
  /** Kept by a click or Enter: it takes the pointer and can be closed. */
  readonly kept: boolean;
  /** Stands at the left, when the side panel has the right. */
  readonly left: boolean;
  readonly onClose: () => void;
  readonly onOpenUnit: (nodeId: string) => void;
}) {
  const box = target.kind === "firewall" ? model.boxByKey.get(target.key) : undefined;
  return (
    <Box data-testid="switch-card" role="region" aria-label="Details" data-kept={kept}
      sx={{
        position: "fixed", bottom: 16, ...(left ? { left: 16 } : { right: 16 }), zIndex: 1250, width: "min(640px, calc(100vw - 32px))",
        maxHeight: "46vh", overflow: "auto", p: 2, bgcolor: m3.scLowest, color: m3.onSurface, border: `1px solid ${m3.outline}`,
        borderRadius: `${RADIUS.card}px`, boxShadow: m3.e2, pointerEvents: kept ? "auto" : "none",
      }}>
      <Box sx={{ display: "flex", justifyContent: "space-between", gap: 1, alignItems: "flex-start" }}>
        <Typography component="h4" variant="h6" sx={{ wordBreak: "break-word" }}>{cardTitle(model, target)}</Typography>
        {kept ? <button type="button" onClick={onClose}>Close details</button> : null}
      </Box>
      {target.kind === "gateway" ? <GatewayBody model={model} port={target.port} deviceId={target.deviceId} />
        : target.kind === "firewall" ? (box ? <FirewallBody model={model} box={box} onOpenUnit={onOpenUnit} /> : null)
          : target.kind === "device" ? <DeviceBody model={model} device={model.devices.get(target.id)!} />
            : target.deviceIds.slice(0, CARD_ROWS).map((id) => (
              <Box key={id} sx={{ mt: 1 }}>
                {target.deviceIds.length > 1 ? <Line strong>{model.devices.get(id)!.name}</Line> : null}
                {target.deviceIds.length > 1 && kept ? <button type="button" onClick={() => onOpenUnit(id)}>Panel: {model.devices.get(id)!.name}</button> : null}
                <DeviceBody model={model} device={model.devices.get(id)!} />
              </Box>
            ))}
    </Box>
  );
}

/**
 * The simple Network map (PO 2026-12-25): firewalls hang on the switch pair, load balancer pair or ACI fabric between
 * them, each with its own address there. Pointing at or focusing a port, a device or a firewall keeps what belongs to it
 * and fades the rest, with nothing moving; a click or Enter keeps it, Esc clears. The places come from `switchLayout`.
 */
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent } from "react";
import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import type { TopologyMapResponse, TopologyMiddle } from "../../../auth/adminApi";
import type { ApprovedLabelsRead } from "../../../shared-domain/LabelFilter";
import { vendorLabel } from "../../../ui-kit/presenters";
import { relativeAge } from "../../../ui-kit/time";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { MapSidePanel } from "./MapSidePanel";
import type { MapModel } from "./mapModel";
import { SwitchCard, type SwitchTarget } from "./SwitchCard";
import { ProductIcon, SHAPE_COLOR, VendorMark, shapeOf, vendorMark } from "./SwitchIcons";
import {
  layoutSwitches, type PlacedDevice, type PlacedSide, type SwitchLayout, type Tone,
} from "./switchLayout";
import {
  addressesTowards, buildSwitchModel, byText, hangsOn, kindWord, plural, portKey, shortAddress, siteWord, type FwBox, type SwitchModel,
} from "./switchModel";

/** The width drawn for when the screen cannot be measured. */
const DEFAULT_WIDTH = 1520;
const LIST_ROWS = 200;
const FADED = 0.18;

const TONE_COLOR: Readonly<Record<Tone, string>> = { outside: m3.attention, inside: m3.rdw, aci: m3.vsx, lb: m3.bc, plain: m3.outline };
const LEGEND: readonly (readonly [Tone, string])[] = [
  ["outside", "outside (public) side; its port has a double edge"], ["inside", "inside"], ["aci", "over an ACI fabric"], ["lb", "load balancer"],
];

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
  else target.deviceIds.forEach(device);
  return lit;
}

/** The addresses at a firewall's end of a line: ".139 .73 +1" at the opening, the first in full when pointed at. */
export function pillText(box: FwBox, deviceId: string, port: string, full: boolean): string {
  const all = addressesTowards(box, deviceId, port);
  const shown = full ? [all[0] ?? "address UNKNOWN"] : all.slice(0, 2).map(shortAddress);
  return `${shown.join(" ")}${all.length > shown.length ? ` +${all.length - shown.length}` : ""}`;
}

/** Where the addresses and the gateway holders come from, with the age of each. */
export function evidenceLine(data: TopologyMapResponse, middle: TopologyMiddle, now: Date = new Date()): string {
  const age = (at: string | null | undefined) => (at ? relativeAge(at, now) : "UNKNOWN");
  const read = middle.devices.filter((d) => d.evidence === "DEVICE_READ");
  const oldestRead = read.map((d) => d.read_at).filter((at): at is string => !!at).sort(byText)[0];
  const own = `Addresses come from the firewalls' own inventory (oldest read ${age(data.counts?.oldest_collected_at)}).`;
  if (middle.records === 0) {
    return `${own} Which device holds a gateway was ${read.length ? `read from the device (oldest read ${age(oldestRead)})` : "not recorded: UNKNOWN"}.`;
  }
  const records = `Which device holds a gateway comes from ${plural(middle.records, "path record")} (oldest ${age(middle.oldest_record_at)}, newest ${age(middle.newest_record_at)})`;
  return read.length
    ? `${own} ${records}; ${read.length} of ${plural(middle.devices.length, "device")} read from the device (oldest read ${age(oldestRead)}), the others not read from the switch itself.`
    : `${own} ${records}, not read from the switch itself.`;
}

function cutLine(middle: TopologyMiddle): string | null {
  const c = middle.cut;
  return c && (c.devices || c.gateways || c.attachments || c.links)
    ? `Cut to the size limit: +${c.devices} more devices, +${c.gateways} more gateways, +${c.attachments} more firewall connections, +${c.links} more links are not shown.`
    : null;
}

const at = (x: number, y: number, width: number, height: number): CSSProperties =>
  ({ position: "absolute", left: x, top: y, width, height, boxSizing: "border-box" });
const button: CSSProperties = { font: "inherit", cursor: "pointer", color: m3.onSurface, textAlign: "left", margin: 0 };
const ellipsis: CSSProperties = { whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" };

/** What every pointable element does: the same for the pointer, the keyboard and a finger. */
interface Pointing {
  readonly onMouseEnter: () => void;
  readonly onMouseLeave: () => void;
  readonly onFocus: () => void;
  readonly onBlur: () => void;
  readonly onClick: () => void;
  readonly onKeyDown: (e: KeyboardEvent) => void;
}

interface DrawingProps {
  readonly model: SwitchModel;
  readonly layout: SwitchLayout;
  readonly target: SwitchTarget | null;
  readonly pointing: (target: SwitchTarget) => Pointing;
  readonly onSite: (site: string | null) => void;
}

function DeviceBox({ model, placed, opacity, pointing }: {
  readonly model: SwitchModel; readonly placed: PlacedDevice; readonly opacity: (...ids: string[]) => number;
  readonly pointing: DrawingProps["pointing"];
}) {
  const device = model.devices.get(placed.id)!;
  const shape = shapeOf(device.kind);
  const color = SHAPE_COLOR[shape];
  const sub = [
    `${kindWord(device)} · ${hangsOn(model, device)}`,
    placed.linkedTo.length ? `linked to ${placed.linkedTo.join(", ")}` : null,
  ].filter(Boolean).join(" · ");
  const extra = placed.extraPorts.slice(0, 2);
  return (
    <div data-testid={`switch-device-${placed.id}`} data-kind={device.kind} data-faded={opacity(`dev:${placed.id}`) < 1}
      style={{ ...at(placed.x, placed.y, placed.width, placed.height), opacity: opacity(`dev:${placed.id}`), background: m3.scLowest, border: `2px solid ${color}`, borderRadius: 14, display: "flex", alignItems: "center", gap: 6, paddingRight: 8 }}>
      <button type="button" {...pointing({ kind: "device", id: placed.id })} title={`${device.name}: ${sub}`}
        style={{ ...button, border: 0, background: "transparent", display: "flex", alignItems: "center", gap: 12, padding: "0 4px 4px 12px", flex: 1, minWidth: 0, height: "100%" }}>
        <ProductIcon shape={shape} vendor={device.vendor} />
        <span style={{ minWidth: 0, display: "block" }}>
          <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span style={{ fontSize: 16, fontWeight: 700, ...ellipsis }}>{device.name}</span>
            <VendorMark vendor={device.vendor} />
          </span>
          <span style={{ display: "block", fontSize: 12, color: m3.onSurfaceVar, ...ellipsis }}>{sub}</span>
        </span>
      </button>
      {extra.map((id) => (
        <button key={id} type="button" data-port={id} {...pointing({ kind: "gateway", port: id, deviceId: placed.id })}
          style={{ ...button, fontSize: 12, fontWeight: 700, background: m3.scLowest, border: `1.500px solid ${color}`, borderRadius: 6, padding: "2px 8px", flex: "none", opacity: opacity(`gw:${id}`) }}>
          gateway {model.gateways.get(id)!.address}
        </button>
      ))}
      {placed.extraPorts.length > extra.length ? <span style={{ fontSize: 12, flex: "none" }}>+{placed.extraPorts.length - extra.length} more gateways</span> : null}
    </div>
  );
}

function sideWords(model: SwitchModel, placed: PlacedSide, lined: boolean): { title: string; sub: string } {
  const devices = placed.deviceIds.map((id) => model.devices.get(id)!);
  const marks = [...new Set(devices.map((d) => vendorMark(d.vendor)))].sort(byText).join(" · ");
  const linkedTo = [...new Set(model.links.flatMap((l) => (placed.deviceIds.includes(l.a) ? [l.b] : placed.deviceIds.includes(l.b) ? [l.a] : [])))]
    .filter((id) => !placed.deviceIds.includes(id)).map((id) => model.devices.get(id)!.name).sort(byText);
  const where = lined ? "" : linkedTo.length ? ` · on ${linkedTo.join(", ")}` : " · no link known";
  if (devices.length === 1) return { title: devices[0].name, sub: `${kindWord(devices[0])} · ${marks}${where}` };
  const pairs = devices.every((d) => d.members.length === 2 && !d.shown_together);
  const noun = placed.kind === "router" ? "router" : "load balancer";
  return { title: plural(devices.length, pairs ? `${noun} pair` : noun), sub: `${marks}${where}` };
}

/** The drawing: lines under, boxes over them, each pointable element a button. */
export function SwitchDrawing({ model, layout, target, pointing, onSite }: DrawingProps) {
  const lit = useMemo(() => (target ? litIds(model, target) : null), [model, target]);
  const opacity = (...ids: string[]) => (!lit || ids.every((id) => lit.has(id)) ? 1 : FADED);
  const lineLit = (needs: readonly string[], any: readonly string[]) =>
    !lit || (needs.every((id) => lit.has(id)) && (any.length === 0 || any.some((id) => lit.has(id))));
  /** The firewall or device a pill belongs to is the one pointed at: its address is written in full. */
  const full = (boxKey: string, deviceId: string, port: string) => !!target && lineLit([`fw:${boxKey}`, `gw:${port}`], [])
    && (target.kind === "firewall" ? target.key === boxKey : target.kind === "gateway" ? target.port === port
      : target.kind === "device" && target.id === deviceId);

  return (
    <>
      <svg aria-hidden="true" width={layout.width} height={layout.height} style={{ position: "absolute", inset: 0, pointerEvents: "none" }}>
        {layout.lines.map((line) => (
          <polyline key={line.id} data-line={line.id} data-faded={!lineLit(line.needs, line.any)} fill="none" stroke={TONE_COLOR[line.tone]}
            strokeWidth={lit && lineLit(line.needs, line.any) ? 3.2 : 2.2} opacity={lineLit(line.needs, line.any) ? 1 : FADED}
            points={line.points.map((p) => p.join(",")).join(" ")} />
        ))}
      </svg>
      {layout.devices.map((placed) => <DeviceBox key={placed.id} model={model} placed={placed} opacity={opacity} pointing={pointing} />)}
      {layout.ports.map((port) => {
        const gateway = model.gateways.get(port.port);
        const words = gateway ? `gateway ${gateway.address}` : "gateway unknown";
        const color = TONE_COLOR[port.tone];
        const shown = opacity(`gw:${port.port}`, `dev:${port.deviceId}`);
        return (
          <button key={port.id} type="button" data-port={port.port} data-tone={port.tone} data-faded={shown < 1}
            title={gateway?.outside ? `${words}: outside (public) address` : words}
            {...pointing({ kind: "gateway", port: port.port, deviceId: port.deviceId })}
            style={{ ...button, ...at(port.x, port.y, port.width, port.height), opacity: shown, textAlign: "center", padding: "0 2px", fontSize: 11.5, fontWeight: 700, background: m3.scLowest, borderRadius: 6, border: gateway?.outside ? `4px double ${color}` : `1.600px solid ${color}`, lineHeight: gateway?.outside ? "14px" : "18px", ...ellipsis }}>
            {words}
          </button>
        );
      })}
      {layout.firewalls.map((placed) => {
        const box = model.boxByKey.get(placed.key)!;
        const shown = opacity(`fw:${box.key}`);
        const sub = [box.clustered ? "cluster" : "single device", box.standby ? "has a standby copy" : null].filter(Boolean).join(" · ");
        const also = placed.alsoOn.length ? `also on ${placed.alsoOn[0]}${placed.alsoOn.length > 1 ? ` +${placed.alsoOn.length - 1} more` : ""}` : null;
        return (
          <button key={box.key} type="button" data-testid={`switch-fw-${box.key}`} data-faded={shown < 1}
            title={[box.name, vendorLabel(box.vendor), sub, placed.alsoOn.length ? `also on ${placed.alsoOn.join(", ")}` : null].filter(Boolean).join(" · ")}
            {...pointing({ kind: "firewall", key: box.key })}
            style={{ ...button, ...at(placed.x, placed.y, placed.width, placed.height), opacity: shown, background: m3.scLowest, border: `1.500px solid ${m3.outline}`, borderRadius: 10, padding: "6px 8px", display: "flex", flexDirection: "column", gap: 3, overflow: "hidden" }}>
            <span style={{ display: "flex", gap: 8, alignItems: "center", width: "100%" }}>
              <ProductIcon shape="firewall" vendor={box.vendor} size={30} />
              <span style={{ fontSize: 12.5, fontWeight: 700, lineHeight: "15px", overflowWrap: "anywhere", maxHeight: 45, overflow: "hidden" }}>{box.name}</span>
            </span>
            <span style={{ fontSize: 11, lineHeight: "13px", color: m3.onSurfaceVar }}>{sub}</span>
            {also ? <span style={{ fontSize: 11, lineHeight: "13px", fontWeight: 700, width: "100%", ...ellipsis }}>{also}</span> : null}
          </button>
        );
      })}
      {layout.sides.map((placed) => {
        const shape = placed.kind === "router" ? "router" : "load_balancer";
        const words = sideWords(model, placed, layout.lines.some((l) => l.ends.includes(placed.id)));
        const shown = lit && !placed.deviceIds.some((id) => lit.has(`dev:${id}`)) ? FADED : 1;
        return (
          <button key={placed.id} type="button" data-testid={`switch-${placed.id}`} data-faded={shown < 1} title={`${words.title}: ${words.sub}`}
            {...pointing({ kind: "side", id: placed.id, deviceIds: placed.deviceIds })}
            style={{ ...button, ...at(placed.x, placed.y, placed.width, placed.height), opacity: shown, background: m3.scLowest, border: `1.500px solid ${SHAPE_COLOR[shape]}`, borderRadius: 10, padding: "4px 8px", display: "flex", gap: 8, alignItems: "center" }}>
            <ProductIcon shape={shape} vendor={model.devices.get(placed.deviceIds[0])!.vendor} size={30} />
            <span style={{ minWidth: 0 }}>
              <span style={{ display: "block", fontSize: 12.5, fontWeight: 700, lineHeight: "15px", overflowWrap: "anywhere" }}>{words.title}</span>
              <span style={{ display: "block", fontSize: 11, color: m3.onSurfaceVar, ...ellipsis }}>{words.sub}</span>
            </span>
          </button>
        );
      })}
      {layout.closedSites.map((placed) => {
        const word = siteWord(placed.site);
        return (
          <button key={word} type="button" onClick={() => onSite(placed.site)}
            style={{ ...button, ...at(placed.x, placed.y, placed.width, placed.height), opacity: lit ? FADED : 1, background: m3.scLowest, border: `2px dashed ${m3.outline}`, borderRadius: 14, padding: "4px 12px" }}>
            <span style={{ display: "block", fontSize: 13.5, fontWeight: 700, ...ellipsis }}>{word}, {plural(placed.firewalls, "firewall")}</span>
            <span style={{ display: "block", fontSize: 11, color: m3.onSurfaceVar, ...ellipsis }}>
              closed; open this site{placed.linkedFrom.length ? ` · linked to ${placed.linkedFrom.join(", ")}` : ""}
            </span>
          </button>
        );
      })}
      {layout.pills.map((pill) => {
        const box = model.boxByKey.get(pill.boxKey)!;
        return (
          <span key={pill.id} data-testid={`switch-${pill.id}`}
            style={{ position: "absolute", left: pill.x, top: pill.y, transform: "translate(-50%, -50%)", pointerEvents: "none", whiteSpace: "nowrap", fontSize: 12, fontWeight: 700, padding: "1px 8px", borderRadius: 10, background: m3.scLowest, color: m3.onSurface, border: `1px solid ${TONE_COLOR[pill.tone]}`, opacity: lineLit([`fw:${pill.boxKey}`, `gw:${pill.port}`], []) ? 1 : FADED }}>
            {pillText(box, pill.deviceId, pill.port, full(pill.boxKey, pill.deviceId, pill.port))}
          </span>
        );
      })}
    </>
  );
}

function UnknownBox({ model, pointing }: { readonly model: SwitchModel; readonly pointing: DrawingProps["pointing"] }) {
  const [open, setOpen] = useState(false);
  const boxes = model.boxes.filter((b) => b.connections.length === 0);
  if (!boxes.length) return null;
  return (
    <Box sx={{ border: `2px dashed ${m3.outline}`, borderRadius: `${RADIUS.card}px`, p: 1.5, bgcolor: m3.scLowest }}>
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} style={{ ...button, border: 0, background: "transparent", fontSize: 14, fontWeight: 700 }}>
        {plural(boxes.length, "firewall")} whose switch is not known yet
      </button>
      {open ? (
        <Box component="ul" aria-label="Firewalls whose switch is not known yet" sx={{ display: "flex", flexWrap: "wrap", gap: 1, m: 0, mt: 1, p: 0, listStyle: "none" }}>
          {boxes.slice(0, LIST_ROWS).map((box) => (
            <li key={box.key}>
              <button type="button" {...pointing({ kind: "firewall", key: box.key })}
                style={{ ...button, display: "flex", gap: 8, alignItems: "center", fontSize: 12.5, background: m3.scLowest, border: `1px solid ${m3.outline}`, borderRadius: 8, padding: "4px 8px" }}>
                <ProductIcon shape="firewall" vendor={box.vendor} size={24} />
                {box.name}{box.standby ? " · has a standby copy" : ""}
              </button>
            </li>
          ))}
          {boxes.length > LIST_ROWS ? <li>+{boxes.length - LIST_ROWS} more</li> : null}
        </Box>
      ) : null}
    </Box>
  );
}

export function SwitchView({ data, middle, mapModel, labels }: {
  readonly data: TopologyMapResponse;
  readonly middle: TopologyMiddle;
  /** The detailed map's model: the side panel of a unit is the same in both views. */
  readonly mapModel: MapModel;
  readonly labels: ApprovedLabelsRead;
}) {
  const model = useMemo(() => buildSwitchModel(data, middle), [data, middle]);
  const frame = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(DEFAULT_WIDTH);
  useLayoutEffect(() => {
    const measure = () => setWidth(frame.current?.clientWidth || DEFAULT_WIDTH);
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, []);
  const [site, setSite] = useState<string | null | undefined>(undefined);
  const layout = useMemo(() => layoutSwitches(model, { width, site }), [model, width, site]);
  const [hovered, setHovered] = useState<SwitchTarget | null>(null);
  const [kept, setKept] = useState<SwitchTarget | null>(null);
  const [panel, setPanel] = useState<string | null>(null);
  const clear = () => { setHovered(null); setKept(null); setPanel(null); };
  const target = kept ?? hovered;

  useEffect(() => {
    if (!target && !panel) return undefined;
    const escape = (e: globalThis.KeyboardEvent) => { if (e.key === "Escape") clear(); };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [target, panel]);

  const keep = (next: SwitchTarget) => {
    setKept(next);
    setPanel(next.kind === "firewall" ? model.boxByKey.get(next.key)?.units[0]?.nodeId ?? null : null);
  };
  const pointing = (next: SwitchTarget): Pointing => ({
    onMouseEnter: () => setHovered(next),
    onMouseLeave: () => setHovered(null),
    onFocus: () => setHovered(next),
    onBlur: () => setHovered(null),
    onClick: () => keep(next),
    // Handled here, and the button's own click on Enter withheld, so that it is kept once.
    onKeyDown: (e) => { if (e.key === "Enter") { e.preventDefault(); keep(next); } },
  });

  const cut = cutLine(middle);
  return (
    <Box data-testid="switch-view" sx={{ display: "flex", flexDirection: "column", gap: 1.5, minWidth: 0 }}>
      <Box>
        <Typography component="h3" variant="h6" data-testid="switch-site">
          {layout.sites.some((s) => s.site !== null) ? siteWord(layout.site) : "Between the firewalls"}
        </Typography>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
          Firewalls connect to the switch, load balancer and ACI fabric between them. The number on a line is the firewall's own address on that side; point at a port, a device or a firewall for the detail.
        </Typography>
      </Box>
      <Box ref={frame} sx={{ overflowX: "auto", border: `1px solid ${m3.outlineVar}`, borderRadius: 3, bgcolor: m3.scLow, minWidth: 0 }}>
        <div role="group" aria-label="Simple network map" data-testid="switch-canvas" style={{ position: "relative", width: layout.width, height: layout.height, color: m3.onSurface }}
          onClick={(e) => { if (!(e.target as Element).closest("button")) clear(); }}>
          <SwitchDrawing model={model} layout={layout} target={target} pointing={pointing}
            onSite={(next) => { clear(); setSite(next); }} />
        </div>
      </Box>
      <UnknownBox model={model} pointing={pointing} />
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
      {target ? (
        <SwitchCard model={model} target={target} kept={!!kept} left={!!panel} onClose={clear} onOpenUnit={setPanel} />
      ) : null}
      {panel ? (
        <Box data-testid="switch-panel" sx={{ position: "fixed", top: 72, right: 16, width: "min(420px, calc(100vw - 32px))", zIndex: 1240, boxShadow: m3.e2 }}>
          <MapSidePanel model={mapModel} selected={panel} labels={labels}
            onSelect={(id) => { if (id) setPanel(id); else clear(); }} />
        </Box>
      ) : null}
    </Box>
  );
}

import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import type { TopologyMiddle } from "../../../auth/adminApi";
import { vendorLabel } from "../../../ui-kit/presenters";
import { relativeAge } from "../../../ui-kit/time";
import { MONO, m3 } from "../../../theme/m3Theme";
import { Frame, PANEL_ROWS, Table } from "./MapSidePanel";
import { defaultHopWords, holderWords, standWords } from "./SwitchCard";
import { CORE_PAIR_BASIS, UNKNOWN_KIND, hangsOn, kindWord, siteWord, type SwitchModel } from "./switchModel";

const muted = { color: m3.onSurfaceVar };
const Mono = ({ children }: { readonly children: string }) => <span style={{ fontFamily: MONO }}>{children}</span>;
const More = ({ n, what }: { readonly n: number; readonly what: string }) =>
  n > 0 ? <Typography variant="caption" sx={{ display: "block", ...muted }}>+{n} more {what}</Typography> : null;

const link = (label: string, onClick: () => void) => (
  <Box component="button" type="button" onClick={onClick}
    sx={{ font: "inherit", fontSize: 13, border: 0, p: 0, background: "transparent", color: m3.primary, cursor: "pointer", textAlign: "left" }}>
    {label}
  </Box>
);

/** A switch, load balancer, router or ACI fabric: its gateways, the firewalls on it, its neighbours and the evidence. */
export function MiddlePanel({ model, middle, deviceId, onSelect }: {
  readonly model: SwitchModel;
  readonly middle: TopologyMiddle;
  readonly deviceId: string;
  /** A middle device id or a map node id; null closes the panel. */
  readonly onSelect: (id: string | null) => void;
}) {
  const device = model.devices.get(deviceId)!;
  const gateways = [...model.gateways.values()].filter((g) => g.device_id === deviceId);
  const attached = (model.connected.get(deviceId) ?? []).flatMap((key) => {
    const box = model.boxByKey.get(key)!;
    return box.connections.filter((c) => c.deviceId === deviceId).map((c) => ({ box, c }));
  });
  const unread = model.unread.get(deviceId) ?? [];
  const neighbours = model.links.filter((l) => l.a === deviceId || l.b === deviceId)
    .map((l) => model.devices.get(l.a === deviceId ? l.b : l.a)!);
  return (
    <Frame title={device.name} onClose={() => onSelect(null)}>
      <Typography variant="body2" sx={muted}>{kindWord(device)}{device.kind === UNKNOWN_KIND ? "" : ` · ${vendorLabel(device.vendor)}`} · {siteWord(device.site)} · {hangsOn(model, device)}</Typography>
      {device.members.length ? <Typography variant="body2">{device.members.slice(0, PANEL_ROWS).join(", ")}</Typography> : null}
      {device.shown_together ? <Typography variant="body2" sx={{ fontWeight: 600 }}>shown together; not proven to be a pair</Typography> : null}
      {device.core_pair ? <Typography variant="body2" sx={{ fontWeight: 600 }}>{CORE_PAIR_BASIS}</Typography> : null}
      <Box>
        <Typography component="h4" variant="subtitle2">Gateways ({gateways.length})</Typography>
        {gateways.length ? (
          <Table label="Gateways of this device" head={["Gateway", "Network", "Path records"]}
            rows={gateways.slice(0, PANEL_ROWS).map((g) => [
              <Mono key="a">{g.address}</Mono>,
              <span key="n"><Mono>{g.network ?? "UNKNOWN"}</Mono>{g.outside ? " · outside (public)" : ""}</span>,
              `${g.records}${g.against > 0 ? ` · ${g.against} against` : ""}${device.evidence === "DEVICE_READ" && g.evidence === "PATH_RECORDS" ? " · known from path records only" : ""}`,
            ])} />
        ) : <Typography variant="body2" sx={muted}>No gateway address is known for it.</Typography>}
        <More n={gateways.length - PANEL_ROWS} what="gateways" />
      </Box>
      {model.stands.has(deviceId) ? (
        <Box>
          <Typography component="h4" variant="subtitle2">Networks it stands on ({standWords(model, deviceId).length})</Typography>
          <Box component="ul" sx={{ m: 0, pl: 2 }}>{standWords(model, deviceId).slice(0, PANEL_ROWS).map((w) => <li key={w}>{w}</li>)}</Box>
          <More n={standWords(model, deviceId).length - PANEL_ROWS} what="networks" />
          {defaultHopWords(model, deviceId).slice(0, PANEL_ROWS).map((w) => <Typography key={w} variant="body2">Default next hop {w}</Typography>)}
        </Box>
      ) : null}
      <Box>
        <Typography component="h4" variant="subtitle2">Attached firewalls ({model.connected.get(deviceId)?.length ?? 0})</Typography>
        <Table label="Attached firewalls" head={["Firewall", "Its address", "Gateway", "Interface"]}
          rows={attached.slice(0, PANEL_ROWS).map(({ box, c }) => [
            link(box.name, () => onSelect(c.nodeId)),
            <Mono key="a">{c.address ?? "UNKNOWN"}</Mono>,
            <Mono key="g">{model.gateways.get(c.gatewayId ?? "")?.address ?? "UNKNOWN"}</Mono>,
            <Mono key="i">{c.interfaceName ?? "UNKNOWN"}</Mono>,
          ])} />
        <More n={attached.length - PANEL_ROWS} what="connections" />
      </Box>
      <Box>
        <Typography component="h4" variant="subtitle2">Neighbours ({neighbours.length})</Typography>
        {neighbours.length ? (
          <Box component="ul" sx={{ m: 0, pl: 2 }}>
            {neighbours.slice(0, PANEL_ROWS).map((n) => <li key={n.id}>{link(n.name, () => onSelect(n.id))}<Typography component="span" variant="caption" sx={muted}> {kindWord(n)}</Typography></li>)}
          </Box>
        ) : <Typography variant="body2" sx={muted}>No link to another device is known.</Typography>}
        <More n={neighbours.length - PANEL_ROWS} what="neighbours" />
      </Box>
      {device.unread_links ? (
        <Box>
          <Typography component="h4" variant="subtitle2">Links to devices that are not read ({device.unread_links})</Typography>
          <Table label="Links to devices that are not read" head={["Its address", "Network", "Far address"]}
            rows={unread.slice(0, PANEL_ROWS).map((u) => [
              <Mono key="a">{u.address}</Mono>, <Mono key="n">{u.network}</Mono>,
              <Mono key="f">{u.other_addresses.join(", ") || "not known"}</Mono>,
            ])} />
          <More n={device.unread_links - Math.min(unread.length, PANEL_ROWS)} what="links" />
        </Box>
      ) : null}
      <Box>
        <Typography component="h4" variant="subtitle2">Evidence</Typography>
        <Typography variant="body2" sx={muted}>{holderWords(device, device.records)}.</Typography>
        {device.evidence === "DEVICE_READ" || device.kind === UNKNOWN_KIND ? null
          : <Typography variant="body2" sx={muted}>Age: {middleAge(device, middle)}.</Typography>}
      </Box>
    </Frame>
  );
}

/** The age of a middle device's evidence; path records carry one age for the whole map, and it is said so. */
export function middleAge(device: { readonly evidence: string; readonly read_at: string | null }, middle: TopologyMiddle): string {
  if (device.evidence === "NONE") return "UNKNOWN";
  const at = device.evidence === "DEVICE_READ" ? device.read_at : middle.oldest_record_at;
  const age = at ? relativeAge(at) : "UNKNOWN";
  return device.evidence === "DEVICE_READ" ? `read ${age}` : `oldest of all path records ${age}`;
}

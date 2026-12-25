import { useEffect, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Link from "@mui/material/Link";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getTopologyMapRoutes, listPolicies, type PolicyMetadata, type TopologyMapRoutesResponse,
} from "../../../auth/adminApi";
import { inventoryDeviceHref, policyForDeviceHref } from "../../../contracts/links";
import { traceFromUnitHref } from "../../../contracts/traceTupleLink";
import { DeviceLabelLine } from "../../../shared-domain/LabelChips";
import type { ApprovedLabelsRead } from "../../../shared-domain/LabelFilter";
import { vendorLabel } from "../../../ui-kit/presenters";
import { formatStamp, relativeAge } from "../../../ui-kit/time";
import { MONO, m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { DEVICE_TYPE_WORD, SAME_ADDRESS_WORDS, type ExitPoint, type MapModel, type MapUnit } from "./mapModel";

/** At most this many rows of one list are drawn; the rest is said as "+N more". */
export const PANEL_ROWS = 200;

const FLAG_WORDS: Readonly<Record<string, string>> = {
  PBR_PRESENT: "Policy routing is present; only the main routing table is shown.",
  ACTIVE_MEMBER_UNPROVEN: "The active member is not proven, so its routes are withheld.",
  CLUSTER_UNCORROBORATED: "Only one cluster member was read.",
  CLUSTER_MEMBERS_DISAGREE: "The cluster members disagree.",
  HA_ROUTE_DRIFT: "The active and standby routes differ; the active member's are shown.",
  CONFIG_DERIVED_INTERFACES: "Interfaces come from stored configuration, not from a runtime read.",
  MANAGEMENT_DERIVED_PREFIX: "A cluster address prefix comes from management data, not from a runtime read.",
};

const muted = { color: m3.onSurfaceVar };
const cell = { textAlign: "left" as const, verticalAlign: "top" as const, padding: "2px 8px 2px 0", fontSize: 12 };

export function Table({ label, head, rows }: { readonly label: string; readonly head: readonly string[]; readonly rows: readonly ReactNode[][] }) {
  return (
    <Box sx={{ overflowX: "auto" }}>
      <table aria-label={label} style={{ borderCollapse: "collapse", width: "100%" }}>
        <thead><tr>{head.map((h) => <th key={h} scope="col" style={{ ...cell, fontWeight: 600, color: m3.onSurfaceVar }}>{h}</th>)}</tr></thead>
        <tbody>{rows.map((row, i) => <tr key={i}>{row.map((value, j) => <td key={j} style={cell}>{value}</td>)}</tr>)}</tbody>
      </table>
    </Box>
  );
}

const More = ({ n, what }: { readonly n: number; readonly what: string }) =>
  n > 0 ? <Typography variant="caption" sx={{ display: "block", ...muted }}>+{n} more {what}</Typography> : null;

const Mono = ({ children }: { readonly children: ReactNode }) => <span style={{ fontFamily: MONO }}>{children}</span>;

export function Age({ at }: { readonly at: string | null | undefined }) {
  return <span title={at ? formatStamp(at) : undefined}>{at ? relativeAge(at) : "UNKNOWN"}</span>;
}

/** Stored policies, read once when a unit is first opened; null while loading or unreadable. */
function useStoredPolicies(): { readonly policies: readonly PolicyMetadata[] | null; readonly unreadable: boolean } {
  const [state, setState] = useState<{ policies: PolicyMetadata[] | null; unreadable: boolean }>({ policies: null, unreadable: false });
  useEffect(() => {
    let live = true;
    listPolicies()
      .then((r) => { if (live) setState({ policies: r.policies ?? [], unreadable: false }); })
      .catch(() => { if (live) setState({ policies: null, unreadable: true }); });
    return () => { live = false; };
  }, []);
  return state;
}

function UnitLinks({ unit }: { readonly unit: MapUnit }) {
  const { policies, unreadable } = useStoredPolicies();
  const named = unit.deviceIds.find((id) => policies?.some((p) => (p.targets ?? []).some((t) => t.deviceId === id)));
  return (
    <Stack spacing={0.5} aria-label="Links" component="nav">
      {unit.node.members.map((m) => (
        <Link key={m.device_id} href={inventoryDeviceHref(m.device_id)} variant="body2">
          Device page{unit.node.members.length > 1 ? `: ${m.hostname ?? "name UNKNOWN"}` : ""}
        </Link>
      ))}
      {named ? <Link href={policyForDeviceHref(named)} variant="body2">Policy</Link>
        : <Typography variant="body2" sx={muted}>
          {unreadable ? "Policy: UNKNOWN, the stored policies could not be read." : policies ? "No stored policy names this device." : "Reading the stored policies…"}
        </Typography>}
      <Link href={traceFromUnitHref(unit.id)} variant="body2">Trace from here</Link>
    </Stack>
  );
}

function Interfaces({ model, unit }: { readonly model: MapModel; readonly unit: MapUnit }) {
  const rows = unit.links.slice(0, PANEL_ROWS).map((link) => {
    const network = model.networks.get(link.segment_id);
    const others = (network?.node_ids.length ?? 1) - 1;
    return [
      <Mono key="i">{link.interface_name ?? "UNKNOWN"}</Mono>,
      <Mono key="a">{link.address ?? "UNKNOWN"}</Mono>,
      <span key="n"><Mono>{network?.network ?? "UNKNOWN"}</Mono>{others > 0 ? <span style={muted}> · {others} other unit{others === 1 ? "" : "s"}</span> : null}</span>,
      link.zone ?? "none read",
    ];
  });
  return (
    <Box>
      <Typography component="h4" variant="subtitle2">Interfaces ({unit.links.length})</Typography>
      {rows.length ? <Table label="Interfaces" head={["Interface", "Address", "Network", "Zone"]} rows={rows} />
        : <Typography variant="body2" sx={muted}>Interfaces UNKNOWN: none were read for this unit.</Typography>}
      <More n={unit.links.length - PANEL_ROWS} what="interfaces" />
    </Box>
  );
}

function Exits({ model, unit, onSelect }: { readonly model: MapModel; readonly unit: MapUnit; readonly onSelect: (id: string) => void }) {
  const points = model.points.filter((p) => p.nodeIds.includes(unit.id))
    .sort((a, b) => b.routeCount - a.routeCount || (a.address < b.address ? -1 : 1));
  const shared = (p: ExitPoint) => p.nodeIds.length > 1
    ? `${p.nodeIds.length - 1} other unit${p.nodeIds.length === 2 ? "" : "s"}${p.merged ? `; ${SAME_ADDRESS_WORDS}` : ""}` : "only this unit";
  return (
    <Box data-testid="map-unit-exits">
      <Typography component="h4" variant="subtitle2">Exits ({points.length})</Typography>
      {points.length ? (
        <Table label="Exits" head={["Address", "Network", "Also used by"]}
          rows={points.slice(0, PANEL_ROWS).map((p) => [
            <Mono key="a">{pick(p.address, () => onSelect(p.id))}</Mono>,
            <Mono key="n">{p.rows.filter((r) => r.node_ids.includes(unit.id)).map((r) => r.network ?? "UNKNOWN").join(", ")}</Mono>,
            `${shared(p)}${p.defaultRoute ? " · default route" : ""}`,
          ])} />
      ) : <Typography variant="body2" sx={muted}>No exit of this unit is known.</Typography>}
      <More n={points.length - PANEL_ROWS} what="exits" />
    </Box>
  );
}

function Routes({ unit }: { readonly unit: MapUnit }) {
  const [data, setData] = useState<TopologyMapRoutesResponse | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  useEffect(() => {
    let live = true;
    getTopologyMapRoutes(unit.id)
      .then((r) => { if (live) { if (Array.isArray(r?.routes)) setData(r); else setFailure("Routes UNKNOWN: the answer could not be read."); } })
      .catch((error: { status?: number }) => {
        if (live) setFailure(error?.status === 404 ? "Routes UNKNOWN: the map was rebuilt since it was loaded. Reload the map."
          : "Routes UNKNOWN: they could not be read.");
      });
    return () => { live = false; };
  }, [unit.id]);
  const wanted = filter.trim().toLowerCase();
  const found = (data?.routes ?? []).filter((r) => !wanted
    || [r.destination, r.next_hop, r.interface_name, r.protocol].some((v) => v?.toLowerCase().includes(wanted)));
  return (
    <Box data-testid="map-routes">
      <Typography component="h4" variant="subtitle2">Routes{data ? ` (${data.total})` : ""}</Typography>
      {failure ? <Typography variant="body2" sx={muted}>{failure}</Typography> : null}
      {!failure && !data ? <Typography variant="body2" sx={muted} role="status">Reading routes…</Typography> : null}
      {data && data.total === 0 ? <Typography variant="body2" sx={muted}>Routes UNKNOWN: none were read for this unit.</Typography> : null}
      {data && data.total > 0 ? (
        <>
          <TextField label="Filter routes" size="small" fullWidth value={filter} onChange={(e) => setFilter(e.target.value)} sx={{ my: 1 }} />
          {wanted ? <Typography variant="caption" sx={{ display: "block", ...muted }}>{found.length} of {data.routes.length} listed routes match.</Typography> : null}
          <Table label="Routes" head={["Destination", "Next hop", "Interface", "Protocol"]}
            rows={found.slice(0, PANEL_ROWS).map((r) => [
              <Mono key="d">{r.destination}</Mono>,
              <Mono key="n">{r.next_hop ?? (r.next_hop_kind === "CONNECTED" ? "connected" : r.next_hop_kind === "DISCARD" ? "discard" : "UNKNOWN")}</Mono>,
              <Mono key="i">{r.interface_name ?? "UNKNOWN"}</Mono>,
              `${r.protocol}${r.active === false ? " · inactive" : ""}`,
            ])} />
          <More n={found.length - PANEL_ROWS} what="routes; narrow them with the filter" />
          {data.cut > 0 ? <Typography variant="caption" sx={{ display: "block", ...muted }}>+{data.cut} more routes were not sent; the filter does not search them.</Typography> : null}
        </>
      ) : null}
    </Box>
  );
}

export function Frame({ title, onClose, children }: { readonly title: string; readonly onClose: () => void; readonly children: ReactNode }) {
  return (
    <Card component="aside" aria-label="Selected on the map" data-testid="map-panel"
      sx={{ border: `1px solid ${m3.outlineVar}`, boxShadow: "none", borderRadius: `${RADIUS.card}px`, p: 2, bgcolor: m3.scLowest, maxHeight: "70vh", overflow: "auto", minWidth: 0 }}>
      <Stack spacing={1.5}>
        <Stack direction="row" spacing={1} alignItems="flex-start" justifyContent="space-between">
          <Typography component="h3" variant="h6" sx={{ wordBreak: "break-word" }}>{title}</Typography>
          <Box component="button" type="button" onClick={onClose} aria-label="Close the panel"
            sx={{ font: "inherit", border: `1px solid ${m3.outlineVar}`, background: "transparent", color: m3.onSurface, borderRadius: `${RADIUS.button}px`, cursor: "pointer", px: 1.25 }}>
            Close
          </Box>
        </Stack>
        {children}
      </Stack>
    </Card>
  );
}

const pick = (label: string, onSelect: () => void) => (
  <Box component="button" type="button" onClick={onSelect}
    sx={{ font: "inherit", fontSize: 13, border: 0, p: 0, background: "transparent", color: m3.primary, cursor: "pointer", textAlign: "left" }}>
    {label}
  </Box>
);

export function MapSidePanel({ model, selected, labels, onSelect, intro }: {
  readonly model: MapModel;
  readonly selected: string;
  readonly labels: ApprovedLabelsRead;
  readonly onSelect: (id: string | null) => void;
  /** What the caller knows of the chosen unit, above its own details. */
  readonly intro?: ReactNode;
}) {
  const close = () => onSelect(null);
  const unit = model.unitById.get(selected);
  if (unit) {
    const flags = unit.node.flags ?? [];
    return (
      <Frame title={unit.name} onClose={close}>
        <Typography variant="body2" sx={muted}>{DEVICE_TYPE_WORD[unit.type]} · {vendorLabel(unit.vendor)}</Typography>
        <Box>
          {unit.node.members.map((m) => (
            <Typography key={m.device_id} variant="body2">
              {m.hostname ?? "Name UNKNOWN"}{m.ha_role ? ` (${m.ha_role})` : ""}: data read <Age at={m.collected_at} />
            </Typography>
          ))}
        </Box>
        {flags.map((flag) => <Typography key={flag} variant="caption" sx={muted}>{FLAG_WORDS[flag] ?? flag}</Typography>)}
        {unit.deviceIds.map((id) => <DeviceLabelLine key={id} read={labels} deviceId={id} />)}
        {intro}
        <UnitLinks key={unit.id} unit={unit} />
        <Interfaces model={model} unit={unit} />
        <Exits model={model} unit={unit} onSelect={onSelect} />
        <Routes key={`routes-${unit.id}`} unit={unit} />
      </Frame>
    );
  }
  const units = (ids: readonly string[]) => {
    const found = ids.map((id) => model.unitById.get(id)).filter((u): u is MapUnit => !!u);
    return (
      <Box>
        <Stack component="ul" spacing={0.25} sx={{ m: 0, pl: 2 }}>
          {found.slice(0, PANEL_ROWS).map((u) => <li key={u.id}>{pick(u.name, () => onSelect(u.id))}</li>)}
        </Stack>
        <More n={found.length - PANEL_ROWS} what="units" />
      </Box>
    );
  };
  const point = model.pointById.get(selected);
  if (point) {
    const vsx = point.rows.filter((r) => r.vsx_link).length;
    return (
      <Frame title={point.address} onClose={close}>
        <Typography variant="body2">Routes go to this address, and no device Overwatch has read holds it.</Typography>
        <Typography variant="body2">
          {point.routeCount} route{point.routeCount === 1 ? "" : "s"} from {point.firewallCount} firewall{point.firewallCount === 1 ? "" : "s"}
          {point.defaultRoute ? ", a default route among them" : ""} · {point.sharePercent}% of the routes that leave the known network
        </Typography>
        {point.merged ? (
          <Box>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              One point for {point.rows.length} networks: {SAME_ADDRESS_WORDS}.
            </Typography>
            <Table label="Networks of this address" head={["Network", "Routes", "Firewalls"]}
              rows={point.rows.slice(0, PANEL_ROWS).map((r) => [<Mono key="n">{r.network ?? "UNKNOWN"}</Mono>, r.route_count, r.firewall_count])} />
            <More n={point.rows.length - PANEL_ROWS} what="networks" />
          </Box>
        ) : <Typography variant="body2">Network: <Mono>{point.rows[0].network ?? "UNKNOWN"}</Mono></Typography>}
        {point.vsxLink ? <Typography variant="caption" sx={muted}>The address is on a VSX internal link: not a switch or router to add.</Typography>
          : vsx ? <Typography variant="caption" sx={muted}>On {vsx} of these networks the address is on a VSX internal link.</Typography> : null}
        <Typography component="h4" variant="subtitle2">Units whose routes point here</Typography>
        {units(point.nodeIds)}
      </Frame>
    );
  }
  const network = model.networks.get(selected.replace(/^net:/, ""));
  if (network) {
    return (
      <Frame title={network.network ?? "Network UNKNOWN"} onClose={close}>
        <Typography variant="body2" sx={muted}>A network {network.node_ids.length} units are on.</Typography>
        {units(network.node_ids)}
      </Frame>
    );
  }
  return (
    <Frame title="Not on the map" onClose={close}>
      <Typography variant="body2">The selection is not part of this drawing. Reload the map.</Typography>
    </Frame>
  );
}

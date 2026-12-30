import { useCallback, useEffect, useMemo, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Chip from "@mui/material/Chip";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getTopologyMap, type TopologyLoadBalancerCounts, type TopologyMapResponse, type TopologyMiddle, type TopologyReasonCount,
} from "../../../auth/adminApi";
import { LabelFilter, passesLabelFilter, useApprovedLabels, useLabelFilter } from "../../../shared-domain/LabelFilter";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { vendorLabel } from "../../../ui-kit/presenters";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { formatStamp, relativeAge } from "../../../ui-kit/time";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { TopologyRebuildAction } from "../pathanalysis/TopologyRebuildAction";
import { MapCanvas, ShapeOutline } from "./MapCanvas";
import { MapClosedGroup } from "./MapClosedGroup";
import { MapList } from "./MapList";
import { MapSidePanel } from "./MapSidePanel";
import { MapTrace, type Traced } from "./MapTrace";
import { MiddlePanel } from "./MiddlePanel";
import {
  TYPE_CHIPS, filterSwitches, pathOnSwitches, searchLight, searchSwitches, type ProductType,
} from "./switchFocus";
import { SwitchView, unreadWords, type SwitchFocus } from "./SwitchView";
import { buildSwitchModel, unplacedBalancers, usableMiddle } from "./switchModel";
import { canvasShape, layoutDrawing, placeOpened } from "./mapLayout";
import {
  DEVICE_TYPE_WORD, buildDrawing, buildModel, openDrawing, pathOverlay, search, visibleIds, type DeviceType, type MapUnit,
} from "./mapModel";

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** Read by a screen reader, not drawn. */
const UNSEEN = { position: "absolute", width: 1, height: 1, overflow: "hidden", clip: "rect(0 0 0 0)", whiteSpace: "nowrap" } as const;

function FilterChip({ label, on, onClick }: { readonly label: string; readonly on: boolean; readonly onClick: () => void }) {
  return (
    <Chip size="small" label={label} aria-pressed={on} clickable onClick={onClick}
      sx={{ borderRadius: "8px", border: `1px solid ${on ? m3.primary : m3.outlineVar}`, bgcolor: on ? m3.secondaryContainer : m3.scLow }} />
  );
}

const toggle = <T,>(list: readonly T[], value: T) => (list.includes(value) ? list.filter((x) => x !== value) : [...list, value]);

/** The snapshot's counts in one line; every count says what it counts and the age is the age of the evidence. */
export function countsLine(data: TopologyMapResponse, now: Date = new Date()): string {
  const c = data.counts;
  if (!c) return "Counts UNKNOWN";
  return [
    `${plural(c.devices, "firewall device")} read, ${plural(c.units, "unit")} on the map`,
    plural(c.networks, "network"),
    ...(c.load_balancers ? [`${plural(c.load_balancers.entered, "load balancer")} entered, ${c.load_balancers.not_entered} not`] : []),
    `${plural(c.exits, "place")} where paths leave the known network`,
    `oldest device data ${c.oldest_collected_at ? relativeAge(c.oldest_collected_at, now) : "UNKNOWN"}`,
    `map built ${relativeAge(data.built_at, now)}`,
  ].join(" · ");
}

const BALANCER_REASON_WORDS: Readonly<Record<string, string>> = {
  LB_NEVER_READ: "never read",
  LB_CLASS_MISSING: "a needed read is not complete",
  LB_CONTEXT_UNPROVEN: "routing context not proven",
};

function loadBalancerLines(lb: TopologyLoadBalancerCounts): string[] {
  const listed = (counts: Readonly<Record<string, number>>, word: (key: string) => string) =>
    Object.entries(counts).map(([key, n]) => `${word(key)} ${n}`).join(", ");
  const lines: string[] = [];
  if (lb.not_entered) {
    const reasons = listed(lb.not_entered_by_reason, (key) => BALANCER_REASON_WORDS[key] ?? key);
    const classes = listed(lb.missing_classes, (key) => key);
    lines.push(`${plural(lb.not_entered, "load balancer")} not on the map (${reasons})${classes ? `; reads missing, by row: ${classes}` : ""}.`);
  }
  if (lb.next_hop_addresses_held_by_two) {
    lines.push(`Next-hop addresses held by two load balancers: ${lb.next_hop_addresses_held_by_two}; answered together: ${lb.answered_together}.`);
  }
  return lines;
}

const NO_ROUTE_REASON_WORDS: Readonly<Record<string, string>> = {
  NO_ROUTE_READ: "no route in any stored read",
  ALL_INTERFACES_DOWN: "no route, and every interface of this context is down",
  HA_ADDRESS_ONLY: "no route, and the only addresses of this context are on HA interfaces",
  NO_ROUTE_FOR_CONTEXT: "no route read for this context (other contexts have routes)",
  NO_ADDRESS_IN_CONTEXT: "no route, and no IPv4 address read on any interface of this context",
  ROUTES_IN_OTHER_TABLE: "routes stored only in another routing table",
  ACTIVE_MEMBER_NOT_PROVEN: "active cluster member not proven (routes are stored)",
  ROUTES_ON_OTHER_MEMBER: "routes stored only for the other cluster member",
  UNKNOWN: "reason UNKNOWN",
};
const UNPLACED_REASON_WORDS: Readonly<Record<string, string>> = {
  NEXT_HOP_NOT_IPV4: "next hop is not an IPv4 address",
  MEMBER_ADDRESS_NOT_ATTACHED: "next hop only on a cluster member's own address, not a virtual address",
  NETWORK_ON_OTHER_CONTEXT: "next hop on a network of another context or virtual router",
  INTERFACE_WITHOUT_VIRTUAL_ROUTER: "next hop on an interface with no virtual router recorded",
  INTERFACE_PREFIX_UNKNOWN: "prefix of the interface address unknown",
  NETWORK_ONLY_IN_ROUTE_TABLE: "interface address not read; its network is only in the route table",
  INTERFACE_NOT_IN_READ: "the route's interface is not in this context's interface read",
  TUNNEL_WITHOUT_ADDRESS: "tunnel interface with no IPv4 address read (a tunnel may have none)",
  INTERFACE_ADDRESS_NOT_READ: "interface address not read",
  NO_ATTACHED_NETWORK: "unit has no attached network",
  NEXT_HOP_OUTSIDE_NETWORKS: "next hop in no connected network of the unit",
  UNKNOWN: "reason UNKNOWN",
};

/** One total split by reason, one plain "reason: n" line each; nothing when the server does not say. */
function reasonLines(rows: readonly TopologyReasonCount[] | undefined, words: Readonly<Record<string, string>>): string[] {
  return (rows ?? []).map((r) => `${words[r.reason_code] ?? r.reason_code}: ${r.count}`);
}

/** The gap lines with each total's split by reason under it. The split lines are parts of a gap, not gaps of their own. */
export function detailedGapLines(data: TopologyMapResponse): string[] {
  const c = data.counts;
  return gapLines(data).flatMap((line) => {
    if (c?.units_without_routes && line === unitsWithoutRoutesLine(c.units_without_routes)) {
      return [line, ...reasonLines(c.units_without_routes_by_reason, NO_ROUTE_REASON_WORDS)];
    }
    if (c?.unplaced_routes && line === unplacedRoutesLine(c.unplaced_routes)) {
      return [line, ...reasonLines(c.unplaced_routes_by_reason, UNPLACED_REASON_WORDS)];
    }
    return [line];
  });
}

const unitsWithoutRoutesLine = (n: number) => `${plural(n, "unit")} with no route read: where its paths leave is UNKNOWN.`;
const unplacedRoutesLine = (n: number) => `${plural(n, "route")} with a next hop on no attached network: not drawn.`;

/** What the snapshot could not say: each line is an absence, never counted as fine. */
export function gapLines(data: TopologyMapResponse): string[] {
  const c = data.counts;
  const cut = data.cut;
  const lines: string[] = [];
  if (c?.devices_without_inventory) lines.push(`${plural(c.devices_without_inventory, "device")} with no inventory read: its links are UNKNOWN.`);
  if (c?.units_without_routes) lines.push(unitsWithoutRoutesLine(c.units_without_routes));
  if (c?.unplaced_routes) lines.push(unplacedRoutesLine(c.unplaced_routes));
  if (c?.units_without_collected_at) lines.push(`${plural(c.units_without_collected_at, "unit")} with an unknown data age.`);
  if (c?.load_balancers) lines.push(...loadBalancerLines(c.load_balancers));
  if (cut && (cut.units || cut.networks || cut.links || cut.exits)) {
    lines.push(`The drawing is cut to its size limit: +${cut.units} more units, +${cut.networks} more networks, +${cut.links} more interface links, +${cut.exits} more leaving places are not shown.`);
  }
  return lines;
}

/** The counts in one short line; the whole account and every gap are in its tooltip. */
export function shortCountsLine(data: TopologyMapResponse, now: Date = new Date()): string {
  const c = data.counts;
  if (!c) return "Counts UNKNOWN";
  const cut = data.cut;
  const isCut = !!cut && !!(cut.units || cut.networks || cut.links || cut.exits);
  const gaps = gapLines(data).length - (isCut ? 1 : 0);
  return [
    `${plural(c.units, "unit")} on the map`,
    `oldest device data ${c.oldest_collected_at ? relativeAge(c.oldest_collected_at, now) : "UNKNOWN"}`,
    `map built ${relativeAge(data.built_at, now)}`,
    gaps ? `${plural(gaps, "gap")} in what was read` : null,
    isCut ? `drawing cut to its size limit, +${cut!.units} more units not shown` : null,
  ].filter(Boolean).join(" · ");
}

const KIND_WORDS: Readonly<Record<string, readonly [string, string]>> = {
  switch: ["switch", "switches"], router: ["router", "routers"], aci: ["ACI fabric", "ACI fabrics"],
  load_balancer: ["load balancer", "load balancers"],
};
const NOT_DRAWN_WORDS: Readonly<Record<string, string>> = {
  NO_ADDRESS: "no address of its own was read",
  NO_NETWORK_IN_MAP: "none of its networks has a firewall on the map",
  AMBIGUOUS_NETWORK: "its network is used in several places, so where it stands is not known",
  OTHER_ROUTE_DOMAIN: "its addresses are in another route domain",
  OVER_LIMIT: "the map is at its size limit",
  DEFAULT_GATEWAY_NOT_READ: "no firewall, switch, router or fabric that was read holds its default gateway",
};

/**
 * How many of the read devices of each kind are on the map, and why the others are not; null when the answer does not say.
 * `listed`: load balancers the answer holds that stand in no card or box, only in a list under the map.
 */
export function coverageLines(middle: TopologyMiddle | null, listed = 0): { readonly line: string; readonly why: readonly string[] } | null {
  const rows = (middle?.coverage ?? []).filter((c) => c.read > 0)
    .map((c) => (c.kind === "load_balancer" ? { ...c, drawn: Math.max(0, c.drawn - listed) } : c));
  if (!rows.length) return null;
  const word = (kind: string, n: number) => (KIND_WORDS[kind] ?? ["device", "devices"])[n === 1 ? 0 : 1];
  const switches = rows.find((c) => c.kind === "switch" && c.linked !== undefined);
  const unread = (middle?.unread_links?.length ?? 0) + (middle?.cut?.unread_links ?? 0);
  return {
    line: [
      `Read devices drawn: ${rows.map((c) => `${c.drawn} of ${c.read} ${word(c.kind, c.read)}`).join(" · ")}`,
      switches ? `${switches.linked} of ${switches.read} ${word("switch", switches.read)} with a known link` : null,
      middle?.unread_links ? unreadWords(unread) : null,
    ].filter(Boolean).join(" · "),
    why: [
      ...rows.flatMap((c) => Object.entries(c.not_drawn).filter(([, n]) => n > 0)
        .map(([reason, n]) => `${n} ${word(c.kind, n)} not drawn: ${NOT_DRAWN_WORDS[reason] ?? reason}`)),
      ...(listed > 0 && rows.some((c) => c.kind === "load_balancer")
        ? [`${listed} ${word("load_balancer", listed)} only listed under the map: nothing shown holds ${listed === 1 ? "it" : "them"}`] : []),
    ],
  };
}

/** A button that folds a part of the page open and shut, in the product's outlined style. */
function FoldButton({ label, open, controls, onToggle }: {
  readonly label: string; readonly open: boolean; readonly controls: string; readonly onToggle: () => void;
}) {
  return (
    <Button onClick={onToggle} aria-expanded={open} aria-controls={controls}
      sx={{ height: 36, px: 2, borderRadius: "20px", fontSize: 14, fontWeight: 500, textTransform: "none", whiteSpace: "nowrap",
        color: m3.onSurface, border: `1px solid ${m3.outline}`, bgcolor: open ? m3.secondaryContainer : "transparent" }}>
      {label} {open ? "\u25B4" : "\u25BE"}
    </Button>
  );
}

/** Why there is no simple view, when there is none. */
export const noSimpleLine = (data: TopologyMapResponse) => data.middle?.status === "NONE"
  ? "No simple view: no path record and no device read says what stands between the firewalls."
  : "No simple view: this server does not say what stands between the firewalls.";

/** A two-way (or more) switch; the chosen one is pressed. */
function Switch<T extends string>({ label, options, value, onChange }: {
  readonly label: string; readonly options: readonly (readonly [T, string])[]; readonly value: T; readonly onChange: (value: T) => void;
}) {
  return (
    <Box role="group" aria-label={label} sx={{ display: "inline-flex" }}>
      {options.map(([v, word], i) => (
        <Box key={v} component="button" type="button" aria-pressed={value === v} onClick={() => onChange(v)}
          sx={{ font: "inherit", fontSize: 13, px: 2, height: 36, cursor: "pointer", border: `1px solid ${m3.outlineVar}`,
            bgcolor: value === v ? m3.secondaryContainer : "transparent", color: value === v ? m3.onSecondaryContainer : m3.onSurface,
            borderRadius: i === 0 ? `${RADIUS.button}px 0 0 ${RADIUS.button}px` : `0 ${RADIUS.button}px ${RADIUS.button}px 0` }}>
          {word}
        </Box>
      ))}
    </Box>
  );
}

const LEGEND: readonly (readonly [DeviceType | "network" | "exit", string])[] = [
  ["firewall", DEVICE_TYPE_WORD.firewall], ["switch", DEVICE_TYPE_WORD.switch], ["router", DEVICE_TYPE_WORD.router],
  ["aci", DEVICE_TYPE_WORD.aci],
  ["load_balancer", DEVICE_TYPE_WORD.load_balancer], ["network", "Network of 3+ units"], ["exit", "Unread device (paths leave)"],
];

function Legend() {
  return (
    <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap aria-label="Legend" role="list">
      {LEGEND.map(([shape, word]) => (
        <Stack key={shape} direction="row" spacing={0.75} alignItems="center" role="listitem">
          <Box sx={{ position: "relative", width: 22, height: 14 }}>
            <ShapeOutline shape={shape} stroke={m3.outline} strokeWidth={1.25} fill={shape === "exit" ? m3.scHigh : m3.scLowest} />
          </Box>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{word}</Typography>
        </Stack>
      ))}
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        Lines are shared networks and exits. A network only one unit is on, and an exit only one unit uses, are counted on the unit; choosing it draws its exits. A dotted line joins a point that stands for the same address on several networks (not proven to be one device).
      </Typography>
    </Stack>
  );
}

/**
 * The Network map (PO 2026-12-24): the latest topology snapshot drawn, searched and filtered, with one unit opened in a
 * side panel and a Trace path laid over it. Read only; nothing is sent to a device. A masked session sees what the server
 * masked, as in the topology read.
 */
export function NetworkMapPanel() {
  const [data, setData] = useState<TopologyMapResponse | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [loads, setLoads] = useState(0);
  const reload = useCallback(() => setLoads((n) => n + 1), []);
  useEffect(() => {
    let live = true;
    getTopologyMap()
      .then((answer) => {
        if (!live) return;
        if (Array.isArray(answer?.nodes) && Array.isArray(answer.networks) && Array.isArray(answer.links) && Array.isArray(answer.exits)) {
          setData(answer); setFailure(null);
        } else setFailure(new Error("UNEXPECTED_RESULT_SHAPE"));
      })
      .catch((error) => { if (live) setFailure(error); });
    return () => { live = false; };
  }, [loads]);

  if (failure) {
    return isRestricted(failure) ? <RestrictedPanel area="Network map" />
      : <StatePanel variant="error" title="The network map could not be read" body="Nothing is shown in its place."
        action={<M3Button emphasis="outlined" onClick={() => { setFailure(null); reload(); }}>Retry</M3Button>} />;
  }
  if (!data) return <StatePanel variant="empty" title="Reading the network map…" announce="status" />;
  if (data.status !== "BUILT") {
    return (
      <StatePanel variant="not_evaluated" title="Topology not built" announce="status" action={<TopologyRebuildAction onBuilt={reload} />}
        body="No topology is held in memory, so there is nothing to draw."
        nextStep="A Security Administrator can build it from the stored inventory (no device is contacted)." />
    );
  }
  return <BuiltMap key={data.snapshot_id} data={data} reload={reload} />;
}

function BuiltMap({ data, reload }: { readonly data: TopologyMapResponse; readonly reload: () => void }) {
  const model = useMemo(() => buildModel(data), [data]);
  const drawing = useMemo(() => buildDrawing(model), [model]);
  // The rows follow the shape of the window the map was opened in; choosing or resizing later moves nothing.
  const [shape] = useState(() => canvasShape(window.innerWidth, window.innerHeight));
  // Laid out once on the start drawing, so that a filter or a choice does not move what stays.
  const layout = useMemo(() => layoutDrawing(drawing, shape.width / shape.height), [drawing, shape]);
  const [view, setView] = useState<"map" | "list">("map");
  const [query, setQuery] = useState("");
  const [vendors, setVendors] = useState<readonly string[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [traced, setTraced] = useState<Traced | null>(null);
  const labels = useApprovedLabels();
  const middle = usableMiddle(data);
  const [detail, setDetail] = useState<"simple" | "detailed">("simple");
  const simple = !!middle && detail === "simple";
  const [labelValues, setLabelValues] = useLabelFilter();
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [traceOpen, setTraceOpen] = useState(false);
  const [types, setTypes] = useState<readonly ProductType[]>([]);
  const between = useMemo(() => (middle ? buildSwitchModel(data, middle) : null), [data, middle]);
  // Counted as the server counts: each member of a listed load balancer.
  const coverage = coverageLines(middle, between
    ? [...unplacedBalancers(between)].reduce((n, id) => n + Math.max(1, between.devices.get(id)!.members.length), 0) : 0);

  const stale = !!traced && traced.result.snapshot_id !== data.snapshot_id;
  const overlay = useMemo(() => (traced && !stale ? pathOverlay(model, traced.result, traced.branchId) : null), [model, traced, stale]);
  const found = useMemo(() => search(model, query), [model, query]);
  const visible = useMemo(() => {
    const passes = (unit: MapUnit) => (vendors.length === 0 || vendors.includes(unit.vendor))
      && (labelValues.length === 0 || unit.deviceIds.some((id) => passesLabelFilter(labels, "DEVICE", id, labelValues)));
    return visibleIds(model, passes, overlay?.unitIds);
  }, [model, vendors, labels, labelValues, overlay]);
  const matches = useMemo(() => found.matches.filter((id) => visible.has(id)), [found, visible]);
  const hiddenMatches = found.matches.length - matches.length;
  const shownUnits = model.units.filter((u) => visible.has(u.id)).length;
  const allVendors = [...new Set([
    ...model.units.map((u) => u.vendor), ...(simple ? [...between!.devices.values()].map((d) => d.vendor).filter(Boolean) : []),
  ])].sort();
  const betweenFound = useMemo(() => (between ? searchSwitches(between, model, query) : null), [between, model, query]);
  const betweenPath = useMemo(() => (between && overlay ? pathOnSwitches(between, overlay) : null), [between, overlay]);
  const typeFilter = simple ? types : [];
  const pass = useMemo(() => (between ? filterSwitches(between, {
    vendors, types: typeFilter,
    labelled: labelValues.length ? (box) => box.deviceIds.some((id) => passesLabelFilter(labels, "DEVICE", id, labelValues)) : null,
  }) : null), [between, vendors, typeFilter.join(), labels, labelValues]);
  const focus = useMemo((): SwitchFocus | null => {
    if (!between) return null;
    const hits = betweenFound!.hits;
    const light = searchLight(between, hits);
    return {
      lit: hits.length || betweenPath ? new Set([...light.lit, ...(betweenPath?.lit ?? [])]) : null,
      match: light.match, hits, path: betweenPath,
      pass: vendors.length || labelValues.length || typeFilter.length ? pass : null,
    };
  }, [between, betweenFound, betweenPath, pass, vendors, labelValues, typeFilter.join()]);
  const listMatches = useMemo(() => {
    if (!simple) return matches;
    const boxes = new Set(betweenFound!.hits.filter((h) => h.kind === "firewall").map((h) => h.id));
    return model.units.filter((u) => boxes.has(between!.boxOfNode.get(u.id) ?? "")).map((u) => u.id);
  }, [simple, matches, betweenFound, model, between]);
  const listVisible = useMemo(() => (simple
    ? visibleIds(model, (u) => !focus!.pass || focus!.pass.boxes.has(between!.boxOfNode.get(u.id) ?? ""), overlay?.unitIds)
    : visible), [simple, focus, visible, model, between, overlay]);
  const middleSelected = !!selected && !!between?.devices.has(selected);
  const opened = useMemo(() => openDrawing(model, drawing, {
    ids: [...matches.filter((id) => model.pointById.has(id)), ...(overlay ? [...overlay.unitIds, ...(overlay.leavesTo ? [overlay.leavesTo] : [])] : [])],
    chosen: selected,
  }), [model, drawing, matches, overlay, selected]);
  const positions = useMemo(() => placeOpened(layout.positions, opened), [layout, opened]);
  // The closed group opens by itself when a search finds one of its units or a filter is on; the reader's own click wins.
  const closed = drawing.closed.filter((id) => visible.has(id));
  const filtered = vendors.length > 0 || labelValues.length > 0;
  const foundClosed = closed.some((id) => matches.includes(id) || (drawing.hidden.get(id) ?? []).some((p) => matches.includes(p)));
  const groupKey = JSON.stringify([query.trim(), vendors, labelValues]);
  const [toggled, setToggled] = useState<{ readonly key: string; readonly open: boolean } | null>(null);
  const groupOpen = toggled?.key === groupKey ? toggled.open : closed.length > 0 && (foundClosed || filtered);

  const filtersOn = vendors.length + typeFilter.length + labelValues.length;
  const countsFull = [countsLine(data), ...detailedGapLines(data), data.built_at ? `Built ${formatStamp(data.built_at)}` : null].filter(Boolean).join("\n");

  return (
    <Stack spacing={1} data-testid="network-map">
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="map-toolbar">
        {middle ? <Switch label="Simple or detailed" options={[["simple", "Simple"], ["detailed", "Detailed"]]} value={detail} onChange={setDetail} /> : null}
        <TextField size="small" label="Search name, address or network" value={query} sx={{ minWidth: 260 }}
          onChange={(e) => { setQuery(e.target.value); setSelected(null); }} />
        <FoldButton label={filtersOn ? `Filters (${filtersOn} on)` : "Filters"} open={filtersOpen} controls="map-filters" onToggle={() => setFiltersOpen(!filtersOpen)} />
        <Switch label="Map or list" options={[["map", "Map"], ["list", "List"]]} value={view} onChange={setView} />
        <FoldButton label="Trace a path" open={traceOpen} controls="map-trace-form" onToggle={() => setTraceOpen(!traceOpen)} />
        <M3Button emphasis="outlined" onClick={reload}>Reload</M3Button>
      </Stack>
      {middle ? null : <Typography variant="body2" data-testid="map-no-simple" sx={{ color: m3.onSurfaceVar }}>{noSimpleLine(data)}</Typography>}
      <Typography variant="caption" data-testid="map-counts" title={countsFull} tabIndex={0} sx={{ color: m3.onSurfaceVar }}>
        {shortCountsLine(data)}
        <Box component="span" sx={UNSEEN}> {countsFull}</Box>
      </Typography>
      <Stack id="map-filters" direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap sx={{ display: filtersOpen ? "flex" : "none" }}>
        {filtersOpen ? (
          <>
            {simple ? (
              <Stack direction="row" spacing={0.75} role="group" aria-label="Product type filter" flexWrap="wrap" useFlexGap>
                {TYPE_CHIPS.map(([type, word]) => <FilterChip key={type} label={word} on={types.includes(type)} onClick={() => setTypes(toggle(types, type))} />)}
              </Stack>
            ) : null}
            <Stack direction="row" spacing={0.75} role="group" aria-label="Vendor filter" flexWrap="wrap" useFlexGap>
              {allVendors.map((v) => <FilterChip key={v} label={vendorLabel(v)} on={vendors.includes(v)} onClick={() => setVendors(toggle(vendors, v))} />)}
            </Stack>
          </>
        ) : null}
        {labels.unreadable ? null : <LabelFilter read={labels} kind="DEVICE" ids={model.units.flatMap((u) => u.deviceIds)} value={labelValues} onChange={setLabelValues} />}
      </Stack>
      {labels.unreadable ? <LabelFilter read={labels} kind="DEVICE" value={labelValues} onChange={setLabelValues} /> : null}
      {coverage ? (
        <Typography variant="caption" data-testid="map-coverage" title={coverage.why.join("\n") || "Every read device is drawn."} tabIndex={0}
          sx={{ color: m3.onSurfaceVar }}>
          {coverage.line}
          <Box component="span" sx={UNSEEN}> {coverage.why.join(". ")}</Box>
        </Typography>
      ) : null}

      <MapTrace model={model} traced={traced} overlay={overlay} onTraced={setTraced} onSelect={setSelected} open={traceOpen} />
      {stale ? (
        <StatePanel variant="not_evaluated" title="The path is from a newer map" announce="status"
          body="The topology was rebuilt after this map was loaded, so the path is not drawn over it."
          action={<M3Button emphasis="outlined" onClick={reload}>Reload the map</M3Button>} />
      ) : null}

      <Typography variant="caption" role="status" data-testid="map-search-summary" sx={{ color: m3.onSurfaceVar }}>
        {(simple ? [betweenFound!.summary,
          focus!.pass ? `${focus!.pass.boxes.size} of ${plural(between!.boxes.length, "firewall")} and ${focus!.pass.devices.size} of ${plural(between!.devices.size, "device")} in between pass the filters` : ""]
          : [found.summary, hiddenMatches > 0 ? `${hiddenMatches} of them hidden by the filters` : "",
            shownUnits < model.units.length ? `Showing ${shownUnits} of ${model.units.length} units` : ""]).filter(Boolean).join(" · ")}
      </Typography>

      {simple && view === "map" ? (
        <SwitchView data={data} middle={middle} mapModel={model} labels={labels} model={between!} focus={focus!} />
      ) : (
        <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: selected ? { xs: "1fr", lg: "minmax(0, 1fr) 420px" } : "1fr", alignItems: "start" }}>
          {model.units.length === 0 ? (
            <StatePanel variant="empty" title="No unit in the snapshot" body="The topology was built from no firewall inventory, so there is nothing to draw." />
          ) : view === "map" ? (
            <MapCanvas model={model} drawing={opened} positions={positions} visible={visible} selected={middleSelected ? null : selected}
              matches={matches} overlay={overlay} onSelect={setSelected} layout={layout} shape={shape} />
          ) : (
            <MapList model={model} visible={listVisible} selected={selected} matches={listMatches} overlay={overlay} onSelect={setSelected}
              between={between ? {
                model: between, middle: middle!, onPath: betweenPath?.lit ?? new Set(),
                visible: focus!.pass?.devices ?? new Set(between.devices.keys()),
                matches: new Set(betweenFound!.hits.flatMap((h) => (h.kind === "device" ? [h.id] : h.kind === "gateway" ? [between.gateways.get(h.id)!.device_id] : []))),
              } : null} />
          )}
          {!selected ? null : middleSelected ? <MiddlePanel model={between!} middle={middle!} deviceId={selected} onSelect={setSelected} />
            : <MapSidePanel model={model} selected={selected} labels={labels} onSelect={setSelected} />}
        </Box>
      )}
      {!simple && view === "map" ? (
        <MapClosedGroup model={model} ids={closed} total={drawing.closed.length} hidden={drawing.hidden} matches={matches}
          selected={selected} open={groupOpen} onToggle={(open) => setToggled({ key: groupKey, open })} onSelect={setSelected} />
      ) : null}
      {!simple ? <Legend /> : null}
    </Stack>
  );
}

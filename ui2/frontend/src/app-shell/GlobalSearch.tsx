import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import Button from "@mui/material/Button";
import Box from "@mui/material/Box";
import InputBase from "@mui/material/InputBase";
import Link from "@mui/material/Link";
import Paper from "@mui/material/Paper";
import Typography from "@mui/material/Typography";

import { MONO, m3 } from "../theme/m3Theme";
import { Icon } from "../ui-kit/Icon";
import { StatePanel, isRestricted, VendorBadge } from "../ui-kit/States";
import { setListSearchTerm, useListSearchState } from "../ui-kit/listSearch";
import { MASKED_SEARCH_NOTE, classifySearchTerm, emptySearchText, matchLine, orderByMatch, searchDevices, subscribeMasked } from "../ui-kit/deviceSearch";
import { responsesAreMasked } from "../auth/apiClient";
import { NAV_LEAVES, groupOfLeaf, leafLocked, leafShown, type NavSessionGrants } from "./navModel";
import { rewriteToCanonicalUrl } from "./legacyRoutes";
import { useSession } from "../auth/SessionContext";
import { handleInAppLinkClick, navigateTo } from "./urlParams";
import { globalSearch, listDevices, type DeviceSummary, type GlobalSearchResponse, type IpSearchGroup } from "../auth/adminApi";

/** The device and screen shortcuts stay immediate; stored settings and evidence arrive after the typing pause. */
interface Hit { readonly kind: "device" | "cluster" | "vs" | "screen"; readonly label: string; readonly sub: string; readonly href: string; readonly vendor?: string | null }
interface DisplayHit { readonly group: "Devices" | "Screens" | "Settings" | "Evidence" | "Interfaces" | "Routes" | "Policy objects"; readonly label: string; readonly sub: string; readonly href: string; readonly vendor?: string | null }

/** At most this many screens come first; the rest is counted in a caption, never silently dropped. */
const MAX_SCREEN_HITS = 5;

/**
 * Every navigation screen whose label holds the term, in nav order, for the session's planes: the nav model owns what
 * screens exist and who sees them (planes only, no role token). A locked page is listed and marked, never hidden.
 */
function screenHits(term: string, session: NavSessionGrants | null): Hit[] {
  const out: Hit[] = [];
  const seen = new Set<string>();
  for (const leaf of NAV_LEAVES) {
    if (!leaf.label.toLowerCase().includes(term) || !leafShown(leaf, session, "") || seen.has(leaf.href)) continue;
    seen.add(leaf.href);
    const where = groupOfLeaf(leaf.id)?.label ?? "Screen";
    out.push({ kind: "screen", label: leaf.label, sub: leafLocked(leaf, session) ? `${where} · locked` : where, href: leaf.href });
  }
  return out;
}

interface LocalHits { readonly list: Hit[]; readonly moreScreens: number }

function hits(devices: readonly DeviceSummary[], term: string, session: NavSessionGrants | null, masked: boolean): LocalHits {
  const t = term.trim().toLowerCase();
  if (!t) return { list: [], moreScreens: 0 };
  const screens = screenHits(t, session);
  const out: Hit[] = screens.slice(0, MAX_SCREEN_HITS);
  const moreScreens = Math.max(0, screens.length - MAX_SCREEN_HITS);
  // The same match as the Devices and Configuration lists, in their order (exact addresses first).
  const search = searchDevices(devices, term, masked);
  for (const d of orderByMatch(search.devices, search)) {
    out.push({ kind: "device", label: d.hostname ?? d.device_id.slice(0, 8), vendor: d.vendor_hint,
      sub: [matchLine(search.matches.get(d.device_id)?.reasons ?? []), d.model ?? d.platform_family, d.software_version, d.cluster_member_ref]
        .filter(Boolean).join(" · ") || "Device",
      href: `/m/inventory/devices?device_id=${encodeURIComponent(d.device_id)}` });
  }
  // Cluster and virtual system names: text holds them anywhere, a partly typed address only at their start.
  const named = (name: string) => (search.term.kind === "text" ? name.toLowerCase().includes(t)
    : search.term.kind === "partial" && name.toLowerCase().startsWith(t));
  const clusters = new Map<string, DeviceSummary>();
  for (const d of devices) {
    if (d.cluster_member_ref && named(d.cluster_member_ref)) clusters.set(d.cluster_member_ref, d);
    for (const vs of (d.virtual_systems ?? "").split(/[,;\s]+/).filter(Boolean)) {
      if (named(vs)) {
        out.push({ kind: "vs", label: vs, sub: `Virtual system on ${d.hostname ?? "a device"}`, vendor: d.vendor_hint,
          href: `/m/inventory/devices?device_id=${encodeURIComponent(d.device_id)}` });
      }
    }
  }
  for (const [ref, d] of clusters) {
    out.push({ kind: "cluster", label: ref, sub: "Cluster", vendor: d.vendor_hint, href: `/m/inventory/devices?cluster_ref=${encodeURIComponent(ref)}` });
  }
  const seen = new Set<string>();
  return { list: out.filter((h) => (seen.has(h.kind + h.label) ? false : (seen.add(h.kind + h.label), true))).slice(0, 10), moreScreens };
}

/** How many devices in the loaded list match the term: the count the Devices list shows for it. */
export function matchingDeviceCount(devices: readonly DeviceSummary[], term: string, masked = false): number {
  return term.trim() ? searchDevices(devices, term, masked).devices.length : 0;
}

function emphasis(value: string, term: string) {
  const at = value.toLocaleLowerCase().indexOf(term.trim().toLocaleLowerCase());
  if (at < 0 || !term.trim()) return value;
  return <>{value.slice(0, at)}<Box component="mark" sx={{ bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer }}>{value.slice(at, at + term.trim().length)}</Box>{value.slice(at + term.trim().length)}</>;
}

function canonicalSearchHref(rawHref: string): string {
  try {
    const parsed = new URL(rawHref, "http://overwatch.local/");
    return rewriteToCanonicalUrl(parsed.pathname, parsed.search, parsed.hash).href;
  } catch {
    return rawHref;
  }
}

/**
 * Once the device list is loaded, `matched` holds the ids it matches: the server's device answers (a plain "contains")
 * then only add detail to those devices, never another device. Null: there is no list, the server's answer stands.
 */
function grouped(local: readonly Hit[], remote: GlobalSearchResponse | null, matched: ReadonlySet<string> | null, addressTerm: boolean): DisplayHit[] {
  const out: DisplayHit[] = local.filter(h => !(remote?.counts && h.kind === "screen"))
    .map(h => ({ ...h, group: h.kind === "screen" ? "Screens" : "Devices" }));
  for (const d of remote?.devices ?? []) {
    if (matched && (!matched.has(d.device_id) || addressTerm)) continue;
    const href = canonicalSearchHref(d.href);
    const hit: DisplayHit = { group: "Devices", label: d.name ?? d.device_id.slice(0, 8),
      sub: [d.model, d.software_version, d.cluster, d.management_address, d.serial].filter(Boolean).join(" · "),
      href, vendor: d.vendor };
    const existing = out.findIndex(h => canonicalSearchHref(h.href) === href);
    if (existing < 0) out.push(hit); else out[existing] = hit;
  }
  for (const s of remote?.settings ?? []) out.push({ group: "Settings", label: s.setting,
    sub: [s.device_count && s.device_count > 1 ? `${s.device_count} devices (e.g. ${s.device})` : s.device, s.section, s.value_excerpt].filter(Boolean).join(" · "),
    href: canonicalSearchHref(s.href) });
  for (const e of remote?.evidence ?? []) out.push({ group: "Evidence", label: e.label, sub: e.detail, href: canonicalSearchHref(e.href) });
  for (const i of remote?.interfaces ?? []) out.push({ group: "Interfaces", label: i.address,
    sub: [i.device, i.context, i.interface].filter(Boolean).join(" · "), href: canonicalSearchHref(i.href) });
  for (const r of remote?.routes ?? []) out.push({ group: "Routes", label: r.destination,
    sub: [r.device, r.context, r.route_table, r.next_hop, r.interface, r.protocol,
      r.default_fallback ? "Default route fallback" : null].filter(Boolean).join(" · "), href: canonicalSearchHref(r.href) });
  for (const o of remote?.policy_objects ?? []) out.push({ group: "Policy objects", label: o.name,
    sub: `${o.type} · used in ${o.rule_count} rules`, href: canonicalSearchHref(o.href) });
  const order = ["Screens", "Devices", "Interfaces", "Routes", "Policy objects", "Settings", "Evidence"];
  return out.sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group));
}

export function GlobalSearch({ autoFocus = false }: { readonly autoFocus?: boolean } = {}) {
  // The term lives in the shared list-search store: on Devices and Configuration it also narrows the list.
  const { term, filtersList } = useListSearchState();
  const setTerm = setListSearchTerm;
  const [open, setOpen] = useState(false);
  const [devices, setDevices] = useState<readonly DeviceSummary[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [remote, setRemote] = useState<GlobalSearchResponse | null>(null);
  const [remoteError, setRemoteError] = useState<unknown>(null);
  const [retry, setRetry] = useState(0);
  const [loadingGroup, setLoadingGroup] = useState<IpSearchGroup | null>(null);
  const requestVersion = useRef(0);
  const [selected, setSelected] = useState(0);
  // On a screen whose list this box filters, the result panel stays closed until asked for (ArrowDown): it lies over the list.
  const [asked, setAsked] = useState(false);
  const masked = useSyncExternalStore(subscribeMasked, responsesAreMasked);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open || devices !== null || failed) return;
    // A role without the inventory read (backup_admin, policy_engineer; module structure step 2) is refused the device
    // list: it gets no local device hits, and the server search below is already filtered to its own modules.
    listDevices().then((r) => setDevices(r.devices ?? [])).catch((e: unknown) => { if (isRestricted(e)) setDevices([]); else setFailed(true); });
  }, [open, devices, failed]);
  useEffect(() => {
    requestVersion.current++;
    setLoadingGroup(null);
    const q = term.trim();
    setRemote(null);
    setRemoteError(null);
    if (!open || q.length < 2 || q.length > 100) return;
    let current = true;
    const timer = window.setTimeout(() => {
      globalSearch(q).then(r => { if (current) setRemote(r); })
        .catch(error => { if (current) setRemoteError(error); });
    }, 250);
    return () => { current = false; window.clearTimeout(timer); };
  }, [open, term, retry]);
  useEffect(() => {
    const onDoc = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) { setOpen(false); setAsked(false); } };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);
  const session = useSession();
  const local = useMemo(() => hits(devices ?? [], term, session, masked), [devices, term, session, masked]);
  const search = useMemo(() => searchDevices(devices ?? [], term, masked), [devices, term, masked]);
  const termKind = classifySearchTerm(term).kind;
  const addressTerm = termKind !== "text" && termKind !== "empty";
  const matched = useMemo(() => (devices && devices.length > 0 ? new Set(search.devices.map((d) => d.device_id)) : null), [devices, search]);
  const entries = useMemo(() => grouped(local.list, remote, matched, addressTerm), [local, remote, matched, addressTerm]);
  const panel = open && Boolean(term.trim()) && (!filtersList || asked);
  const moreScreens = remote?.counts ? 0 : local.moreScreens;
  const deviceTotal = useMemo(() => matchingDeviceCount(devices ?? [], term, masked), [devices, term, masked]);
  useEffect(() => { setSelected(0); }, [term, remote]);
  const showMore = async (group: IpSearchGroup) => {
    if (!remote || loadingGroup) return;
    const version = requestVersion.current;
    const offset = remote[group]?.length ?? 0;
    setLoadingGroup(group);
    setRemoteError(null);
    try {
      const page = await globalSearch(term.trim(), 20, group, offset);
      if (version === requestVersion.current) setRemote(previous => previous ? {
        ...previous, [group]: [...(previous[group] ?? []), ...(page[group] ?? [])],
        counts: { ...previous.counts, ...page.counts },
      } : previous);
    } catch (error) { if (version === requestVersion.current) setRemoteError(error); }
    finally { if (version === requestVersion.current) setLoadingGroup(null); }
  };
  // Full width of its slot: the rail's search row, or the flyout when the rail is icons only (FABLE_SHELL_REDESIGN_2026_12_05).
  return (
    <Box ref={box} sx={{ position: "relative", width: "100%" }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1, height: 36, px: 1.5, borderRadius: "8px",
                 border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest, color: m3.onSurfaceVar }}>
        <Icon name="search" size={18} />
        <InputBase autoFocus={autoFocus} value={term} placeholder={filtersList ? "Filter list or search…" : "Search…"} inputProps={{ "aria-label": "Search devices, settings and evidence" }}
          onFocus={() => setOpen(true)} onChange={(e) => { setTerm(e.target.value); setOpen(true); setAsked(false); }}
          onKeyDown={(e) => {
            if (filtersList && !panel) {
              // Enter keeps the filter and closes; ArrowDown or ArrowUp opens the results.
              if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); setOpen(true); setAsked(true); setSelected(0); }
              if (e.key === "Enter" || e.key === "Escape") { e.preventDefault(); setOpen(false); }
              return;
            }
            if (e.key === "ArrowDown" || e.key === "ArrowUp") {
              e.preventDefault();
              setSelected(i => (i + (e.key === "ArrowDown" ? 1 : -1) + entries.length) % (entries.length || 1));
            }
            if (e.key === "Enter" && entries[selected]) {
              e.preventDefault();
              navigateTo(entries[selected].href);
              setOpen(false);
            }
            if (e.key === "Escape") { setOpen(false); setAsked(false); }
          }}
          sx={{ flex: 1, fontSize: 13, color: m3.onSurface }} />
        {filtersList && term.trim() && (
          <Typography component="span" sx={{ fontSize: 11, fontWeight: 600, color: m3.onPrimaryContainer, bgcolor: m3.primaryContainer,
                                             borderRadius: "4px", px: 0.75, whiteSpace: "nowrap" }}>
            filtering list
          </Typography>
        )}
        {term && (
          <Box component="button" type="button" aria-label="Clear search" onClick={() => { setTerm(""); setOpen(false); setAsked(false); }}
            sx={{ border: "none", bgcolor: "transparent", cursor: "pointer", p: 0.25, color: m3.onSurfaceVar, fontSize: 14 }}>
            ✕
          </Box>
        )}
      </Box>

      {filtersList && term.trim() && !panel && (
        <Box component="button" type="button" data-show-results onClick={() => { setOpen(true); setAsked(true); }}
          sx={{ border: "none", bgcolor: "transparent", cursor: "pointer", px: 1.5, pt: 0.5, pb: 0, fontSize: 12, fontWeight: 600, color: m3.primary }}>
          Show all results (↓)
        </Box>
      )}

      {panel && (
        <Paper role="listbox" onClick={(e) => { if (handleInAppLinkClick(e)) setOpen(false); }}
          sx={{ position: "absolute", top: 40, left: 0, width: { xs: "calc(100vw - 32px)", md: 560 }, zIndex: 1300, border: `1px solid ${m3.outlineVar}`,
                                    boxShadow: m3.e2, borderRadius: "10px", py: 0.5, maxHeight: 520, overflow: "auto", bgcolor: m3.scLowest }}>
          {filtersList && (
            <Typography sx={{ px: 1.5, pt: 0.75, pb: 0.25, fontSize: 12, color: m3.primary }}>
              The list on this screen is filtered as you type. Pick a result below to jump to it; Esc keeps the filter.
            </Typography>
          )}
          {failed && <StatePanel variant="error" title="The device list could not be read" action={<Button onClick={() => { setFailed(false); setDevices(null); }}>Retry</Button>} />}
          {!failed && devices === null && <Typography variant="body2" sx={{ px: 1.5, py: 1 }}>Reading the device list…</Typography>}
          {termKind === "invalid" && (
            <Typography data-invalid-address variant="body2" sx={{ px: 1.5, py: 1 }}>{emptySearchText(search)?.body}</Typography>
          )}
          {masked && search.grouped && (
            <Typography variant="caption" sx={{ display: "block", px: 1.5, py: 0.5, color: m3.onSurfaceVar }}>{MASKED_SEARCH_NOTE}</Typography>
          )}
          {devices !== null && entries.length === 0 && !remoteError && <StatePanel variant="empty" title="No matches" />}
          {(["Screens", "Devices", "Interfaces", "Routes", "Policy objects", "Settings", "Evidence"] as const).map(group => {
            const items = entries.map((h, index) => ({ h, index })).filter(({ h }) => h.group === group);
            const key: IpSearchGroup | undefined = group === "Interfaces" ? "interfaces" : group === "Routes" ? "routes" : group === "Policy objects" ? "policy_objects" : undefined;
            const count = key ? remote?.counts?.[key] : undefined;
            return items.length || count !== undefined ? <Box key={group}>
              <Typography sx={{ px: 1.5, pt: 1, fontSize: 11, fontWeight: 700, color: m3.onSurfaceVar }}>{group}{count !== undefined ? ` (${count})` : ""}</Typography>
              {items.map(({ h, index }) => <Link key={`${h.href}-${index}`} href={h.href} underline="none" role="option" aria-selected={selected === index}
                sx={{ display: "flex", alignItems: "center", gap: 1.25, px: 1.5, py: 0.75, color: m3.onSurface,
                  bgcolor: selected === index ? m3.sc : undefined, "&:hover": { bgcolor: m3.sc } }}>
              {h.group === "Screens" ? <Box sx={{ width: 40, color: m3.onSurfaceVar, display: "flex" }}><Icon name="external" size={16} /></Box>
                : h.vendor ? <VendorBadge vendor={h.vendor} size={24} /> : null}
              <Box sx={{ minWidth: 0 }}>
                <Typography noWrap sx={{ fontSize: 13, fontWeight: 600, fontFamily: h.group === "Screens" ? undefined : MONO }}>{emphasis(h.label, term)}</Typography>
                <Typography noWrap variant="caption" sx={{ color: m3.onSurfaceVar, display: "block" }}>{emphasis(h.sub, term)}</Typography>
              </Box>
            </Link>)}
              {group === "Screens" && moreScreens > 0 && (
                <Typography data-more-screens variant="caption" sx={{ display: "block", px: 1.5, py: 0.5, color: m3.onSurfaceVar }}>
                  +{moreScreens} more {moreScreens === 1 ? "screen" : "screens"}, refine the search
                </Typography>
              )}
              {group === "Devices" && deviceTotal > 0 && (
                <Link href={`/m/inventory/devices?device_search=${encodeURIComponent(term.trim())}`} underline="none" data-see-all-devices
                  onClick={(e) => { if (filtersList) { e.preventDefault(); setOpen(false); } }}
                  sx={{ display: "block", px: 1.5, py: 0.75, fontSize: 13, fontWeight: 600, color: m3.primary, "&:hover": { bgcolor: m3.sc } }}>
                  See all {deviceTotal} {deviceTotal === 1 ? "device" : "devices"}
                </Link>
              )}
              {key && count !== undefined && items.length < count && items.length <= 10000 && <Button
                aria-label={`Show more ${group.toLowerCase()}`} disabled={loadingGroup !== null}
                onClick={() => void showMore(key)}>{loadingGroup === key ? "Loading…" : "Show more"}</Button>}
            </Box> : null;
          })}
          {remoteError !== null && (isRestricted(remoteError)
            ? <StatePanel variant="restricted" title="Routes, addresses and policy are not searchable for the Viewer role"
                body="Devices and screens are still matched from the loaded device list." />
            : <StatePanel variant="error" title="Search failed" action={<Button onClick={() => setRetry(n => n + 1)}>Retry</Button>} />)}
        </Paper>
      )}
    </Box>
  );
}

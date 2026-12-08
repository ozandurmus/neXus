import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import InputBase from "@mui/material/InputBase";
import MenuItem from "@mui/material/MenuItem";
import Select from "@mui/material/Select";
import Card from "@mui/material/Card";
import Link from "@mui/material/Link";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  acknowledgeManagedItem, getManagementTree, importDiscoveryCandidates, listCredentials, responsesAreMasked,
  type CredentialView, type DomainHa, type DomainHaEntry, type ManagementTree, type ManagementTreeNode,
} from "../../auth/adminApi";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { PRODUCT_NAME } from "../../brand/product";
import { RoleChip, StatePanel, Ts, Unknown } from "../../ui-kit/States";
import { m3 } from "../../theme/m3Theme";
import { plural } from "../../ui-kit/plural";

const CARD = { borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, boxShadow: "none" } as const;

/** An ApiError ({status, body:{error}}) or an Error, as one readable line -- never "[object Object]". */
export function describeError(e: unknown): string {
  if (e instanceof Error) return e.message;
  if (e && typeof e === "object" && "status" in e) {
    const err = e as { status: number; body?: { error?: string } };
    return `HTTP ${err.status}${err.body?.error ? ` · ${err.body.error}` : ""}`;
  }
  return String(e);
}

/** Discovery kinds in the operator's words. */
export const KIND_LABEL: Readonly<Record<string, string>> = {
  PLAIN_HIGH_AVAILABILITY_CLUSTER: "Cluster",
  PLAIN_CLUSTER_MEMBER: "Member",
  STANDALONE_PRODUCT_GATEWAY: "Gateway",
  VIRTUALIZATION_CLUSTER: "VSX cluster",
  PHYSICAL_VIRTUALIZATION_CHASSIS_MEMBER: "VSX member",
  STANDALONE_VIRTUALIZATION_HOST: "VSX gateway",
  VIRTUAL_SYSTEM_CLUSTER: "Virtual system (cluster)",
  STANDALONE_VIRTUAL_SYSTEM: "Virtual system",
  PALO_ALTO_HA_PAIR_CLUSTER: "HA pair",
  PALO_ALTO_DEVICE: "Firewall",
  RADWARE_DEFENSEPRO: "DefensePro",
  PALO_ALTO_VIRTUAL_SYSTEM: "Virtual system (VSYS)",
};

/** The row type in the operator's words; a Smart-1 or other management / log server is never called a gateway. */
export function rowType(n: ManagementTreeNode): string {
  const kind = n.category === "management_appliance" ? "Management / log server" : KIND_LABEL[n.kind] ?? n.kind;
  return `${kind}${n.model && n.category !== "cluster" ? ` · ${n.model}` : ""}`;
}

function nameOf(n: ManagementTreeNode): string {
  return n.cluster_member_ref ?? n.hostname ?? n.virtual_system ?? "UNKNOWN";
}

/** Counts per domain: clusters, gateways (incl. members), virtual systems, gateways not in neXus. */
export function domainCounts(nodes: readonly ManagementTreeNode[]): { clusters: number; gateways: number; vs: number; missing: number } {
  const c = { clusters: 0, gateways: 0, vs: 0, missing: 0 };
  const walk = (n: ManagementTreeNode) => {
    if (n.category === "cluster") c.clusters++;
    else if (n.category === "virtual_system") c.vs++;
    else if (n.category === "device") c.gateways++;
    if (n.ack_token && !n.acknowledged) c.missing++;
    n.children.forEach(walk);
  };
  nodes.forEach(walk);
  return c;
}

/** Devices the server manages that neXus does not enrol and nobody marked "not an issue" (the server's own count). */
export function notImported(domains: ManagementTree["domains"]): number {
  let n = 0;
  const walk = (x: ManagementTreeNode) => {
    if (x.ack_token && !x.acknowledged) n++;
    x.children.forEach(walk);
  };
  domains.forEach((d) => d.nodes.forEach(walk));
  return n;
}

/** "MDS-A", "MDS-A and MDS-B", "MDS-A, MDS-B and MDS-C". */
function joinNames(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/**
 * One Domain's HA placement in the operator's words: "Active on MDS-A, standby on MDS-B". A Domain hosted on one
 * server has no standby and the line says so; a list with no Active server says that plainly -- neither is guessed.
 */
export function domainHaLine(entry: Pick<DomainHaEntry, "servers">): string {
  const active = entry.servers.filter((s) => s.active).map((s) => s.hostname);
  const standby = entry.servers.filter((s) => !s.active).map((s) => s.hostname);
  const head = active.length > 0 ? `Active on ${joinNames(active)}` : "No active server listed";
  const tail = standby.length > 0 ? `standby on ${joinNames(standby)}` : "no standby";
  return `${head}, ${tail}`;
}

/**
 * The Domain HA entries split by whether the tree has a section for them: `bySection` keyed by Domain name, and
 * `unsectioned` for Domains the tree does not list (Global, a Domain with no gateways), in the backend's order.
 */
export function splitDomainHa(ha: Pick<DomainHa, "domains"> | undefined, domains: ManagementTree["domains"]):
  { readonly bySection: ReadonlyMap<string, DomainHaEntry>; readonly unsectioned: readonly DomainHaEntry[] } {
  const sections = new Set(domains.map((d) => d.domain).filter((d): d is string => d !== null));
  const bySection = new Map<string, DomainHaEntry>();
  const unsectioned: DomainHaEntry[] = [];
  for (const e of ha?.domains ?? []) {
    if (sections.has(e.domain)) bySection.set(e.domain, e); else unsectioned.push(e);
  }
  return { bySection, unsectioned };
}

interface RowActions {
  readonly canWrite: boolean;
  readonly selected: ReadonlySet<string>;
  readonly toggle: (candidateId: string) => void;
  readonly acknowledge: (token: string, reason: string) => Promise<void>;
  readonly undo: (token: string) => Promise<void>;
}

/** "Not an issue here": a short reason, kept with who decided (audited). */
function AckControl({ node, actions }: { readonly node: ManagementTreeNode; readonly actions: RowActions }) {
  const [editing, setEditing] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  if (!node.ack_token || !actions.canWrite) return null;
  if (node.acknowledged) {
    return (
      <Link component="button" type="button" underline="hover" sx={{ fontSize: 12 }} disabled={busy}
        onClick={async () => { setBusy(true); try { await actions.undo(node.ack_token!); } finally { setBusy(false); } }}>
        Undo
      </Link>
    );
  }
  if (!editing) {
    return <Link component="button" type="button" underline="hover" sx={{ fontSize: 12 }} onClick={() => setEditing(true)}>Not an issue</Link>;
  }
  return (
    <Box component="span" sx={{ display: "inline-flex", alignItems: "center", gap: 0.75 }}>
      <InputBase autoFocus value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why (e.g. decommissioned)"
        inputProps={{ "aria-label": "Reason", maxLength: 300 }}
        sx={{ fontSize: 12, px: 1, height: 28, border: `1px solid ${m3.outlineVar}`, borderRadius: "6px", width: 200 }} />
      <Button size="small" disabled={busy || reason.trim().length < 3}
        onClick={async () => { setBusy(true); try { await actions.acknowledge(node.ack_token!, reason.trim()); setEditing(false); } finally { setBusy(false); } }}>
        Save
      </Button>
      <Button size="small" color="inherit" onClick={() => setEditing(false)}>Cancel</Button>
    </Box>
  );
}

/** HA tokens a collector writes when the gateway reported no cluster role; neither is a role (R9). */
const NOT_A_ROLE = new Set(["", "UNKNOWN", "STANDALONE", "NONE"]);

/**
 * The HA pill of a gateway row (post-release review 2026-10-20, N14). A member under a cluster shows the role it
 * reported (`ACTIVE`, `STANDBY`, or `UNKNOWN` when it reported none -- the member says so, the pill repeats it). A
 * gateway the management server lists in no cluster is `Standalone`: that is the manager's placement, and the hover
 * says so; `UNKNOWN` is reserved for a gateway that was never read, where the row already says `Not evaluated`.
 */
export function gatewayHaWord(node: Pick<ManagementTreeNode, "ha_role" | "last_collection_at">, inCluster: boolean):
  { readonly kind: "role"; readonly role: string } | { readonly kind: "standalone"; readonly title: string } | null {
  const role = (node.ha_role ?? "").trim().toUpperCase();
  if (inCluster) return role ? { kind: "role", role } : null;
  if (!NOT_A_ROLE.has(role)) return { kind: "role", role };
  if (!node.last_collection_at) return null;
  return { kind: "standalone", title: `The management server lists this gateway in no cluster; HA role as the gateway reported it: ${role || "none"}.` };
}

/** The member's own state, read from the member (never from the management server). */
function MemberState({ node, actions, inCluster = false }: { readonly node: ManagementTreeNode; readonly actions: RowActions; readonly inCluster?: boolean }) {
  // A virtual system is a context of its gateway, never enrolled on its own: nothing to flag.
  if (node.category === "virtual_system") return null;
  // The row type already says "Management / log server" (once, UI review 2026-10-18 P0-5B): no second pill here.
  if (node.category === "management_appliance" && !node.imported) return null;
  if (!node.imported) {
    return (
      <Box component="span" sx={{ display: "inline-flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
        {node.acknowledged
          ? <StatusChip tone="neutral" label={`Not an issue · ${node.acknowledged_reason ?? ""}`} dense />
          : <StatusChip tone="warn" label={`Not in ${PRODUCT_NAME}`} dense />}
        <AckControl node={node} actions={actions} />
      </Box>
    );
  }
  return (
    <Box component="span" sx={{ display: "inline-flex", alignItems: "center", gap: 0.75, flexWrap: "wrap" }}>
      {node.category === "device" && (() => {
        const ha = gatewayHaWord(node, inCluster);
        return ha === null ? null : ha.kind === "role" ? <RoleChip role={ha.role} dense /> : <span title={ha.title}><StatusChip tone="neutral" label="Standalone" dense /></span>;
      })()}
      {node.last_collection_state === "FAILED" && <StatusChip tone="bad" label="Last collection failed" dense />}
      {node.last_collection_at
        ? <Typography component="span" sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>read <Ts at={node.last_collection_at} relative /></Typography>
        : <Unknown word="NOT EVALUATED" reason="never collected" />}
    </Box>
  );
}

function NodeRow({ node, depth, onOpenDevice, onOpenCluster, actions, inCluster = false }: {
  readonly node: ManagementTreeNode;
  readonly depth: number;
  /** The row is a member listed under a cluster row (its HA role is then the member's own word). */
  readonly inCluster?: boolean;
  readonly onOpenDevice: (deviceId: string) => void;
  readonly onOpenCluster: (clusterRef: string) => void;
  readonly actions: RowActions;
}) {
  const isCluster = node.category === "cluster" && node.cluster_member_ref !== undefined;
  const name = nameOf(node);
  const open = isCluster ? () => onOpenCluster(node.cluster_member_ref!) : node.device_id ? () => onOpenDevice(node.device_id!) : null;
  const selectable = actions.canWrite && Boolean(node.ack_token) && !node.acknowledged && node.candidate_id !== null;
  return (
    <>
      <Box data-kind={node.kind} sx={{ display: "grid", gridTemplateColumns: "minmax(0,1fr) 170px minmax(0,1.3fr)", alignItems: "center", gap: 1.5,
        minHeight: 40, px: 2, pl: 2 + depth * 2.5, borderTop: `1px solid ${m3.outlineVar}` }}>
        <Box sx={{ minWidth: 0, display: "flex", alignItems: "center", gap: 1 }}>
          {depth > 0 && <Box component="span" sx={{ color: m3.outline }}>└</Box>}
          {selectable && (
            <Checkbox size="small" sx={{ p: 0.25 }} checked={actions.selected.has(node.candidate_id!)} onChange={() => actions.toggle(node.candidate_id!)}
              inputProps={{ "aria-label": `Select ${name} to import` }} />
          )}
          {open
            ? <Link component="button" type="button" underline="hover" onClick={open} sx={{ fontWeight: 600, fontSize: 13, textAlign: "left" }}>{name}</Link>
            : <Typography sx={{ fontWeight: 600, fontSize: 13 }}>{name}</Typography>}
        </Box>
        <Typography sx={{ fontSize: 12, color: m3.onSurfaceVar }}>
          {rowType(node)}
        </Typography>
        <Box>{isCluster ? <Typography sx={{ fontSize: 12, color: m3.onSurfaceVar }}>{node.children.length} member{node.children.length === 1 ? "" : "s"}</Typography> : <MemberState node={node} actions={actions} inCluster={inCluster} />}</Box>
      </Box>
      {node.category !== "cluster" && node.children.length > 0 && node.children.every((k) => k.category === "virtual_system") ? (
        <VirtualSystemsLine owner={name} names={node.children.map(nameOf)} depth={depth + 1} />
      ) : node.children.map((k, i) => <NodeRow key={`${nameOf(k)}-${i}`} node={k} depth={depth + 1} inCluster={isCluster} onOpenDevice={onOpenDevice} onOpenCluster={onOpenCluster} actions={actions} />)}
    </>
  );
}

/**
 * A gateway's virtual systems as one disclosure line, `7 virtual systems ›` (UI review 2026-10-18, P2-5B / roadmap 3.4):
 * Panorama lists every VSYS under each HA member, so the names open on demand instead of a truncated list; every name
 * stays reachable. The grid columns are the row's fixed template, so a long name clips inside its cell, never the row.
 */
function VirtualSystemsLine({ owner, names, depth }: { readonly owner: string; readonly names: readonly string[]; readonly depth: number }) {
  const [open, setOpen] = useState(false);
  const label = plural(names.length, "virtual system");
  return (
    <Box data-virtual-systems={names.length} sx={{ borderTop: `1px solid ${m3.outlineVar}`, px: 2, pl: 2 + depth * 2.5 }}>
      <Box component="button" type="button" aria-expanded={open} aria-label={`${label} in ${owner}`} onClick={() => setOpen((v) => !v)}
        sx={{ all: "unset", cursor: "pointer", display: "flex", alignItems: "center", gap: 0.75, minHeight: 34, fontSize: 12.5, color: m3.primary, font: "inherit" }}>
        <Box component="span" sx={{ color: m3.outline }}>└</Box>
        <Box component="span" sx={{ fontSize: 12.5, fontWeight: 500 }}>{label}</Box>
        <Box component="span" aria-hidden="true" sx={{ fontSize: 12, transform: open ? "rotate(90deg)" : "none", transition: "transform 120ms" }}>›</Box>
      </Box>
      {open && (
        <Box component="ul" aria-label={`Virtual systems of ${owner}`} sx={{ m: 0, mb: 1, pl: 3, display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))", columnGap: 2, rowGap: 0.25 }}>
          {names.map((n, i) => <Box component="li" key={`${n}-${i}`} sx={{ fontSize: 12.5, color: m3.onSurface, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", listStyle: "none" }} title={n}>{n}</Box>)}
        </Box>
      )}
    </Box>
  );
}

/**
 * A management server's inventory: its domains (CMAs) -- or, for Panorama, one group -- and in each the clusters,
 * gateways and virtual systems it manages. The list comes from discovery (gated management-plane reads); name, HA role
 * and last read are each member's own, from the device summary every other screen shows. Devices the server manages
 * that neXus does not enrol are flagged, can be imported from here, or marked "not an issue" with a reason.
 */
export function ManagementTreePanel({ deviceId, onOpenDevice, onOpenCluster }: {
  readonly deviceId: string;
  readonly onOpenDevice: (deviceId: string) => void;
  readonly onOpenCluster: (clusterRef: string) => void;
}) {
  const [state, setState] = useState<{ tree: ManagementTree | null; error: string | null }>({ tree: null, error: null });
  const [open, setOpen] = useState<ReadonlySet<number>>(new Set([0]));
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [credentials, setCredentials] = useState<readonly CredentialView[]>([]);
  const [credential, setCredential] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const canWrite = !responsesAreMasked();

  useEffect(() => {
    let cancelled = false;
    getManagementTree(deviceId)
      .then((tree) => { if (!cancelled) setState({ tree, error: null }); })
      .catch((e: unknown) => { if (!cancelled) setState({ tree: null, error: describeError(e) }); });
    return () => { cancelled = true; };
  }, [deviceId, reload]);
  useEffect(() => {
    if (!canWrite || selected.size === 0 || credentials.length > 0) return;
    listCredentials().then((r) => setCredentials(r.credentials)).catch(() => undefined);
  }, [canWrite, selected.size, credentials.length]);

  const actions: RowActions = {
    canWrite,
    selected,
    toggle: (id) => setSelected((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; }),
    acknowledge: async (token, reason) => {
      try { await acknowledgeManagedItem(deviceId, token, true, reason); setReload((x) => x + 1); } catch (e) { setMessage(describeError(e)); }
    },
    undo: async (token) => {
      try { await acknowledgeManagedItem(deviceId, token, false); setReload((x) => x + 1); } catch (e) { setMessage(describeError(e)); }
    },
  };

  if (state.error) return <StatePanel variant="error" title="Managed estate" body={`The management tree could not be read: ${state.error}`} />;
  if (!state.tree) return <StatePanel variant="empty" title="Managed estate" body="Reading what this management server manages…" />;
  const t = state.tree;
  if (!t.discovered_at) {
    return <StatePanel variant="not_evaluated" title="Managed estate" body="No discovery has run against this management server yet. Run Import from manager in Administration to list what it manages." />;
  }
  const c = t.counts;
  const missing = c.not_in_nexus ?? notImported(t.domains);
  // Per-Domain Active/Standby placement across the Multi-Domain Servers; only a Check Point MDS has it, and only
  // once a policy collection has read it. Absent or never collected: one quiet line, never an invented placement.
  const haCollected = t.vendor === "check_point" && Boolean(t.domain_ha?.observed_at);
  const ha = haCollected ? splitDomainHa(t.domain_ha, t.domains) : null;
  const importSelected = async () => {
    if (!t.run_id) return;
    setMessage(null);
    try {
      const r = await importDiscoveryCandidates(t.run_id, [...selected], credential || undefined);
      const n = r.results.filter((x) => x.outcome === "new").length;
      const refused = r.results.filter((x) => x.outcome === "refused" || x.outcome === "conflicting");
      setMessage(`${n} imported${refused.length ? ` · ${refused.length} not imported (${refused.map((x) => x.reason ?? x.outcome).join(", ")})` : ""}. First collection is queued.`);
      setSelected(new Set());
      setReload((x) => x + 1);
    } catch (e) {
      setMessage(`Import failed: ${describeError(e)}`);
    }
  };
  return (
    <Card sx={CARD} aria-label="Managed estate">
      <Box sx={{ px: 2, pt: 1.5, pb: 1.25 }}>
        <Typography variant="overline" sx={{ color: m3.onSurfaceVar, letterSpacing: "0.08em" }}>Managed estate · from discovery</Typography>
        <Typography variant="h6" sx={{ fontWeight: 600, mt: -0.5 }}>{t.vendor === "palo_alto" ? "Firewalls and HA pairs" : t.vendor === "radware" ? "Sites and managed devices" : "Domains, clusters and gateways"}</Typography>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar, mt: 0.5 }}>
          {t.vendor === "radware" ? `${plural(c.domains ?? 0, "site")} · ${plural(c.gateways ?? 0, "appliance")}`
            : <>{t.vendor === "palo_alto" ? "" : `${plural(c.domains ?? 0, "domain")} · `}{plural(c.clusters ?? 0, "cluster")} · {plural(c.gateways ?? 0, "gateway")} · {plural(c.virtual_systems ?? 0, "virtual system")}</>}
          {c.management_appliances ? ` · ${plural(c.management_appliances, "management / log server")}` : ""} · {c.imported ?? 0} in {PRODUCT_NAME} ·
          discovered <Ts at={t.discovered_at} relative />
        </Typography>
        {missing > 0 && (
          <Box sx={{ mt: 1, display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
            <StatusChip tone="warn" label={`${missing} not in ${PRODUCT_NAME}`} dense />
            <Typography variant="body2">
              {missing} gateway{missing === 1 ? "" : "s"} this server manages {missing === 1 ? "is" : "are"} not enrolled in {PRODUCT_NAME}.
              {canWrite ? " Select them below to import, or mark one Not an issue with a reason." : ""}
            </Typography>
          </Box>
        )}
        {(c.acknowledged ?? 0) > 0 && (
          <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{c.acknowledged} marked not an issue (shown below with their reason).</Typography>
        )}
        {canWrite && selected.size > 0 && (
          <Box sx={{ mt: 1, display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
            <Select size="small" displayEmpty value={credential} onChange={(e) => setCredential(String(e.target.value))} sx={{ minWidth: 220, fontSize: 13 }}
              inputProps={{ "aria-label": "Credential" }}>
              <MenuItem value="">Discovery credential (default)</MenuItem>
              {credentials.map((cr) => <MenuItem key={cr.credential_reference_id} value={cr.credential_reference_id}>{cr.display_name}</MenuItem>)}
            </Select>
            <Button variant="contained" size="small" onClick={importSelected}>Import {selected.size} selected</Button>
            <Button size="small" color="inherit" onClick={() => setSelected(new Set())}>Clear</Button>
          </Box>
        )}
        {message && <Typography variant="body2" sx={{ mt: 0.75 }}>{message}</Typography>}
        <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>
          Name, HA role and last read come from each device itself, not from the management server (its connection state is not a liveness signal).
        </Typography>
        {t.vendor === "check_point" && (
          ha ? (
            <Box data-domain-ha="collected" sx={{ mt: 0.5 }}>
              <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
                Domain HA (which MDS is Active for each Domain) comes from the latest policy collection, read <Ts at={t.domain_ha!.observed_at} relative />.
              </Typography>
              {ha.unsectioned.length > 0 && (
                <Box component="ul" aria-label="Domain HA of Domains with no gateways listed here" sx={{ m: 0, mt: 0.25, pl: 0, listStyle: "none" }}>
                  {ha.unsectioned.map((e) => (
                    <Box component="li" key={e.domain} data-domain-ha-entry={e.domain} sx={{ fontSize: 12, color: m3.onSurfaceVar, lineHeight: 1.6 }}>
                      <Box component="span" sx={{ fontWeight: 600, color: m3.onSurface }}>{e.domain}</Box> · {domainHaLine(e)}
                    </Box>
                  ))}
                </Box>
              )}
            </Box>
          ) : (
            <Typography data-domain-ha="not_collected" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>
              Domain HA (which MDS is Active for each Domain) has not been collected yet; it comes with the next policy collection.
            </Typography>
          )
        )}
      </Box>
      {t.domains.map((d, i) => {
        const dc = domainCounts(d.nodes);
        const expanded = open.has(i);
        const dha = d.domain !== null ? ha?.bySection.get(d.domain) : undefined;
        return (
          <Box key={d.domain ?? `none-${i}`} data-domain={d.domain ?? ""} sx={{ borderTop: `1px solid ${m3.outlineVar}` }}>
            <Box component="button" type="button" aria-expanded={expanded}
              onClick={() => setOpen((prev) => { const n = new Set(prev); if (n.has(i)) n.delete(i); else n.add(i); return n; })}
              sx={{ width: "100%", minHeight: 44, py: dha ? 0.75 : 0, display: "flex", alignItems: "center", gap: 1, px: 2, border: "none", bgcolor: expanded ? m3.scLow : "transparent",
                font: "inherit", cursor: "pointer", color: m3.onSurface, textAlign: "left" }}>
              <Box component="span" sx={{ color: m3.onSurfaceVar, width: 12 }}>{expanded ? "▾" : "▸"}</Box>
              <Box component="span" sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 0.25 }}>
                <Box component="span" sx={{ fontWeight: 600, fontSize: 13.5 }}>{d.domain ?? (t.vendor === "palo_alto" ? "Managed firewalls" : t.vendor === "radware" ? "Managed devices" : "No domain")}</Box>
                {dha && <Box component="span" data-domain-ha-line sx={{ fontSize: 12, fontWeight: 400, color: m3.onSurfaceVar }}>{domainHaLine(dha)}</Box>}
              </Box>
              {dc.missing > 0 && <StatusChip tone="warn" label={`${dc.missing} not in ${PRODUCT_NAME}`} dense />}
              <Box component="span" sx={{ fontSize: 12, color: m3.onSurfaceVar, fontVariantNumeric: "tabular-nums" }}>
                {/* A Radware controller manages appliances, not clusters of gateways (P2-1B): one count in the right word. */}
                {t.vendor === "radware" ? plural(dc.gateways, "appliance")
                  : <>{plural(dc.clusters, "cluster")} · {plural(dc.gateways, "gateway")}{dc.vs > 0 ? ` · ${plural(dc.vs, "virtual system")}` : ""}</>}
              </Box>
            </Box>
            {expanded && (
              <Stack sx={{ pb: 0.5 }}>
                {d.nodes.map((n, j) => <NodeRow key={`${nameOf(n)}-${j}`} node={n} depth={0} onOpenDevice={onOpenDevice} onOpenCluster={onOpenCluster} actions={actions} />)}
              </Stack>
            )}
          </Box>
        );
      })}
    </Card>
  );
}

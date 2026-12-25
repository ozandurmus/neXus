import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  getTopology, getTopologyExits, getTopologyOverrides, responsesAreMasked, revokeTopologyOverride,
  type TopologyExitsResponse, type TopologyOverrideView, type TopologySnapshotView,
} from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { PLANE_ADMIN, useRoleAllows } from "../../../app-shell/actionAccess";
import { Ts } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { TopologyRebuildAction } from "./TopologyRebuildAction";
import {
  deviceRef, endLabel, groupConflicts, headerModel, resolutionWord, splitOverrides, topologyReadable,
  type ConflictGroup,
} from "./topologyPanelModel";
import {
  CREATE_HINT, NEWER_BUILD_WORDS, NOT_BUILT_WORDS, NO_CONFLICTS_WORDS, NO_OVERRIDES_WORDS, OVERRIDES_UNREADABLE,
  EXIT_ROW_CAP, EXITS_INTRO, EXITS_TITLE, EXITS_UNREADABLE, NO_EXITS_WORDS, VSX_LINK_WORDS,
  REVOKE_CONFIRM_TAIL, REVOKE_DONE, TOPOLOGY_PANEL_INTRO, TOPOLOGY_PANEL_TITLE, TOPOLOGY_UNREADABLE,
  overrideStatusSentence, revokeFailureWord,
} from "./topologyPanelWords";

type Loaded =
  | { readonly kind: "loading" }
  | { readonly kind: "unknown" }
  | { readonly kind: "ready"; readonly topology: TopologySnapshotView; readonly overrides: readonly TopologyOverrideView[] | null; readonly exits: TopologyExitsResponse | null };

/**
 * The held topology's conflicts and the operator's link overrides, at the bottom of the Trace screen. Collapsed; nothing is
 * fetched until it is opened. Read from the held topology (never a device). A Security Administrator can revoke an override
 * (one request, the held topology changes only at the next rebuild); a masked (aiview) session or a session without the Admin
 * plane sees it read-only. The role decision is the one `TopologyRebuildAction` makes (no role token is read here).
 */
export function TopologyPanel() {
  const [open, setOpen] = useState(false);
  const [loaded, setLoaded] = useState<Loaded>({ kind: "loading" });
  const started = useRef(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  const load = useCallback(async () => {
    const [topology, overrides, exits] = await Promise.allSettled([getTopology(), getTopologyOverrides(), getTopologyExits()]);
    if (!mounted.current) return;
    if (topology.status !== "fulfilled" || !topologyReadable(topology.value)) { setLoaded({ kind: "unknown" }); return; }
    const list = overrides.status === "fulfilled" && Array.isArray(overrides.value?.overrides) ? overrides.value.overrides : null;
    const exitList = exits.status === "fulfilled" && exits.value?.status === "BUILT" && Array.isArray(exits.value.exits) ? exits.value : null;
    setLoaded({ kind: "ready", topology: topology.value, overrides: list, exits: exitList });
  }, []);

  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && !started.current) { started.current = true; void load(); }
  };

  return (
    <Box component="section" aria-label={TOPOLOGY_PANEL_TITLE} data-testid="topology-panel"
      sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest, p: 2 }}>
      <Box component="button" type="button" aria-expanded={open} aria-controls="topology-panel-body" onClick={toggle} data-testid="topology-panel-toggle"
        sx={{ font: "inherit", fontWeight: 500, fontSize: 14, background: "none", border: 0, p: 0, cursor: "pointer", color: m3.primary, textAlign: "left" }}>
        {open ? "▾" : "▸"} {TOPOLOGY_PANEL_TITLE}
      </Box>
      {open ? (
        <Stack id="topology-panel-body" spacing={2} sx={{ mt: 1.5 }}>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{TOPOLOGY_PANEL_INTRO}</Typography>
          {loaded.kind === "loading" ? <Typography variant="body2" role="status">Reading the held topology…</Typography> : null}
          {loaded.kind === "unknown" ? <Typography variant="body2" role="status" data-testid="topology-unknown">{TOPOLOGY_UNREADABLE}</Typography> : null}
          {loaded.kind === "ready" ? <PanelBody topology={loaded.topology} overrides={loaded.overrides} exits={loaded.exits} reload={load} /> : null}
          <Typography variant="caption" data-testid="topology-create-hint" sx={{ color: m3.onSurfaceVar }}>{CREATE_HINT}</Typography>
        </Stack>
      ) : null}
    </Box>
  );
}

function PanelBody({ topology, overrides, exits, reload }: {
  readonly topology: TopologySnapshotView;
  readonly overrides: readonly TopologyOverrideView[] | null;
  readonly exits: TopologyExitsResponse | null;
  readonly reload: () => Promise<void>;
}) {
  const now = new Date();
  const header = headerModel(topology, now);
  const conflicts = topology.conflicts ?? [];
  const [revokedHint, setRevokedHint] = useState(false);
  return (
    <>
      <Stack spacing={0.5} data-testid="topology-header">
        {header.built ? (
          <>
            <Typography variant="body2">
              Held topology built <Ts at={header.builtAt} relative={false} now={now} />. Evidence age: {header.evidenceAge}.
            </Typography>
            {header.newerBuildExists ? <Typography variant="body2" role="status">{NEWER_BUILD_WORDS}</Typography> : null}
            {header.countLines.map((line) => <Typography key={line} variant="body2">{line}</Typography>)}
          </>
        ) : (
          <>
            <Typography variant="body2" role="status">{NOT_BUILT_WORDS}</Typography>
            <TopologyRebuildAction onBuilt={() => void reload()} />
          </>
        )}
      </Stack>
      {header.built ? <ExitsSection exits={exits} /> : null}
      {header.built ? <ConflictsSection groups={groupConflicts(conflicts)} total={conflicts.length} /> : null}
      <OverridesSection overrides={overrides} now={now} onRevoked={() => { setRevokedHint(true); void reload(); }} />
      {revokedHint ? (
        <Stack spacing={0.5} data-testid="topology-revoked-hint">
          <Typography variant="body2" role="status" sx={{ fontWeight: 600 }}>{REVOKE_DONE}</Typography>
          <TopologyRebuildAction onBuilt={() => { setRevokedHint(false); void reload(); }} />
        </Stack>
      ) : null}
    </>
  );
}

const TABLE_SX = { borderCollapse: "collapse", width: "100%", fontSize: 13, "& td, & th": { textAlign: "left", p: 0.75, borderBottom: `1px solid ${m3.outlineVar}`, verticalAlign: "top" } } as const;

function ExitsSection({ exits }: { readonly exits: TopologyExitsResponse | null }) {
  if (exits === null) {
    return <Typography variant="body2" role="status" data-testid="topology-exits-unknown">{EXITS_UNREADABLE}</Typography>;
  }
  const rows = exits.exits.slice(0, EXIT_ROW_CAP);
  const more = exits.exits.length - rows.length;
  return (
    <Stack spacing={1} data-testid="topology-exits">
      <Typography variant="subtitle2">{EXITS_TITLE} ({exits.exits.length} next-hop addresses)</Typography>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{EXITS_INTRO}</Typography>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        {exits.total_routes ?? "UNKNOWN"} routes leave the known network. Not in this list: {exits.unplaced_routes ?? "UNKNOWN"} routes
        with a next hop on no attached network. Exits unknown for {exits.units_without_routes ?? "UNKNOWN"} routing units with no
        route read and {exits.devices_without_inventory ?? "UNKNOWN"} devices with no inventory.
      </Typography>
      {rows.length === 0 ? <Typography variant="body2">{NO_EXITS_WORDS}</Typography> : (
        <Box component="table" sx={TABLE_SX}>
          <thead>
            <tr><th>Next-hop address</th><th>Network</th><th>Routes</th><th>Firewalls</th><th>Default route</th><th>Share of routes</th></tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={`${e.network ?? ""}|${e.address}`}>
                <td>{e.address}{e.vsx_link ? ` (${VSX_LINK_WORDS})` : ""}</td>
                <td>{e.network ?? "UNKNOWN"}</td>
                <td>{e.route_count}</td>
                <td>{e.firewall_count}</td>
                <td>{e.default_route ? "yes" : "no"}</td>
                <td>{e.share_percent}%</td>
              </tr>
            ))}
          </tbody>
        </Box>
      )}
      {more > 0 ? <Typography variant="caption">+{more} more</Typography> : null}
    </Stack>
  );
}

function ConflictsSection({ groups, total }: { readonly groups: readonly ConflictGroup[]; readonly total: number }) {
  return (
    <Stack spacing={1.5} data-testid="topology-conflicts">
      <Typography variant="subtitle2">Conflicts ({total} listed)</Typography>
      {groups.length === 0 ? <Typography variant="body2">{NO_CONFLICTS_WORDS}</Typography> : null}
      {groups.map((g) => (
        <Box key={g.kind} data-kind={g.kind} sx={{ borderLeft: `3px solid ${m3.outlineVar}`, pl: 1.5 }}>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            {g.kind}: {g.total} {g.total === 1 ? "conflict" : "conflicts"} ({g.open} open, {g.overridden} resolved by an override)
          </Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar, display: "block", mb: 0.5 }}>{g.description}</Typography>
          <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
            {g.rows.map((c) => (
              <li key={c.conflict_id} data-resolution={c.resolution === "OVERRIDDEN" ? "OVERRIDDEN" : "OPEN"}>
                <Typography variant="body2" component="span">
                  {c.network ? `${c.network} · ` : ""}{c.context ? `context ${c.context} · ` : ""}{resolutionWord(c.resolution)} · device {deviceRef(c.device_id)}
                  {c.peer_device_id ? ` · peer ${deviceRef(c.peer_device_id)}` : ""}
                </Typography>
              </li>
            ))}
          </Box>
          {g.more > 0 ? <Typography variant="caption">+{g.more} more</Typography> : null}
        </Box>
      ))}
    </Stack>
  );
}

function OverridesSection({ overrides, now, onRevoked }: {
  readonly overrides: readonly TopologyOverrideView[] | null;
  readonly now: Date;
  readonly onRevoked: () => void;
}) {
  const masked = responsesAreMasked();
  const mayRevoke = useRoleAllows(PLANE_ADMIN) && !masked;
  const [failure, setFailure] = useState<{ readonly id: string; readonly word: string } | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const inFlight = useRef(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  if (overrides === null) {
    return <Typography variant="body2" role="status" data-testid="topology-overrides-unknown">{OVERRIDES_UNREADABLE}</Typography>;
  }
  const lists = splitOverrides(overrides);

  const revoke = async (o: TopologyOverrideView) => {
    if (inFlight.current) return;
    const ok = window.confirm(`Revoke override ${o.override_id} (${o.override_action}, ${endLabel(o.a)} to ${endLabel(o.b)})? ${REVOKE_CONFIRM_TAIL}`);
    if (!ok) return;
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(o.override_id); setFailure(null);
    try {
      await revokeTopologyOverride(o.override_id);
    } catch (error) {
      inFlight.current = false;
      if (mounted.current) { setPending(null); setFailure({ id: o.override_id, word: revokeFailureWord(error) }); }
      return;
    }
    inFlight.current = false;
    if (!mounted.current) return;
    setPending(null);
    onRevoked();
  };

  return (
    <Stack spacing={1} data-testid="topology-overrides">
      <Typography variant="subtitle2">Link overrides ({lists.active.length + lists.activeMore} stored, not revoked)</Typography>
      {lists.active.length === 0 ? <Typography variant="body2">{NO_OVERRIDES_WORDS}</Typography> : null}
      {lists.active.length > 0 ? (
        <Box component="table" sx={{ borderCollapse: "collapse", width: "100%", fontSize: 13, "& td, & th": { textAlign: "left", p: 0.75, borderBottom: `1px solid ${m3.outlineVar}`, verticalAlign: "top" } }}>
          <thead>
            <tr><th>Override</th><th>Action</th><th>Link kind</th><th>End A</th><th>End B</th><th>Assumed subnet</th><th>Reason code</th><th>Status</th>{mayRevoke ? <th /> : null}</tr>
          </thead>
          <tbody>
            {lists.active.map((o) => (
              <tr key={o.override_id} data-override={o.override_id} data-status={o.override_status}>
                <td>
                  {o.override_id}
                  {!masked && o.override_note ? <Typography variant="caption" display="block" data-field="note">Note: {o.override_note}</Typography> : null}
                  {!masked && o.created_by ? <Typography variant="caption" display="block" data-field="creator">Created by {o.created_by}</Typography> : null}
                </td>
                <td>{o.override_action}</td>
                <td>{o.link_kind ?? "UNKNOWN"}</td>
                <td>{endLabel(o.a)}</td>
                <td>{endLabel(o.b)}</td>
                <td>{o.assumed_subnet ?? "none"}</td>
                <td>{o.reason_code ?? "UNKNOWN"}</td>
                <td>
                  <strong>{o.override_status}</strong>
                  <Typography variant="caption" display="block">{overrideStatusSentence(o.override_status, o.no_match_reason)}</Typography>
                </td>
                {mayRevoke ? (
                  <td>
                    <M3Button emphasis="outlined" disabled={pending === o.override_id} onClick={() => void revoke(o)}>
                      {pending === o.override_id ? "Revoking…" : `Revoke ${o.override_id}`}
                    </M3Button>
                    {failure?.id === o.override_id ? <Typography variant="caption" role="alert" display="block" sx={{ color: m3.error }}>{failure.word}</Typography> : null}
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </Box>
      ) : null}
      {lists.activeMore > 0 ? <Typography variant="caption">+{lists.activeMore} more</Typography> : null}
      {lists.revoked.length + lists.revokedMore > 0 ? (
        <Box component="details" data-testid="topology-revoked">
          <Box component="summary" sx={{ cursor: "pointer", fontSize: 13 }}>Revoked overrides ({lists.revoked.length + lists.revokedMore})</Box>
          <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
            {lists.revoked.map((o) => (
              <li key={o.override_id} data-override={o.override_id}>
                <Typography variant="body2" component="span">
                  {o.override_id} · {o.override_action} · {endLabel(o.a)} to {endLabel(o.b)} · revoked <Ts at={o.revoked_at} now={now} />
                </Typography>
              </li>
            ))}
          </Box>
          {lists.revokedMore > 0 ? <Typography variant="caption">+{lists.revokedMore} more</Typography> : null}
        </Box>
      ) : null}
    </Stack>
  );
}

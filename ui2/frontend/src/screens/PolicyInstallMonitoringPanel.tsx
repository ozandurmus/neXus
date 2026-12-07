import { Fragment, useEffect, useMemo, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Drawer from "@mui/material/Drawer";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getPolicyInstallStatus,
  type PolicyInstallHaParity,
  type PolicyInstallState,
  type PolicyInstallStatusResponse,
  type PolicyInstallStatusRow,
} from "../auth/adminApi";
import { RestrictedPanel, StatePanel, isRestricted } from "../shell/States";
import { StatusPill } from "../shell/StatusPill";
import { loadFailureReason } from "../shell/loadFailure";
import Button from "@mui/material/Button";
import { Timestamp } from "../shell/Timestamp";
import { vendorLabel } from "../shell/presenters";
import { m3, MONO } from "../theme/m3Theme";
import { RADIUS, TYPE, type StateRole } from "../theme/tokens";

export const POLICY_INSTALL_CONTRACT_PATH =
  "docs/design/OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md";

export const POLICY_INSTALL_STATES: readonly PolicyInstallState[] = [
  "INSTALLED",
  "OUT_OF_DATE",
  "NOT_INSTALLED",
  "SAVED",
  "UNSAVED",
  "NOT_APPLICABLE",
  "UNKNOWN",
] as const;

export const POLICY_INSTALL_VENDORS: readonly [string, string][] = [
  ["", "All vendors"],
  ["check_point", "Check Point"],
  ["palo_alto", "Palo Alto"],
  ["cisco_asa", "Cisco ASA"],
  ["fortinet", "FortiGate"],
] as const;

export function stateTone(state: PolicyInstallState): StateRole {
  switch (state) {
    case "INSTALLED":
    case "SAVED":
      return "ok";
    case "OUT_OF_DATE":
    case "UNSAVED":
      return "warn";
    case "NOT_INSTALLED":
      return "bad";
    case "NOT_APPLICABLE":
      return "neutral";
    case "UNKNOWN":
    default:
      return "unknown";
  }
}

export function parityLabel(parity: PolicyInstallHaParity | null): string | null {
  if (!parity) return null;
  switch (parity) {
    case "EQUAL":
      return "checksums equal";
    case "DIFFER":
      return "checksums differ";
    case "UNKNOWN":
    default:
      return "checksums unknown";
  }
}

export function parityTone(parity: PolicyInstallHaParity | null): StateRole {
  switch (parity) {
    case "EQUAL":
      return "ok";
    case "DIFFER":
      return "warn";
    case "UNKNOWN":
    default:
      return "unknown";
  }
}


/** Banner copy shown to operators; the contract path stays in the repository, not in the screen. */
export const POLICY_INSTALL_BANNER =
  "Read-only monitoring · Policy verification and scheduled install are planned for the next phase.";

/** Carries the `aiview` / `standard` view parameters of the current address onto an in-app link. */
function withViewParams(href: string): string {
  let extra = "";
  try {
    const here = new URLSearchParams(window.location.search);
    const out = new URL(href, "http://x.invalid");
    if (here.get("aiview") && !out.searchParams.has("aiview")) out.searchParams.set("aiview", here.get("aiview")!);
    if (here.get("standard") && !out.searchParams.has("standard")) out.searchParams.set("standard", here.get("standard")!);
    extra = out.search;
  } catch {
    extra = href;
  }
  return extra || href;
}

/** Deep links of one row: policy, changes and devices views for its target. `standard=1` keeps them out of the Estate shell. */
export function policyInstallRowLinks(row: PolicyInstallStatusRow): { label: string; href: string }[] {
  const links: { label: string; href: string }[] = [];
  const dev = row.device_id ? encodeURIComponent(row.device_id) : null;
  if (dev) {
    links.push({ label: "Policy", href: withViewParams(`?screen=policy&device_id=${dev}&standard=1`) });
    links.push({ label: "Changes", href: withViewParams(`?screen=changes&device_id=${dev}&standard=1`) });
    links.push({ label: "Devices", href: withViewParams(`?screen=inventory&device_id=${dev}&standard=1`) });
  }
  return links;
}

interface RowGroup {
  readonly key: string;
  readonly container: string;
  readonly rows: PolicyInstallStatusRow[];
}

/** Groups rows by shared management container. Every row keeps its own stored state; nothing is derived. */
export function groupByContainer(rows: readonly PolicyInstallStatusRow[]): RowGroup[] {
  const map = new Map<string, RowGroup>();
  for (const r of rows) {
    const key = `${r.vendor}|${r.container_id}`;
    let g = map.get(key);
    if (!g) {
      g = { key, container: r.container_name || r.container_id || "UNKNOWN", rows: [] };
      map.set(key, g);
    }
    g.rows.push(r);
  }
  return [...map.values()];
}

function DetailItem({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <Box sx={{ mb: 1.5 }}>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{label}</Typography>
      <Box sx={{ ...TYPE.body, color: m3.onSurface, overflowWrap: "anywhere" }}>{children}</Box>
    </Box>
  );
}

function RowDetailDrawer({ row, onClose }: { row: PolicyInstallStatusRow | null; onClose: () => void }) {
  const links = row ? policyInstallRowLinks(row) : [];
  const haText = row ? parityLabel(row.ha_parity) : null;
  return (
    <Drawer anchor="right" open={row !== null} onClose={onClose} PaperProps={{ sx: { width: { xs: "100%", sm: 440 }, p: 2.5 } }}>
      {row ? (
        <Box data-testid="policy-install-row-drawer" role="dialog" aria-label="Policy installation row detail">
          <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
            <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Row detail</Typography>
            <Box component="button" type="button" onClick={onClose} aria-label="Close detail"
              sx={{ border: 0, background: "none", cursor: "pointer", color: m3.primary, ...TYPE.body }}>
              Close
            </Box>
          </Stack>
          <DetailItem label="Target">
            <Box sx={{ ...TYPE.mono, fontWeight: 600 }}>{row.hostname}{row.context ? ` (VS ${row.context})` : ""}</Box>
          </DetailItem>
          <DetailItem label="Vendor">{vendorLabel(row.vendor)}</DetailItem>
          <DetailItem label="Container / package">
            {row.package_name || "UNKNOWN"}
            {row.container_name ? <Box sx={{ color: m3.onSurfaceVar }}>{row.container_name}</Box> : null}
          </DetailItem>
          <DetailItem label="State">
            <Stack direction="row" spacing={0.75} useFlexGap flexWrap="wrap">
              <StatusPill tone={stateTone(row.state)} word={row.state} dense />
              {haText ? <StatusPill tone={parityTone(row.ha_parity)} word={haText} dense /> : null}
            </Stack>
          </DetailItem>
          <DetailItem label="Installed policy name">
            <Box sx={{ ...TYPE.mono }}>{row.policy_name ?? "UNKNOWN"}</Box>
          </DetailItem>
          <DetailItem label="Reason (full text)">
            <Box data-testid="policy-install-drawer-reason">{row.reason}</Box>
          </DetailItem>
          <DetailItem label="Evidence note">
            Stored state <strong>{row.state}</strong> is shown exactly as recorded from stored evidence; this screen never recomputes it.
          </DetailItem>
          <DetailItem label="Installed at">{row.installed_at ? <Timestamp at={row.installed_at} /> : "UNKNOWN"}</DetailItem>
          <DetailItem label="Last change at">{row.last_change_at ? <Timestamp at={row.last_change_at} /> : "UNKNOWN"}</DetailItem>
          <DetailItem label="Open in">
            {links.length === 0 ? (
              "No device reference on this row."
            ) : (
              <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
                {links.map((l) => (
                  <StatusPill key={l.label} tone="brand" word={l.label} dense href={l.href} />
                ))}
              </Stack>
            )}
          </DetailItem>
        </Box>
      ) : null}
    </Drawer>
  );
}

export function PolicyInstallMonitoringPanel() {
  const [vendor, setVendor] = useState<string>("");
  const [stateFilter, setStateFilter] = useState<string>("");
  const [q, setQ] = useState<string>("");
  const [data, setData] = useState<PolicyInstallStatusResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<unknown>(null);
  const [selected, setSelected] = useState<PolicyInstallStatusRow | null>(null);
  const [attempt, setAttempt] = useState<number>(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    getPolicyInstallStatus({ vendor, state: stateFilter, q, page: 0 })
      .then((res) => {
        if (!cancelled) {
          setData(res);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err);
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [vendor, stateFilter, q, attempt]);

  const rows: readonly PolicyInstallStatusRow[] = data?.rows ?? [];
  const groups = useMemo(() => groupByContainer(rows), [rows]);

  if (error && isRestricted(error)) {
    return <RestrictedPanel area="Policy installation" />;
  }

  // Counts are computed by the service over all vendor/search-filtered rows before the state
  // filter is applied, so they stay valid while a state filter is active. When they are not
  // known (no data yet, failed fetch, missing key) show UNKNOWN, never a false 0 or a dash.
  const counts: Partial<Record<PolicyInstallState, number>> | null = data && !error ? data.counts : null;
  const chipCount = (st: PolicyInstallState): string => {
    const n = counts?.[st];
    return typeof n === "number" ? String(n) : "UNKNOWN";
  };

  return (
    <Stack spacing={2} data-testid="policy-install-monitoring-panel">
      <Card
        sx={{
          p: 2,
          bgcolor: m3.scLowest,
          boxShadow: "none",
          border: `1px solid ${m3.outlineVar}`,
          borderRadius: `${RADIUS.card}px`,
        }}
      >
        <Stack spacing={1.5}>
          <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={1}>
            <Box>
              <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>
                Policy installation monitoring (Phase 1 — read-only)
              </Typography>
              <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
                Unified read-only status across Check Point, Palo Alto Panorama, Cisco ASA, and FortiGate from stored evidence.
              </Typography>
            </Box>
          </Stack>

          <Box
            data-testid="policy-install-not-built-note"
            sx={{
              p: 1.5,
              borderRadius: `${RADIUS.pill}px`,
              bgcolor: m3.scLow,
              border: `1px solid ${m3.outlineVar}`,
            }}
          >
            <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>
              {POLICY_INSTALL_BANNER}
            </Typography>
          </Box>

          {error ? null : (
          <Stack
            direction="row"
            spacing={1}
            useFlexGap
            flexWrap="wrap"
            alignItems="center"
            data-testid="policy-install-counts"
          >
            {POLICY_INSTALL_STATES.map((st) => (
              <Box
                key={st}
                component="button"
                type="button"
                data-state-count={st}
                aria-pressed={stateFilter === st}
                aria-label={`Filter by ${st}: ${chipCount(st)}`}
                onClick={() => setStateFilter(stateFilter === st ? "" : st)}
                sx={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 0.75,
                  px: 1,
                  py: 0.5,
                  cursor: "pointer",
                  borderRadius: `${RADIUS.pill}px`,
                  bgcolor: stateFilter === st ? m3.scHigh : m3.scLow,
                  border: `${stateFilter === st ? 2 : 1}px solid ${stateFilter === st ? m3.primary : m3.outlineVar}`,
                }}
              >
                <StatusPill tone={stateTone(st)} word={st} dense />
                <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface }} data-state-count-value={st}>
                  {chipCount(st)}
                </Typography>
              </Box>
            ))}
          </Stack>
          )}

          {error ? null : (
          <Stack direction="row" spacing={1.5} useFlexGap flexWrap="wrap" alignItems="center">
            <TextField
              select
              size="small"
              label="Vendor"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              inputProps={{ "aria-label": "Vendor filter" }}
              sx={{ minWidth: 160 }}
            >
              {POLICY_INSTALL_VENDORS.map(([val, label]) => (
                <MenuItem key={val || "all"} value={val}>
                  {label}
                </MenuItem>
              ))}
            </TextField>

            <TextField
              select
              size="small"
              label="State"
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value)}
              SelectProps={{ displayEmpty: true }}
              InputLabelProps={{ shrink: true }}
              inputProps={{ "aria-label": "State filter" }}
              sx={{ minWidth: 180 }}
            >
              <MenuItem value="">All states</MenuItem>
              {POLICY_INSTALL_STATES.map((st) => (
                <MenuItem key={st} value={st}>
                  {st}
                </MenuItem>
              ))}
            </TextField>

            <TextField
              size="small"
              label="Search"
              placeholder="Filter target, package, policy, or reason…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              inputProps={{ "aria-label": "Search policy installations" }}
              sx={{ minWidth: 260, flexGrow: 1 }}
            />
          </Stack>
          )}
        </Stack>
      </Card>

      {error ? (
        <StatePanel
          variant="error"
          title="Could not load policy installation status."
          body={loadFailureReason(error)}
          action={<Button onClick={() => setAttempt((n) => n + 1)}>Retry</Button>}
        />
      ) : loading && !data ? (
        <StatePanel variant="empty" title="Loading policy installation status…" />
      ) : rows.length === 0 ? (
        <StatePanel variant="empty" title="No policy installation rows match the current filters." />
      ) : (
        <Card
          sx={{
            p: 0,
            bgcolor: m3.scLowest,
            boxShadow: "none",
            border: `1px solid ${m3.outlineVar}`,
            borderRadius: `${RADIUS.card}px`,
          }}
        >
          <Table size="small" aria-label="Policy installation status table" sx={{ tableLayout: "fixed", width: "100%" }}>
            <colgroup>
              <col style={{ width: "13%" }} />
              <col style={{ width: "8%" }} />
              <col style={{ width: "16%" }} />
              <col style={{ width: "11%" }} />
              <col style={{ width: "11%" }} />
              <col style={{ width: "11%" }} />
              <col style={{ width: "11%" }} />
              <col style={{ width: "19%" }} />
            </colgroup>
            <TableHead>
              <TableRow>
                <TableCell>Target</TableCell>
                <TableCell>Vendor</TableCell>
                <TableCell>Container / package</TableCell>
                <TableCell>State</TableCell>
                <TableCell>Installed policy name</TableCell>
                <TableCell>Installed at</TableCell>
                <TableCell>Last change at</TableCell>
                <TableCell>Reason</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {groups.map((g) => (
                <Fragment key={g.key}>
                  <TableRow data-group-key={g.key} sx={{ bgcolor: m3.scLow }}>
                    <TableCell colSpan={8}>
                      <Stack direction="row" spacing={1} alignItems="center" useFlexGap flexWrap="wrap">
                        <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }}>{g.container}</Typography>
                        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
                          {g.rows.length} {g.rows.length === 1 ? "target" : "targets"} ·{" "}
                          {POLICY_INSTALL_STATES.filter((st) => g.rows.some((r) => r.state === st))
                            .map((st) => `${g.rows.filter((r) => r.state === st).length} ${st}`)
                            .join(" · ")}
                        </Typography>
                      </Stack>
                    </TableCell>
                  </TableRow>
                  {g.rows.map((row) => {
                    const haText = parityLabel(row.ha_parity);
                    const open = () => setSelected(row);
                    return (
                      <TableRow
                        key={row.row_id}
                        data-row-id={row.row_id}
                        hover
                        tabIndex={0}
                        aria-label={`Details for ${row.hostname}`}
                        onClick={open}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            open();
                          }
                        }}
                        sx={{ cursor: "pointer", "& td": { verticalAlign: "top", overflowWrap: "anywhere" } }}
                      >
                        <TableCell sx={{ ...TYPE.mono, fontWeight: 600, pl: 3 }}>
                          {row.hostname}
                          {row.context ? ` (VS ${row.context})` : ""}
                        </TableCell>
                        <TableCell>{vendorLabel(row.vendor)}</TableCell>
                        <TableCell>
                          <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }}>
                            {row.package_name || "UNKNOWN"}
                          </Typography>
                          {row.container_name ? (
                            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{row.container_name}</Typography>
                          ) : null}
                        </TableCell>
                        <TableCell title={row.reason}>
                          <Stack direction="row" spacing={0.75} alignItems="center" flexWrap="wrap" useFlexGap>
                            <StatusPill tone={stateTone(row.state)} word={row.state} title={row.reason} dense />
                            {haText ? (
                              <StatusPill tone={parityTone(row.ha_parity)} word={haText} title={row.reason} dense />
                            ) : null}
                          </Stack>
                        </TableCell>
                        <TableCell sx={{ ...TYPE.mono }}>{row.policy_name ?? "UNKNOWN"}</TableCell>
                        <TableCell>{row.installed_at ? <Timestamp at={row.installed_at} stacked /> : "UNKNOWN"}</TableCell>
                        <TableCell>{row.last_change_at ? <Timestamp at={row.last_change_at} stacked /> : "UNKNOWN"}</TableCell>
                        <TableCell title={row.reason}>
                          <Typography
                            title={row.reason}
                            sx={{
                              ...TYPE.body,
                              color: m3.onSurfaceVar,
                              display: "-webkit-box",
                              WebkitLineClamp: 2,
                              WebkitBoxOrient: "vertical",
                              overflow: "hidden",
                            }}
                          >
                            {row.reason}
                          </Typography>
                          <Typography sx={{ ...TYPE.label, color: m3.primary }}>Details ›</Typography>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
      <RowDetailDrawer row={selected} onClose={() => setSelected(null)} />
    </Stack>
  );
}

import { Fragment, useEffect, useState } from "react";
import Box from "@mui/material/Box";

import type { LogFinding } from "../../auth/adminApi";
import { PLANE_OPERATIONS, useRoleAllows } from "../../app-shell/actionAccess";
import { SeverityPill } from "../../ui-kit/severity";
import { MONO, m3 } from "../../theme/m3Theme";
import { sourceLabel } from "./DeviceLogsPanel";
import { LogFindingAcknowledgeAllDialog } from "./LogFindingAcknowledgeAllDialog";
import { LogFindingDetail } from "./LogFindingDetail";
import { findingTimes, severityRuleWord } from "./logFindingsModel";
import { acknowledgeable, type FindingRowModel, type Incident } from "./logFindingsRows";

/**
 * The findings table (PO 2026-12-23): one fixed-height row per distinct finding, worst and newest first. A row opens to its
 * occurrences, one of them shown in full. Every cell is clipped to the row's height, with the full text on hover and in the
 * opened row, so a closed list of any length stays short.
 */

/** Three lines of 14 px: a cell never makes a row taller than 48 px. */
const CELL_PX = 42;
const COLUMNS: readonly { readonly header: string; readonly width?: number }[] = [
  { header: "Severity", width: 96 },
  { header: "What happened" },
  { header: "Source", width: 76 },
  { header: "How often", width: 86 },
  { header: "Last seen", width: 84 },
  { header: "State", width: 122 },
];

const cellSx = { px: 0.75, py: "2px", borderBottom: `1px solid ${m3.outlineVar}`, verticalAlign: "middle", textAlign: "left" } as const;
const boxSx = { maxHeight: CELL_PX, overflow: "hidden", fontSize: 12.5, lineHeight: "14px", minWidth: 0 } as const;
const oneLine = { display: "block", overflow: "hidden", whiteSpace: "nowrap", textOverflow: "ellipsis" } as const;
const clamp = (lines: number) => ({ display: "-webkit-box", WebkitLineClamp: lines, WebkitBoxOrient: "vertical", overflow: "hidden" }) as const;
const linkSx = {
  all: "unset", cursor: "pointer", color: m3.primary, fontSize: 12, lineHeight: "14px", whiteSpace: "nowrap",
  "&:hover": { textDecoration: "underline" }, "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 1 },
} as const;
const tagSx = { ...linkSx, border: `1px solid ${m3.outline}`, borderRadius: "6px", px: "4px", lineHeight: "12px", mr: 0.5, flexShrink: 0 } as const;

function Cell({ children, title }: { readonly children: React.ReactNode; readonly title?: string }) {
  return (
    <Box component="td" sx={cellSx} title={title}>
      <Box data-cell sx={boxSx}>{children}</Box>
    </Box>
  );
}

export interface LogFindingsTableProps {
  readonly rows: readonly FindingRowModel[];
  readonly incidents: readonly Incident[];
  readonly onFilterIncident: (group: string) => void;
  /** A finding another part of the page asked to see (a timeline bar, a scenario card); `nonce` changes on every request. */
  readonly focus: { readonly findingId: string; readonly nonce: number } | null;
  readonly onChanged: () => void;
  readonly clusterMember: boolean;
  readonly mayWrite: boolean;
  /** True when the list was cut by the server: "all N" then means all listed. */
  readonly truncated: boolean;
}

export function LogFindingsTable({ rows, incidents, onFilterIncident, focus, onChanged, clusterMember, mayWrite, truncated }: LogFindingsTableProps) {
  const [openRows, setOpenRows] = useState<ReadonlySet<string>>(new Set());
  const [picked, setPicked] = useState<ReadonlyMap<string, string>>(new Map());
  const [ackAll, setAckAll] = useState<{ readonly what: string; readonly findings: readonly LogFinding[] } | null>(null);
  const [scrollTo, setScrollTo] = useState<string | null>(null);
  const mayAcknowledge = useRoleAllows(PLANE_OPERATIONS);
  const incidentOf = new Map(incidents.flatMap((i) => i.members.map((f) => [f.finding_id, i] as const)));

  useEffect(() => {
    if (!focus) return;
    const row = rows.find((r) => r.occurrences.some((f) => f.finding_id === focus.findingId));
    if (!row) return;
    setOpenRows((open) => new Set([...open, row.key]));
    setPicked((map) => new Map(map).set(row.key, focus.findingId));
    setScrollTo(focus.findingId);
    // Only a new request opens a row: a re-read of the same list must not reopen one the operator closed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus]);

  useEffect(() => {
    if (scrollTo === null) return;
    const target = document.getElementById(`log-finding-${scrollTo}`);
    if (target) {
      target.scrollIntoView?.({ behavior: "smooth", block: "center" });
      setScrollTo(null);
    }
  });

  const toggle = (key: string) => setOpenRows((open) => {
    const next = new Set(open);
    if (!next.delete(key)) next.add(key);
    return next;
  });

  return (
    <Box sx={{ width: "100%" }}>
      <Box component="table" data-testid="log-findings-table" aria-label="Log findings, one row per distinct finding"
        sx={{ width: "100%", tableLayout: "fixed", borderCollapse: "collapse" }}>
        <colgroup>
          {COLUMNS.map((c) => <col key={c.header} style={c.width ? { width: c.width } : undefined} />)}
        </colgroup>
        <thead>
          <tr>
            {COLUMNS.map((c) => (
              <Box component="th" scope="col" key={c.header} sx={{ ...cellSx, fontSize: 11.5, fontWeight: 600, lineHeight: "16px", color: m3.onSurfaceVar }}>
                {c.header}
              </Box>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const open = openRows.has(row.key);
            const count = row.occurrences.length;
            const pickedId = picked.get(row.key);
            const current = row.occurrences.find((f) => f.finding_id === pickedId) ?? row.occurrences[0];
            const rowIncidents = [...new Set(row.occurrences.map((f) => incidentOf.get(f.finding_id)).filter((i): i is Incident => i !== undefined))];
            const pending = row.occurrences.filter(acknowledgeable);
            const expected = row.occurrences.every((f) => f.labels.includes("EXPECTED_WINDOW"));
            const often = `${count} ${count === 1 ? "time" : "times"}`;
            const lines = `${row.lines} ${row.lines === 1 ? "line" : "lines"}`;
            return (
              <Fragment key={row.key}>
                <Box component="tr" data-testid="log-finding-row" data-severity={row.severity} data-open={open ? "true" : "false"}
                  data-occurrences={count} onClick={() => toggle(row.key)} sx={{ cursor: "pointer", "&:hover": { bgcolor: m3.scLow } }}>
                  <Cell title={severityRuleWord(row.occurrences[0].severity_rule)}>
                    <SeverityPill severity={row.severity} dense />
                  </Cell>
                  <Cell title={`${row.what}\n${row.raw}`}>
                    <Box component="button" type="button" data-testid="log-finding-what" aria-expanded={open}
                      onClick={(e: React.MouseEvent) => { e.stopPropagation(); toggle(row.key); }}
                      sx={{ all: "unset", cursor: "pointer", fontWeight: 600, "&:focus-visible": { outline: `2px solid ${m3.primary}` }, ...clamp(2) }}>
                      {`${open ? "▾" : "▸"} ${row.what}`}
                    </Box>
                    <Box sx={{ display: "flex", alignItems: "center", minWidth: 0 }}>
                      {rowIncidents.length === 1 && (
                        <Box component="button" type="button" data-testid="log-incident-tag" sx={tagSx} title="Show only the findings of this incident"
                          onClick={(e: React.MouseEvent) => { e.stopPropagation(); onFilterIncident(rowIncidents[0].group); }}>
                          {`Incident ${rowIncidents[0].number}`}
                        </Box>
                      )}
                      {rowIncidents.length > 1 && (
                        <Box component="button" type="button" data-testid="log-incident-tag" sx={tagSx} title="Open the row to choose one incident"
                          onClick={(e: React.MouseEvent) => { e.stopPropagation(); toggle(row.key); }}>
                          {`${rowIncidents.length} incidents`}
                        </Box>
                      )}
                      <Box component="span" data-testid="log-finding-raw" sx={{ ...oneLine, fontFamily: MONO, fontSize: 11, color: m3.onSurfaceVar, minWidth: 0 }}>
                        {expected ? `expected window · ${row.raw}` : row.raw}
                      </Box>
                    </Box>
                  </Cell>
                  <Cell title={row.sourceKey}><Box component="span" sx={clamp(2)}>{sourceLabel(row.sourceKey)}</Box></Cell>
                  <Cell>
                    <Box component="span" sx={oneLine}>{often}</Box>
                    <Box component="span" sx={{ ...oneLine, color: m3.onSurfaceVar }}>{lines}</Box>
                  </Cell>
                  <Cell title={row.lastSeen ? `${row.lastSeen} (device-local)` : "time UNKNOWN"}>
                    <Box component="span" data-testid="log-finding-last-seen" sx={{ ...oneLine, fontFamily: MONO, fontSize: 11.5 }}>
                      {row.lastSeen ? row.lastSeen.slice(0, 10) : "UNKNOWN"}
                    </Box>
                    {row.lastSeen && <Box component="span" sx={{ ...oneLine, fontFamily: MONO, fontSize: 11.5 }}>{row.lastSeen.slice(11)}</Box>}
                  </Cell>
                  <Cell title={row.state}>
                    <Box component="span" data-testid="log-finding-state" sx={clamp(2)}>{row.state}</Box>
                    {mayAcknowledge && pending.length > 1 && (
                      <Box component="button" type="button" data-testid="log-finding-ack-all" sx={linkSx}
                        title={truncated ? "All listed open occurrences; the list was cut short" : "All open occurrences of this row"}
                        onClick={(e: React.MouseEvent) => { e.stopPropagation(); setAckAll({ what: row.what, findings: pending }); }}>
                        {`Acknowledge all ${pending.length}`}
                      </Box>
                    )}
                  </Cell>
                </Box>
                {open && (
                  <tr data-testid="log-finding-opened">
                    <Box component="td" colSpan={COLUMNS.length} sx={{ px: 1, py: 1, borderBottom: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest }}>
                      <Box sx={{ fontSize: 13, fontWeight: 600 }}>{row.what}</Box>
                      <Box sx={{ fontFamily: MONO, fontSize: 12, color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>{row.raw}</Box>
                      <Box component="ul" aria-label="Occurrences" sx={{ listStyle: "none", m: 0, mt: 0.75, p: 0, maxHeight: 176, overflowY: "auto" }}>
                        {row.occurrences.map((f) => {
                          const incident = incidentOf.get(f.finding_id);
                          const selected = f.finding_id === current.finding_id;
                          return (
                            <Box component="li" key={f.finding_id} data-testid="log-finding-occurrence" data-finding={f.finding_id}
                              sx={{ display: "flex", alignItems: "center", gap: 1, py: "3px", flexWrap: "wrap" }}>
                              <Box component="button" type="button" aria-pressed={selected}
                                onClick={() => setPicked((map) => new Map(map).set(row.key, f.finding_id))}
                                sx={{ all: "unset", cursor: "pointer", fontSize: 12.5, fontFamily: MONO, px: "6px", borderRadius: "6px",
                                  border: `1px solid ${selected ? m3.primary : "transparent"}`, "&:focus-visible": { outline: `2px solid ${m3.primary}` } }}>
                                {`${findingTimes(f)} · ${f.counts.lines} ${f.counts.lines === 1 ? "line" : "lines"} · ${f.review_state.toLowerCase()}`}
                              </Box>
                              {incident && (
                                <Box component="button" type="button" data-testid="log-incident-tag" sx={tagSx} title="Show only the findings of this incident"
                                  onClick={() => onFilterIncident(incident.group)}>
                                  {`Incident ${incident.number}`}
                                </Box>
                              )}
                            </Box>
                          );
                        })}
                      </Box>
                      <LogFindingDetail key={current.finding_id} finding={current} onChanged={onChanged} clusterMember={clusterMember} mayWrite={mayWrite} />
                    </Box>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </Box>
      {ackAll && (
        <LogFindingAcknowledgeAllDialog what={ackAll.what} findings={ackAll.findings}
          onClose={(changed) => { setAckAll(null); if (changed) onChanged(); }} />
      )}
    </Box>
  );
}

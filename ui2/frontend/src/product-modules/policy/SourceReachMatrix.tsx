import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Box, Button, ButtonBase, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, Stack, Table,
  TableBody, TableCell, TableHead, TableRow, TextField, ToggleButton, ToggleButtonGroup, Typography,
} from "@mui/material";

import type {
  SourceReachAnswer, SourceReachCell, SourceReachResult, SourceReachRow, SourceReachRule,
} from "../../auth/adminApi";
import { navigateTo } from "../../app-shell/urlParams";
import { m3 } from "../../theme/m3Theme";
import { RADIUS, UNKNOWN_HATCH } from "../../theme/tokens";
import {
  DEFAULT_FILTER, STATE_WORD, VALUE_WORD, isOnPath, isUndecided, slot, visibleColumns, visibleRows,
  type MatrixColumn, type MatrixFilter,
} from "./sourceReachModel";

/** Rows drawn at first and added by "Show more": a wide matrix of many rows stays usable. */
export const ROW_STEP = 200;

const TONE: Readonly<Record<SourceReachResult, { bg: string; fg: string; hatch?: boolean }>> = {
  PASSES: { bg: m3.successContainer, fg: m3.onSuccessContainer },
  PARTLY: { bg: m3.warningContainer, fg: m3.onWarningContainer },
  BLOCKED: { bg: m3.errorContainer, fg: m3.onErrorContainer },
  UNKNOWN: { bg: m3.scHigh, fg: m3.onSurface, hatch: true },
  NO_OTHER_FIREWALL: { bg: m3.successContainer, fg: m3.onSuccessContainer },
  NOT_THROUGH_ENTRY: { bg: m3.scHigh, fg: m3.onSurface, hatch: true },
  TO_BE_CHECKED: { bg: m3.warningContainer, fg: m3.onWarningContainer, hatch: true },
};

const chipSx = (value: SourceReachResult) => ({
  display: "inline-block", px: 1, py: 0.25, borderRadius: `${RADIUS.card}px`, fontSize: 13, fontWeight: 600, whiteSpace: "nowrap",
  bgcolor: TONE[value].bg, color: TONE[value].fg, ...(TONE[value].hatch ? { backgroundImage: UNKNOWN_HATCH } : {}),
});

function ValueChip({ value }: { readonly value: SourceReachResult }) {
  return <Box component="span" data-value={value} sx={chipSx(value)}>{VALUE_WORD[value]}</Box>;
}

const Muted = ({ children }: { readonly children: ReactNode }) =>
  <Typography variant="caption" component="span" sx={{ color: m3.onSurfaceVar }}>{children}</Typography>;

const ruleText = (rule: SourceReachRule) => `rule ${rule.ruleNumber}${rule.ruleName ? ` ${rule.ruleName}` : ""}`;
const ruleHref = (policyId: string, ruleId: string) =>
  `?screen=policy&policy_id=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}`;

function RuleLink({ policyId, rule }: { readonly policyId: string; readonly rule: SourceReachRule }) {
  const href = ruleHref(policyId, rule.ruleId);
  return <a href={href} onClick={event => { event.preventDefault(); navigateTo(href); }}>{ruleText(rule)}</a>;
}

interface Selected {
  readonly cell: SourceReachCell;
  readonly destination: string;
  readonly policy: string;
}

function PortDialog({ selected, onClose }: { readonly selected: Selected; readonly onClose: () => void }) {
  const { cell, destination, policy } = selected;
  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth aria-labelledby="source-reach-ports-title">
      <DialogTitle id="source-reach-ports-title">{destination} at {policy}: {VALUE_WORD[cell.value]}</DialogTitle>
      <DialogContent>
        {cell.layerWords ? <Typography variant="body2" sx={{ mb: 1 }}>{cell.layerWords}</Typography> : null}
        {cell.ports.length === 0 ? (
          <Typography variant="body2">Unknown for every port: {cell.reasons.join(", ") || "no reason was recorded"}.</Typography>
        ) : (
          <Box sx={{ overflowX: "auto" }}>
            <Table size="small" aria-label="Ports and deciding rules">
              <TableHead>
                <TableRow>
                  {["Result", "Ports", "Addresses", "Deciding rule", "Reason"].map(name => <TableCell key={name}>{name}</TableCell>)}
                </TableRow>
              </TableHead>
              <TableBody>
                {cell.ports.map((port, index) => (
                  <TableRow key={index} data-port-verdict={port.verdict}>
                    <TableCell>
                      <Box component="span" sx={chipSx(port.verdict === "PASSES" ? "PASSES" : port.verdict === "DROPPED" ? "BLOCKED" : "UNKNOWN")}>
                        {port.verdict === "PASSES" ? "passes" : port.verdict === "DROPPED" ? "dropped" : "unknown"}
                      </Box>
                    </TableCell>
                    <TableCell>{port.ports.join(", ") || "not known"}</TableCell>
                    <TableCell>{port.addresses || "not known"}</TableCell>
                    <TableCell>{port.rule ? <RuleLink policyId={cell.policyId} rule={port.rule} /> : "no rule"}</TableCell>
                    <TableCell>{port.reason ?? ""}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}
      </DialogContent>
      <DialogActions><Button onClick={onClose}>Close</Button></DialogActions>
    </Dialog>
  );
}

function CellButton({ cell, destination, policy, open }: Selected & { readonly open: (selected: Selected) => void }) {
  return (
    <ButtonBase data-value={cell.value} focusRipple onClick={() => open({ cell, destination, policy })}
      aria-label={`${destination} at ${policy}: ${VALUE_WORD[cell.value]}. Show ports`}
      sx={{ ...chipSx(cell.value), minWidth: 76, justifyContent: "center", "&.Mui-focusVisible": { outline: `2px solid ${m3.primary}` } }}>
      {VALUE_WORD[cell.value]}
    </ButtonBase>
  );
}

function behindWords(answer: SourceReachAnswer, row: SourceReachRow): string {
  // The server's own line: which firewall and who says so, or why none is known.
  if (row.firewallNote) return row.firewallNote;
  if (row.behind === null) return "Firewall in front: not known from the inventory";
  if (row.behind === answer.groups[row.group]?.entryPolicyId) return "Behind the entry firewall";
  const column = answer.columns.find(c => c.policyId === row.behind);
  return column ? `Behind ${column.label}` : "Behind a firewall whose policy could not be read";
}

/** Where a later ordered layer is why a row is not known: what the layers of the entry policy and the way's firewalls say. */
function layerLines(answer: SourceReachAnswer, row: SourceReachRow): string[] {
  if (row.result !== "UNKNOWN") return [];
  const entry = row.entry === null ? undefined : answer.cells[row.entry];
  const lines = entry?.layerWords ? [`Entry policy: ${entry.layerWords}`] : [];
  row.others.map(index => answer.cells[index]).forEach(cell => {
    if (cell?.layerWords && isOnPath(row, cell.policyId)) {
      lines.push(`${answer.columns.find(c => c.policyId === cell.policyId)?.label ?? "Firewall on the path"}: ${cell.layerWords}`);
    }
  });
  return lines;
}

function MatrixRow({ answer, row, columns, filter, open }: {
  readonly answer: SourceReachAnswer; readonly row: SourceReachRow; readonly columns: readonly MatrixColumn[];
  readonly filter: MatrixFilter; readonly open: (selected: Selected) => void;
}) {
  const group = answer.groups[row.group];
  const entry = row.entry === null ? null : answer.cells[row.entry];
  return (
    <TableRow data-row={row.destination}>
      <TableCell component="th" scope="row" sx={{ position: "sticky", left: 0, zIndex: 1, bgcolor: m3.scLow, minWidth: 220, maxWidth: 320 }}>
        <Typography variant="body2" sx={{ fontWeight: 600, overflowWrap: "anywhere" }}>{row.destination}</Typography>
        <Muted>{[row.addresses, row.services.join(", ")].filter(Boolean).join(" · ")}</Muted>
        <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{behindWords(answer, row)}</Typography>
        {layerLines(answer, row).map(line => <Typography key={line} variant="caption" sx={{ display: "block" }}>{line}</Typography>)}
      </TableCell>
      <TableCell>{row.result === null ? <Muted>not compared: {STATE_WORD[row.state]}</Muted> : <ValueChip value={row.result} />}</TableCell>
      <TableCell>
        {entry && group
          ? <CellButton cell={entry} destination={row.destination} policy={group.entryPolicy} open={open} />
          : <Muted>not compared</Muted>}
      </TableCell>
      {columns.map(column => {
        const found = slot(answer, row, column.policyId, filter.scope);
        return (
          <TableCell key={column.policyId} data-slot={found.kind}>
            {found.kind === "cell" ? <CellButton cell={found.cell} destination={row.destination} policy={column.label} open={open} />
              : found.kind === "entry" ? <Muted>entry policy</Muted>
              : found.kind === "not-read" ? <ValueChip value="UNKNOWN" />
              : found.kind === "not-compared" ? <Muted>not compared</Muted>
              : found.kind === "not-evaluated" ? <Muted>not evaluated</Muted>
              : <><Box component="span" aria-hidden="true" sx={{ color: m3.onSurfaceVar }}>—</Box>
                  <Box component="span" sx={{ position: "absolute", width: 1, height: 1, overflow: "hidden", clip: "rect(0 0 0 0)" }}>not in front of this destination</Box></>}
          </TableCell>
        );
      })}
    </TableRow>
  );
}

export function SourceReachMatrix({ answer, waiting, evaluateAll, label = "Source reach matrix", emptyText }: {
  readonly answer: SourceReachAnswer;
  readonly label?: string;
  /** Why there is no row at all, where the usual words would not be true. */
  readonly emptyText?: string;
  /** Another computation of this answer is under way; all firewalls are asked for after it. */
  readonly waiting: boolean;
  readonly evaluateAll: () => void;
}) {
  const [filter, setFilter] = useState<MatrixFilter>(DEFAULT_FILTER);
  const [limit, setLimit] = useState(ROW_STEP);
  const [selected, setSelected] = useState<Selected | null>(null);
  const rows = useMemo(() => visibleRows(answer, filter), [answer, filter]);
  const columns = useMemo(() => visibleColumns(answer, rows, filter.scope), [answer, rows, filter.scope]);
  const hidden = filter.problemsOnly ? answer.rows.filter(row => isUndecided(row.result) && !rows.includes(row)).length : 0;
  const shown = rows.slice(0, limit);
  const change = (next: Partial<MatrixFilter>) => { setFilter(previous => ({ ...previous, ...next })); setLimit(ROW_STEP); };
  const wantsAll = filter.scope === "all" && !answer.allFirewalls;
  // Asked once per answer: a failed request is asked again only when "All firewalls" is chosen again.
  const askedFor = useRef<SourceReachAnswer | null>(null);
  useEffect(() => {
    if (!wantsAll) askedFor.current = null;
    else if (!waiting && askedFor.current !== answer) { askedFor.current = answer; evaluateAll(); }
  }, [wantsAll, waiting, answer]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <Stack gap={1.5}>
      <Stack direction="row" gap={2} alignItems="center" flexWrap="wrap" role="group" aria-label="Matrix filters">
        <ToggleButtonGroup exclusive size="small" value={filter.scope} aria-label="Firewalls shown"
          onChange={(_event, next: MatrixFilter["scope"] | null) => { if (next) change({ scope: next }); }}>
          <ToggleButton value="behind">Behind the destination</ToggleButton>
          <ToggleButton value="all">All firewalls</ToggleButton>
        </ToggleButtonGroup>
        <FormControlLabel label="Only blocked or partly" control={
          <Checkbox size="small" checked={filter.problemsOnly} onChange={event => change({ problemsOnly: event.target.checked })} />} />
        <TextField size="small" label="Search the matrix" value={filter.search} onChange={event => change({ search: event.target.value })} />
      </Stack>
      <Typography variant="body2" role="status" sx={{ color: m3.onSurfaceVar }}>
        {rows.length} of {answer.rows.length} rows shown; a row is one destination of one entry rule.
        {hidden > 0 ? ` ${hidden} undecided rows are hidden by "Only blocked or partly".` : ""}
        {answer.moreRows > 0 ? ` +${answer.moreRows} more rows are not on this screen; the export has all.` : ""}
      </Typography>
      {rows.length === 0 ? (
        <Typography variant="body2" data-testid="source-reach-no-rows">
          {answer.rows.length === 0 ? emptyText ?? "No destination: no permit rule of the entry policy names one for these sources." : "No row matches the filters."}
        </Typography>
      ) : (
        <Box data-testid="source-reach-scroll" tabIndex={0} role="region" aria-label={`${label}, scrolls sideways`}
          sx={{ overflow: "auto", maxWidth: "100%", minWidth: 0, maxHeight: 600, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Table size="small" stickyHeader aria-label={label}>
            <TableHead>
              <TableRow>
                <TableCell sx={{ position: "sticky", left: 0, zIndex: 3, bgcolor: m3.scLow }}>Destination</TableCell>
                <TableCell sx={{ bgcolor: m3.scLow }}>Result</TableCell>
                <TableCell sx={{ bgcolor: m3.scLow }}>Entry policy</TableCell>
                {columns.map(column => (
                  <TableCell key={column.policyId} sx={{ bgcolor: m3.scLow, minWidth: 140 }}>
                    {column.label}
                    {column.destinationsBehind > 0
                      ? <Typography variant="caption" sx={{ display: "block", fontWeight: 600, color: m3.primary }}>
                          holds {column.destinationsBehind} of the destinations</Typography>
                      : null}
                  </TableCell>
                ))}
              </TableRow>
            </TableHead>
            <TableBody>
              {shown.map((row, index) => {
                const previous = shown[index - 1];
                const group = answer.groups[row.group];
                return (
                  <Fragment key={`${row.group}/${row.ruleId}/${row.destination}/${index}`}>
                    {!previous || previous.group !== row.group || previous.ruleId !== row.ruleId ? (
                      <TableRow>
                        <TableCell component="th" scope="colgroup" colSpan={3 + columns.length} sx={{ bgcolor: m3.sc }}>
                          <Typography variant="body2" component="span" sx={{ position: "sticky", left: 16, fontWeight: 600 }}>
                            {group ? <><RuleLink policyId={group.entryPolicyId} rule={row} /> of {group.entryPolicy}, for {group.sources.join(", ")}</> : ruleText(row)}
                            {row.sourceProven ? "" : " (source not proven)"}
                          </Typography>
                        </TableCell>
                      </TableRow>
                    ) : null}
                    <MatrixRow answer={answer} row={row} columns={columns} filter={filter} open={setSelected} />
                  </Fragment>
                );
              })}
            </TableBody>
          </Table>
        </Box>
      )}
      {rows.length > shown.length ? (
        <Box><Button size="small" onClick={() => setLimit(limit + ROW_STEP)}>Show more rows (+{rows.length - shown.length} more)</Button></Box>
      ) : null}
      {selected ? <PortDialog selected={selected} onClose={() => setSelected(null)} /> : null}
    </Stack>
  );
}

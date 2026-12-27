import { useState } from "react";
import { Box, Button, Checkbox, Table, TableBody, TableCell, TableHead, TableRow, TableSortLabel, Typography } from "@mui/material";
import { m3 } from "../../theme/m3Theme";
import { csvText } from "./offlineCsv";

/** One row of a proposal. A null cell stays as in the rule today; the numbers may be unknown. */
export interface ShownRule {
  readonly source: readonly string[] | null; readonly destination: readonly string[] | null; readonly service: readonly string[] | null;
  readonly flowCount?: number; readonly daysSeen?: number; readonly unobservedCombinations?: string;
}
/** A list with more entries than this is shown short until asked for. */
export const LONG_CELL = 12;
/** A count with thousands separators; null when it is not one. Zero times or days means the log could not say. */
export const counted = (value: number | undefined | null) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString("en-US") : null;
const seen = (value: number | undefined) => value ? counted(value) : null;
export const combinationWords = (text: string | undefined) => text && /^\d+$/.test(text) ? text.replace(/\B(?=(\d{3})+$)/g, ",") : null;
const DASH = "-";
export const timesHeading = (countMapped: boolean) => countMapped ? "Times seen" : "Log rows";

/** The CSV of one proposal with what each rule rests on; each rule keeps its number, and the file holds every entry. */
export function seenCsv(rules: readonly ShownRule[], countMapped: boolean, unobserved: boolean, positions?: readonly number[]): string {
  const head = ["Position", "Source", "Destination", "Service", timesHeading(countMapped), "Days seen", ...(unobserved ? ["Not seen before"] : [])];
  return csvText([head, ...rules.flatMap((r, i) => positions && !positions.includes(i + 1) ? [] : [[String(i + 1),
    ...[r.source, r.destination, r.service].map(cell => cell ? cell.join(" ") : "UNCHANGED"),
    r.flowCount ? String(r.flowCount) : "", r.daysSeen ? String(r.daysSeen) : "", ...(unobserved ? [r.unobservedCombinations ?? ""] : [])]])]);
}

export function Entries({ values, label }: { readonly values: readonly string[] | null; readonly label: string }) {
  const [all, setAll] = useState(false);
  if (!values) return <>As in the rule today</>;
  if (values.length <= LONG_CELL) return <>{values.join(", ")}</>;
  return <>{(all ? values : values.slice(0, LONG_CELL)).join(", ")}{all ? " " : ", … "}
    <Button size="small" sx={{ p: 0, minWidth: 0, verticalAlign: "baseline" }} aria-expanded={all} aria-label={`${all ? "Show fewer" : `Show all ${values.length}`} ${label}`}
      onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${values.length}`}</Button></>;
}

export interface Ticks {
  /** What a tick does, as the column says it. */
  readonly word?: "Send" | "Write";
  readonly unticked: ReadonlySet<number>; readonly onTick: (position: number, on: boolean) => void; readonly onAll: () => void;
}

/**
 * The rules of one proposal. With `seenColumns` it also says what each rule rests on and can be sorted by it; a rule keeps its number and
 * its tick wherever it is shown. Without it the table is the plain one.
 */
export function RulesTable({ rules, ticks, seenColumns }: {
  readonly rules: readonly ShownRule[]; readonly ticks?: Ticks;
  readonly seenColumns?: { readonly countMapped: boolean; readonly unobserved: boolean };
}) {
  const [sort, setSort] = useState<"desc" | "asc" | null>(null);
  const rows = rules.map((rule, i) => ({ rule, position: i + 1 }));
  // An unknown count goes last in both directions.
  if (seenColumns && sort) rows.sort((a, b) => Number(!a.rule.flowCount) - Number(!b.rule.flowCount)
    || ((a.rule.flowCount ?? 0) - (b.rule.flowCount ?? 0)) * (sort === "asc" ? 1 : -1) || a.position - b.position);
  const ticked = ticks ? rules.length - [...ticks.unticked].filter(p => p <= rules.length).length : 0;
  const number = { textAlign: "right", verticalAlign: "top", whiteSpace: "nowrap" } as const;
  return <Box sx={{ overflow: "auto", maxHeight: 440, mt: 0.5 }}><Table size="small" stickyHeader aria-label="Proposed rules">
    <TableHead><TableRow>{ticks && <TableCell padding="checkbox" sx={{ whiteSpace: "nowrap" }}>
      <Checkbox size="small" checked={ticked === rules.length} indeterminate={ticked > 0 && ticked < rules.length}
        inputProps={{ "aria-label": `${ticks.word ?? "Send"} all rules` }} onChange={ticks.onAll} />{ticks.word ?? "Send"}</TableCell>}
      {["#", "Source", "Destination", "Service"].map(t => <TableCell key={t}>{t}</TableCell>)}
      {seenColumns && <>
        <TableCell align="right" sortDirection={sort ?? false} sx={{ whiteSpace: "nowrap" }}>
          <TableSortLabel active={sort !== null} direction={sort ?? "desc"} onClick={() => setSort(sort === null ? "desc" : sort === "desc" ? "asc" : null)}>
            {timesHeading(seenColumns.countMapped)}</TableSortLabel></TableCell>
        <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>Days seen</TableCell>
        {seenColumns.unobserved && <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>Not seen before</TableCell>}
      </>}</TableRow></TableHead>
    <TableBody>{rows.map(({ rule, position }) => <TableRow key={position}>
      {ticks && <TableCell padding="checkbox"><Checkbox size="small" checked={!ticks.unticked.has(position)} inputProps={{ "aria-label": `${ticks.word ?? "Send"} rule ${position}` }}
        onChange={e => ticks.onTick(position, e.target.checked)} /></TableCell>}
      <TableCell sx={{ verticalAlign: "top" }}>{position}</TableCell>
      {([["sources", rule.source], ["destinations", rule.destination], ["services", rule.service]] as const).map(([name, cell]) =>
        <TableCell key={name} sx={{ overflowWrap: "anywhere", verticalAlign: "top", ...(seenColumns ? { minWidth: 120 } : {}) }}>
          {seenColumns ? <Entries values={cell} label={`${name} of rule ${position}`} /> : cell ? cell.join(", ") : "As in the rule today"}</TableCell>)}
      {seenColumns && <>
        <TableCell sx={number}>{seen(rule.flowCount) ?? DASH}</TableCell>
        <TableCell sx={number}>{seen(rule.daysSeen) ?? DASH}
          {rule.daysSeen === 1 && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>Seen on one day</Typography>}</TableCell>
        {seenColumns.unobserved && <TableCell sx={number}>{combinationWords(rule.unobservedCombinations) ?? DASH}</TableCell>}
      </>}</TableRow>)}</TableBody>
  </Table></Box>;
}

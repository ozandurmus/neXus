import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";
import type { CpFailoverCheck } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { beforeAfterHeader, countBeforeAfter, pairBeforeAfter, type BeforeAfterRow } from "./failoverBeforeAfter";
import { splitSummary } from "./failoverRowModel";

/** More rows than this are folded behind "+N more" and a "Show all" button. */
export const BEFORE_AFTER_ROW_CAP = 60;
export const NO_PRE_VALUES = "No pre-check values recorded for this run";

/**
 * "Checks before and after" (FAILOVER_EXECUTION_CP_CONTRACT.md section 6, reused by the Palo Alto and FortiGate run views): one
 * row per check and member with the value before the switch next to the value after it. The two sides print the server's own
 * summary sentence; nothing from `derived` and no raw device text. A run with no pre-check row says so instead of an empty table.
 */
export function BeforeAfterTable({ checks, memberName, planned }: { checks: readonly CpFailoverCheck[]; memberName: (check: CpFailoverCheck) => string; planned: boolean }) {
  const [all, setAll] = useState(false);
  const hasPre = checks.some(check => check.phase === "pre");
  const rows = planned || !hasPre ? [] : pairBeforeAfter(checks, memberName);
  const shown = all ? rows : rows.slice(0, BEFORE_AFTER_ROW_CAP);
  return <Box component="section" aria-label="Checks before and after" data-run-before-after={rows.length ? "table" : "empty"}
    sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1.5, px: 1.5, py: 1 }}>
    <Typography variant="subtitle2">Checks before and after</Typography>
    {rows.length === 0
      ? <Typography variant="body2" data-before-after-empty sx={{ color: m3.onSurfaceVar }}>{NO_PRE_VALUES}</Typography>
      : <>
        <Typography variant="caption" data-before-after-counts sx={{ color: m3.onSurfaceVar, display: "block", mb: 0.5 }}>{beforeAfterHeader(countBeforeAfter(rows))}</Typography>
        <Box sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="Check, before, after, result">
            <TableHead><TableRow>{["Check", "Member", "Before", "After", "Result"].map(label => <TableCell key={label} sx={{ fontWeight: 600 }}>{label}</TableCell>)}</TableRow></TableHead>
            <TableBody>{shown.map(row => <BeforeAfterRowView key={`${row.checkNo}:${row.deviceId}`} row={row} />)}</TableBody>
          </Table>
        </Box>
        {rows.length > shown.length && <Box sx={{ mt: 0.5, display: "flex", alignItems: "center", gap: 1 }}>
          <Typography variant="caption" data-before-after-more>+{rows.length - shown.length} more</Typography>
          <Button size="small" onClick={() => setAll(true)} sx={{ textTransform: "none" }}>Show all</Button>
        </Box>}
      </>}
  </Box>;
}

function Side({ word, summary, title }: { word: string; summary: string | null; title: string }) {
  const sentence = summary === null ? "" : splitSummary(title, summary).headline;
  return <TableCell sx={{ verticalAlign: "top" }}>
    <Typography variant="body2">{word}</Typography>
    {sentence && <Typography variant="caption" component="div" sx={{ color: m3.onSurfaceVar }}>{sentence}</Typography>}
  </TableCell>;
}

function BeforeAfterRowView({ row }: { row: BeforeAfterRow }) {
  const worse = row.result === "Worse";
  return <TableRow data-before-after-row={row.checkNo} data-result={row.result} data-blocking={row.blocking ? "true" : undefined}>
    <TableCell sx={{ verticalAlign: "top" }}>{row.checkNo}. {row.title}</TableCell>
    <TableCell sx={{ verticalAlign: "top" }}>{row.member}</TableCell>
    <Side word={row.beforeWord} summary={row.beforeSummary} title={row.title} />
    <Side word={row.afterWord} summary={row.afterSummary} title={row.title} />
    <TableCell sx={{ verticalAlign: "top", fontWeight: 600, ...(worse ? { bgcolor: m3.errorContainer, color: m3.onErrorContainer } : {}) }}>
      {row.result}
      {row.note && <Typography variant="caption" component="div" sx={{ fontWeight: 400 }}>{row.note}</Typography>}
    </TableCell>
  </TableRow>;
}

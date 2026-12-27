import { Box, Button, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";

import { StatePanel } from "../../ui-kit/States";
import { plural } from "../../ui-kit/plural";
import { relativeAge } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import type { ContainerSummary } from "./PolicyScreen";
import { freshnessColor, snapshotFreshness } from "./PolicyRuleViewer";
import { useFreshnessThresholds } from "./snapshotFreshnessSetting";

/**
 * Policy > Objects and Hygiene before a container is chosen (UI review 2026-10-18, P0-4B: they were a blank pane). It says
 * what the tab needs and lists the stored containers, so the operator opens one from here. (Installation, which this once
 * also served, is a column and a section of Rules & Containers since UI review 2026-11-05, C2.)
 */
export function PolicyContainerPrompt({ tab, rows, now, open }: {
  readonly tab: "Objects" | "Hygiene" | "Insights" | "Rule improvements";
  /** Rows with their display names already resolved by the caller. */
  readonly rows: readonly ContainerSummary[];
  readonly now: Date;
  readonly open: (row: ContainerSummary) => void;
}) {
  const judged = tab === "Insights" || tab === "Rule improvements";
  const notEvaluated = tab === "Rule improvements" ? "No rule improvements for this vendor" : "Insights not evaluated";
  const title = tab === "Hygiene" ? "Select a policy container to see its hygiene findings" : tab === "Rule improvements" ? "Select a Check Point or Palo Alto policy container to see its rule improvements" : tab === "Insights" ? "Select a Check Point or Palo Alto policy container to see its insights" : "Select a policy container to see its objects";
  const thresholds = useFreshnessThresholds();
  if (rows.length === 0) {
    return <StatePanel variant="empty" title={title}
      body="No stored policy container matches yet. Collect a management source from the tree on the left; its containers are listed here." />;
  }
  return (
    <Box component="section" aria-label="Stored containers">
      <StatePanel variant="empty" title={title}
        body={tab === "Hygiene"
          ? "Open a container to check its rules for shadowed, conflicting, disabled, unused, expired or expiring, and broad rules. Where the stored evidence is insufficient the finding is UNKNOWN."
          : tab === "Rule improvements" ? "Open a Check Point or Palo Alto container to see which of its rules can be disabled or made smaller, in the order of work. Cisco ASA and FortiGate containers are listed but rule decisions are not evaluated for them."
          : tab === "Insights" ? "Open a Check Point or Palo Alto container to see what the stored policy proves about its rules and objects, each with an evidence grade. Cisco ASA and FortiGate containers are listed but Insights are not evaluated for them in this phase."
          : "Open a container to search its objects and see where each is used."} />
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar, my: 1 }}>{plural(rows.length, "stored container")}.</Typography>
      <Box sx={{ overflowX: "auto" }}>
        <Table size="small" aria-label="Containers" sx={{ "& td, & th": { px: 1, py: 0.75, overflowWrap: "anywhere" } }}>
          <TableHead><TableRow>
            {["Container", "Source", "Policies", "Access rules", "NAT rules", "Last collected", ""].map((label, index) => <TableCell key={index} scope="col">{label}</TableCell>)}
          </TableRow></TableHead>
          <TableBody>
            {rows.map(row => { const freshness = snapshotFreshness(row.collectedAt, now, thresholds); const ink = freshnessColor(freshness.state); return (
              <TableRow key={row.key} hover>
                <TableCell scope="row">{row.containerName}
                  {judged && (row.vendor === "ASA" || row.vendor === "FGT") && <Typography variant="caption" display="block" data-insights-not-evaluated sx={{ color: m3.onSurfaceVar }}>{notEvaluated}</Typography>}</TableCell>
                <TableCell>{row.sourceName}</TableCell>
                <TableCell>{row.policyIds.length}</TableCell>
                <TableCell>{row.counts ? row.counts.access.toLocaleString("en-US") : "UNKNOWN"}</TableCell>
                <TableCell>{row.counts ? row.counts.nat.toLocaleString("en-US") : "UNKNOWN"}</TableCell>
                {/* Inked by age like the container table on the Rules tab: a month-old collection is not read as current. */}
                <TableCell title={row.collectedAt} data-freshness={freshness.state} sx={{ color: ink, fontWeight: ink ? 600 : undefined }}>
                  {row.collectedAt ? relativeAge(row.collectedAt, now) : "UNKNOWN"}</TableCell>
                <TableCell align="right"><Button size="small" aria-label={`Open ${row.containerName}`} onClick={() => open(row)}>Open</Button></TableCell>
              </TableRow>
            ); })}
          </TableBody>
        </Table>
      </Box>
    </Box>
  );
}

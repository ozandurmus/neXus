import { useState } from "react";
import { Box, Button, Chip, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import { getPolicyInvestigationActorCandidates, type InvestigationRow } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { RuleDiff } from "../../ui-kit/RuleDiff";
import { relativeAge } from "../../ui-kit/time";
import { reasonWording } from "./changeProvenance";
import { ruleLabel } from "./ruleLabel";
import {
  BOUND_WORDS, MOVED_WORDS, cellLabel, cellText, contextWord, definitionLinesOfCells, diffLinesOfCells, evaluationWord, gradeWord, objectCoverageText, timeStatusWord, unchangedCells, zonedStamp,
} from "./policyChangeInvestigationModel";

const columns = ["Time", "Policy · targets", "Rule", "Change", "Actor", "Before / after", "Status"];
const BASIS_WORDS: Readonly<Record<string, string>> = { MANAGEMENT_CONFIGURED_AT_COLLECTION: "Configured in management at collection" };

/** The candidate administrators of an AMBIGUOUS row, on request; security_admin only (the server answers 403 WITHHELD_IN_AIVIEW to aiview). */
function InvestigationCandidates({ revision }: { revision: string }) {
  const [state, setState] = useState<{ names: string[] } | { error: string } | null>(null);
  const load = () => getPolicyInvestigationActorCandidates(revision)
    .then(result => setState({ names: result.candidates }))
    .catch((failure: { status?: number }) => setState({ error: failure?.status === 403 ? "Withheld in AIView" : "Could not load candidates" }));
  return <Box>
    {state === null && <Button size="small" onClick={() => void load()}>Show candidates</Button>}
    {state !== null && "error" in state && <Typography variant="caption" display="block">{state.error}</Typography>}
    {state !== null && "names" in state && <Typography variant="caption" display="block">Candidates: {state.names.join(", ") || "none"}</Typography>}
  </Box>;
}

function TimeCell({ row, now }: { row: InvestigationRow; now: Date }) {
  const vendorTime = row.timeBasis === "VENDOR_STAMP" && row.timeStatus === "OK";
  const window = row.eventWindow;
  return <Box data-time-basis={row.timeBasis ?? "UNKNOWN"} data-time-status={row.timeStatus ?? "UNKNOWN"}>
    {vendorTime
      ? <Typography variant="body2" title={row.changedAt ?? undefined}>Changed at {zonedStamp(row.changedAtLocal ?? row.changedAt)}</Typography>
      : <Typography variant="body2" title={`${window?.after ?? "UNKNOWN"} — ${window?.notAfter ?? "UNKNOWN"} (UTC)`}>
        Observed window: after {zonedStamp(window?.afterLocal ?? window?.after)} · not after {zonedStamp(window?.notAfterLocal ?? window?.notAfter)}</Typography>}
    <Typography variant="caption" display="block">{timeStatusWord(row.timeStatus)}</Typography>
    {row.vendorDate && <Typography variant="caption" display="block">Vendor date (text only, not an instant): {row.vendorDate}</Typography>}
    {row.lowerBoundBasis && <Typography variant="caption" display="block">{BOUND_WORDS[row.lowerBoundBasis] ?? row.lowerBoundBasis}</Typography>}
    {row.fallbackHorizonHours != null && <Typography variant="caption" display="block">No previous batch: rows are placed within {row.fallbackHorizonHours} h after the range end.</Typography>}
    {row.observedAfterRangeEnd && <Typography variant="caption" display="block">Observed after the range end; the change may lie inside the range.</Typography>}
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }} title={row.observedAt ?? undefined}>
      Evidence observed {relativeAge(row.observedAt, now)} ({zonedStamp(row.observedAtLocal ?? row.observedAt)})</Typography>
  </Box>;
}

function ActorCell({ row, canSeeCandidates }: { row: InvestigationRow; canSeeCandidates: boolean }) {
  const grade = gradeWord(row.grade);
  const why = reasonWording(row.actorReason);
  return <Box data-grade={row.grade ?? "UNKNOWN"}>
    <Chip size="small" variant="outlined" label={grade.label} title={grade.sentence} />
    {row.actor
      ? <Typography variant="body2" component="div" data-actor>{row.actor}</Typography>
      : <Typography variant="body2" component="div" sx={{ color: m3.onSurfaceVar }}>No actor shown</Typography>}
    {row.grade === "AUDIT_AMBIGUOUS" && <Typography variant="caption" display="block">{row.ambiguousCount ?? "Several"} administrators before the commit</Typography>}
    <Typography variant="caption" display="block">{grade.sentence}</Typography>
    {why && <Typography variant="caption" display="block" data-actor-reason={row.actorReason ?? undefined}>{why}</Typography>}
    {canSeeCandidates && row.grade === "AUDIT_AMBIGUOUS" && <InvestigationCandidates revision={row.revisionId} />}
  </Box>;
}

function CellsCell({ row }: { row: InvestigationRow }) {
  const lines = diffLinesOfCells(row.cells);
  const rest = unchangedCells(row);
  const definitions = definitionLinesOfCells(row.cells);
  const objectCoverage = objectCoverageText(row.objectCoverage);
  return <Box>
    {row.beforeState === "NOT_CAPTURED" && <Typography variant="caption" display="block">Before: not captured (initial capture)</Typography>}
    {row.afterState === "RULE_ABSENT" && <Typography variant="caption" display="block">After: rule absent</Typography>}
    {row.changeType === "added" && row.beforeState === "RULE_ABSENT" && <Typography variant="caption" display="block">Before: rule absent</Typography>}
    {lines.length > 0 ? <RuleDiff lines={lines} readable /> : <Typography variant="body2">No changed cell is recorded for this revision.</Typography>}
    {row.netOfEdits && <Typography variant="caption" display="block">Net of all edits since the previous baseline.</Typography>}
    {definitions.length > 0 && <Box component="ul" aria-label="Object definitions at change" sx={{ m: 0, mt: 0.5, pl: 2 }}>
      {definitions.map((line, index) => <li key={`${line.cell}:${line.side}:${index}`}>
        <Typography variant="caption" component="span" data-definition-status={line.status}>
          {cellLabel(line.cell)} ({line.side}) {line.name}: {line.text}</Typography>
      </li>)}
    </Box>}
    {objectCoverage && <Typography variant="caption" display="block" data-object-coverage={row.objectCoverage?.status ?? "UNKNOWN"}>{objectCoverage}</Typography>}
    {rest.length > 0 && <Box component="ul" aria-label="Unchanged cells" sx={{ m: 0, mt: 0.5, pl: 2 }}>
      {rest.map(cell => <li key={cell.cell}>
        <Typography variant="caption" component="span" data-cell-status={cell.fieldStatus}>
          {cellLabel(cell.cell)}: {cell.fieldStatus === "UNAVAILABLE" ? "UNAVAILABLE" : `${cellText(cell.after)} (unchanged)`}
          {cell.contextStatus ? ` · ${contextWord(cell.contextStatus)}` : ""}
          {cell.contextStatus === "INCONSISTENT" && ` Other replay: ${cellText(cell.afterAlt)}`}</Typography>
      </li>)}
    </Box>}
    {row.contextStatus && rest.length === 0 && <Typography variant="caption" display="block">{contextWord(row.contextStatus)}</Typography>}
  </Box>;
}

function StatusCell({ row }: { row: InvestigationRow }) {
  return <Box>
    <Typography variant="caption" display="block">{BASIS_WORDS[row.configurationStatus ?? ""] ?? `Configuration: ${evaluationWord(row.configurationStatus)}`}</Typography>
    <Typography variant="caption" display="block" data-installation={row.installationStatus ?? "UNKNOWN"}
      title="Installation is read from the P1 monitoring now, matched by package display name and install time, not by package id or rule revision.">
      Installation now: {evaluationWord(row.installationStatus)}</Typography>
    <Typography variant="caption" display="block">Installation at the change: {evaluationWord(row.installationAtChange)}</Typography>
    <Typography variant="caption" display="block">Enforcement: {evaluationWord(row.enforcementStatus)}</Typography>
  </Box>;
}

/** The rows of one run, one per rule revision. Rows are never merged: a shared rule is a badge, a split or merge hypothesis is a separate panel. */
export function PolicyInvestigationRows({ rows, now, canSeeCandidates, openRule, openPolicy }: {
  rows: readonly InvestigationRow[]; now: Date; canSeeCandidates: boolean; openRule: (policy: string, rule: string) => void; openPolicy: (policy: string) => void;
}) {
  return <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Policy change investigation rows">
    <TableHead><TableRow>{columns.map(label => <TableCell key={label}>{label}</TableCell>)}</TableRow></TableHead>
    <TableBody>{rows.map(row => <TableRow key={`${row.policyId}:${row.revisionId}`} data-revision={row.revisionId}>
      <TableCell><TimeCell row={row} now={now} /></TableCell>
      <TableCell>
        <Button size="small" onClick={() => openPolicy(row.policyId)} sx={{ textTransform: "none", p: 0, minWidth: 0 }}>{row.policyName ?? "UNKNOWN policy"}</Button>
        <Typography variant="caption" display="block">{row.sourceName ?? "UNKNOWN source"} · {row.containerName ?? "UNKNOWN container"}</Typography>
        {(row.targets ?? []).length === 0
          ? <Typography variant="caption" display="block">No target recorded</Typography>
          : (row.targets ?? []).map((t, i) => <Typography key={`${t.deviceId}:${i}`} variant="caption" display="block">
            {t.label ?? t.deviceId ?? "UNKNOWN target"}{t.enrolled === false ? " · not enrolled" : t.enrolled === true ? "" : " · enrollment UNKNOWN"}</Typography>)}
      </TableCell>
      <TableCell>
        {row.ruleId ? <Button onClick={() => openRule(row.policyId, row.ruleId as string)} sx={{ textTransform: "none", p: 0, minWidth: 0 }}>{ruleLabel(row.position, row.ruleName)}</Button>
          : <Typography variant="body2">{ruleLabel(row.position, row.ruleName)}</Typography>}
        {(row.layerName || row.sectionName) && <Typography variant="caption" display="block">{[row.layerName && `Layer ${row.layerName}`, row.sectionName && `Section ${row.sectionName}`].filter(Boolean).join(" · ")}</Typography>}
        {row.moved && MOVED_WORDS[row.moved] && <Typography variant="caption" display="block">{MOVED_WORDS[row.moved]}</Typography>}
        {row.identityFallback && <Typography variant="caption" display="block">Identity is name-based; a rename or move breaks continuity.</Typography>}
        {row.indirectDiff && <Typography variant="caption" display="block">Indirect diff: only object display names changed.</Typography>}
        {row.changeType === "removed" && <Typography variant="caption" display="block">Removed; current rule details may be unavailable.</Typography>}
      </TableCell>
      <TableCell>
        <Chip size="small" label={row.changeType} />
        {row.initialCapture && <Typography variant="caption" display="block">Initial capture</Typography>}
        {row.sharedRule?.shared && <Chip size="small" variant="outlined" sx={{ mt: 0.5 }} data-shared-rule label={`Shared rule · ${row.sharedRule.policies ?? "several"} policies`}
          title="The same rule changed in several policies of one batch. Each policy keeps its own row; the summary can count it once." />}
      </TableCell>
      <TableCell><ActorCell row={row} canSeeCandidates={canSeeCandidates} /></TableCell>
      <TableCell><CellsCell row={row} /></TableCell>
      <TableCell><StatusCell row={row} /></TableCell>
    </TableRow>)}</TableBody>
  </Table></Box>;
}

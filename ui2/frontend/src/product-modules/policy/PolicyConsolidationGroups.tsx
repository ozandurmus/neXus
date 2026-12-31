import { Box, Typography } from "@mui/material";
import type { ProposalConsolidation } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import {
  CONSOLIDATION_EMPTY_WORDS, consolidationCountsLine, consolidationReasonWord, exclusionItems, groupHeadline,
} from "./policyConsolidationModel";

const MAX_GROUPS = 25;

/**
 * Consolidation groups of one package (cleanup workflows step 4, read only): groups of k rules that can become one rule,
 * each with its exact member count, the merged cell, the carried text and the staged plan. Nothing here changes a device;
 * the server owns every sentence. A missing answer reads UNKNOWN, never "no group".
 */
export function PolicyConsolidationGroups({ consolidation }: { consolidation: ProposalConsolidation }) {
  const groups = consolidation.groups ?? [];
  const excluded = exclusionItems(consolidation);
  const empty = groups.length === 0 ? (consolidation.emptyReason && CONSOLIDATION_EMPTY_WORDS[consolidation.emptyReason]) || "UNKNOWN" : null;
  return <Box data-consolidation sx={{ mt: 1.5 }}>
    <Typography variant="subtitle2" component="h4">Rule consolidation groups</Typography>
    <Typography variant="body2" data-consolidation-counts>{consolidationCountsLine(consolidation)}</Typography>
    {empty && <Typography variant="body2" role="status" data-consolidation-empty>{empty}</Typography>}
    {consolidation.budgetStopped && <Typography role="status" color="warning.main" data-consolidation-budget>
      The analysis ran out of its work budget; the groups below are not the whole package.</Typography>}
    {excluded.length > 0 && <Box component="ul" aria-label="Rules never merged, by reason" sx={{ m: 0, pl: 2.5, fontSize: 12 }}>
      {excluded.map(e => <li key={e.word}>{e.count} {e.text}</li>)}</Box>}
    {groups.slice(0, MAX_GROUPS).map(g => <Box key={g.groupId} data-consolidation-group={g.status} sx={{ my: 1, p: 1, border: 1, borderColor: "divider" }}>
      <Typography variant="body2" sx={{ fontWeight: 700 }}>{groupHeadline(g)}</Typography>
      <Box component="ul" aria-label="Group members" sx={{ m: 0, pl: 2.5, fontSize: 12 }}>
        {g.members.map(m => <li key={m.ruleId}>rule {m.ruleNumber || "?"} {m.ruleName}</li>)}
        {g.membersNote && <li data-more-count>{g.membersNote}</li>}
      </Box>
      {g.status === "OFFERED" && <Typography variant="caption" display="block" data-consolidation-placement sx={{ color: m3.onSurfaceVar }}>
        {g.placement === "ADJACENT" ? "The members are adjacent." : `${g.crossedRules} rules between the members are proven not to change a verdict.`}
        {g.droppedMembers > 0 ? ` ${g.droppedMembers} more rules were left out because crossing them is not proven.` : ""}
        {g.narrowedMembers ? ` Narrowed rules left out: ${g.narrowedMembers} (each lies inside a wider member below it).` : ""}
        {g.competingGroups > 0 ? ` ${g.competingGroups} other groups share a rule with this one.` : ""}</Typography>}
      {g.status !== "OFFERED" && <Typography variant="caption" display="block" data-consolidation-reason sx={{ color: m3.onSurfaceVar }}>
        Not offered: {consolidationReasonWord(g.reason)}.</Typography>}
      {g.shape && <Box data-consolidation-shape sx={{ fontSize: 12, display: "grid", gap: 0.5, mt: 0.5 }}>
        <Box component="ol" aria-label="Staged plan" sx={{ m: 0, pl: 2.5 }}>{g.shape.mergeSteps.map((s, i) => <li key={i}>{s}</li>)}</Box>
        <Box aria-label="Carried text" sx={{ display: "grid", gap: 0.25 }}>
          <Box data-carried="name"><b>Name:</b> {g.shape.carriedName === "" ? "(empty)" : g.shape.carriedName}</Box>
          <Box data-carried="comment"><b>Comment:</b> {g.shape.carriedComment === "" ? "(empty)" : g.shape.carriedComment}</Box>
          <Box data-carried="description"><b>Description:</b> {g.shape.carriedDescription === "" ? "(empty)" : g.shape.carriedDescription}</Box>
          {g.shape.carriedTags.length > 0 && <Box data-carried="tags"><b>Tags:</b> {g.shape.carriedTags.join(" ")}</Box>}
        </Box>
        {g.shape.notes.map((note, i) => <Typography key={i} variant="caption" data-consolidation-note sx={{ color: m3.onSurfaceVar }}>{note}</Typography>)}
      </Box>}
    </Box>)}
    {(consolidation.groupsNote || groups.length > MAX_GROUPS) && <Typography variant="caption" data-consolidation-more>
      {consolidation.groupsNote ?? `+${groups.length - MAX_GROUPS} more`} groups</Typography>}
  </Box>;
}

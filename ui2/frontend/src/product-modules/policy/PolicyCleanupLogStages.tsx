/**
 * Stage 1 of the two log-backed cleanup runs: removing cell members the usage ledger did not see (and then the objects nothing
 * refers to), and writing a narrower rule above a broad catch-all rule. Later stages use the common gate.
 */
import { useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  approveCleanupStage, type CleanupFlow, type CleanupLogCandidate, type CleanupLogObject, type CleanupNarrowCandidate,
  type CleanupRunAnswer, type CleanupRunDetail,
} from "./policyCleanupRunApi";
import { UNOBSERVED_COMBINATIONS_WARNING } from "./policyInsightActions";

export const isLogFlow = (flow: CleanupFlow) => flow === "LOG_FINDINGS" || flow === "NARROWING";

const ROWS_SHOWN = 200;
const NOT_PROOF = "Not seen in the covered period. This is not proof that the object is unused.";

type Act = (work: () => Promise<CleanupRunAnswer>) => Promise<void>;
interface Props { readonly run: CleanupRunDetail; readonly mayApprove: boolean; readonly busy: boolean; readonly act: Act }

const toggled = (set: Set<string>, id: string, on: boolean) => { const next = new Set(set); if (on) next.add(id); else next.delete(id); return next; };
const listWords = (values: string[] | string) => (typeof values === "string" ? values : values.join(", ")) || "-";

export function LogRunStage(props: Props) {
  const { run } = props;
  if (run.logCandidates) return <MemberStage {...props} candidates={run.logCandidates} objects={run.logObjects ?? []} />;
  if (run.narrowCandidates) return <NarrowStage {...props} candidates={run.narrowCandidates} />;
  return null;
}

/** Nothing is ticked in advance: "not seen" is not proof. */
function MemberStage({ run, mayApprove, busy, act, candidates, objects }: Props & { candidates: CleanupLogCandidate[]; objects: CleanupLogObject[] }) {
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  const [deleted, setDeleted] = useState<Set<string>>(() => new Set());
  const shown = candidates.slice(0, ROWS_SHOWN);
  const total = run.candidatesTotal ?? candidates.length;
  const key = (ruleId: string, memberId: string) => `${ruleId}\u0000${memberId}`;
  const selections = shown.map((c) => ({
    ruleId: c.ruleId, option: "REMOVE_MEMBER",
    memberIds: [...new Set(c.members.filter((m) => picked.has(key(c.ruleId, m.memberId))).map((m) => m.memberId))],
  })).filter((s) => s.memberIds.length > 0);
  // Choosing an object to delete chooses every removal of its references: it cannot be deleted while a rule names it.
  const chooseObject = (object: CleanupLogObject, on: boolean) => {
    setDeleted((prev) => toggled(prev, object.objectId, on));
    if (!on) return;
    setPicked((prev) => {
      const next = new Set(prev);
      shown.forEach((c) => c.members.filter((m) => object.memberIds.includes(m.memberId)).forEach((m) => next.add(key(c.ruleId, m.memberId))));
      return next;
    });
  };
  const chooseMember = (ruleId: string, memberId: string, on: boolean) => {
    setPicked((prev) => toggled(prev, key(ruleId, memberId), on));
    if (!on) setDeleted((prev) => new Set([...prev].filter((id) => !objects.find((o) => o.objectId === id)?.memberIds.includes(memberId))));
  };
  return (
    <Box sx={{ mt: 1 }} data-cleanup-log-members>
      <Typography variant="caption" display="block">{NOT_PROOF}</Typography>
      {total === 0 && <Typography variant="body2">No unused cell member is offered by the latest stored collection.</Typography>}
      {shown.map((c) => (
        <Box key={c.ruleId} sx={{ my: 0.5 }} data-cleanup-candidate={c.number}>
          <Typography variant="body2">#{c.number} {c.ruleName || "(no name)"}</Typography>
          {c.members.map((m) => (
            <Stack key={`${m.cell}-${m.memberId}`} direction="row" gap={1} alignItems="center" flexWrap="wrap">
              <Checkbox size="small" checked={picked.has(key(c.ruleId, m.memberId))} disabled={!mayApprove}
                inputProps={{ "aria-label": `Remove ${m.memberName} from rule ${c.number}` }}
                onChange={(e) => chooseMember(c.ruleId, m.memberId, e.target.checked)} />
              <Typography variant="caption">{m.cell} · {m.memberName} · not seen on {m.notSeenCoveredDays} of {m.coveredDays} covered days</Typography>
            </Stack>
          ))}
        </Box>
      ))}
      {total > shown.length && <Typography variant="body2" data-cleanup-more>+{total - shown.length} more rules are not listed; only listed rules can be approved here.</Typography>}
      {objects.length > 0 && <Typography variant="body2">Objects that can be deleted in stage 2, once no rule names them:</Typography>}
      {objects.slice(0, ROWS_SHOWN).map((o) => (
        <Stack key={o.objectId} direction="row" gap={1} alignItems="center">
          <Checkbox size="small" checked={deleted.has(o.objectId)} disabled={!mayApprove} inputProps={{ "aria-label": `Delete object ${o.objectName}` }}
            onChange={(e) => chooseObject(o, e.target.checked)} />
          <Typography variant="caption">{o.objectName} · named by {o.ruleCount} rules</Typography>
        </Stack>
      ))}
      {objects.length > ROWS_SHOWN && <Typography variant="body2">+{objects.length - ROWS_SHOWN} more objects are not listed.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections, objectIds: [...deleted] }))}>
          Approve stage 1 ({selections.length} rules)
        </Button>
      )}
    </Box>
  );
}

function NarrowStage({ run, mayApprove, busy, act, candidates }: Props & { candidates: CleanupNarrowCandidate[] }) {
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  const shown = candidates.slice(0, ROWS_SHOWN);
  const total = run.candidatesTotal ?? candidates.length;
  const selections = shown.filter((c) => picked.has(c.ruleId)).map((c) => ({ ruleId: c.ruleId, option: "NARROW_RULE" }));
  return (
    <Box sx={{ mt: 1 }} data-cleanup-narrow>
      <Typography variant="caption" display="block">
        Stage 1 writes a narrower rule directly above the broad rule. The broad rule stays enabled and logging; any hit or logged flow on it holds the run.
      </Typography>
      {total === 0 && <Typography variant="body2">No broad rule can be narrowed from the latest stored collection.</Typography>}
      {shown.map((c) => (
        <Stack key={c.ruleId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-candidate={c.number}>
          <Checkbox size="small" checked={picked.has(c.ruleId)} disabled={!mayApprove} inputProps={{ "aria-label": `Narrow rule ${c.number}` }}
            onChange={(e) => setPicked((prev) => toggled(prev, c.ruleId, e.target.checked))} />
          <Typography variant="body2" sx={{ minWidth: 240 }}>#{c.number} {c.ruleName || "(no name)"}</Typography>
          <Typography variant="caption">
            observed {c.observedDays ?? "UNKNOWN"} days
            {c.cells.map((cell) => ` · ${cell.cell}: ${[listWords(cell.objectNames), listWords(cell.entries)].filter((t) => t !== "-").join(", ") || "-"}`).join("")}
          </Typography>
          {c.mayAllowUnobserved !== false && <Alert severity="warning" sx={{ width: "100%" }}>{UNOBSERVED_COMBINATIONS_WARNING}</Alert>}
        </Stack>
      ))}
      {total > shown.length && <Typography variant="body2" data-cleanup-more>+{total - shown.length} more rules are not listed; only listed rules can be approved here.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections }))}>
          Approve stage 1 ({selections.length} rules)
        </Button>
      )}
    </Box>
  );
}

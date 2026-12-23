/**
 * The object flows of the Policy Insights cleanup runs: unused objects (Flow 4) and duplicate objects (Flow 8). Every name
 * shown comes from the server, which masks it for the aiview persona. Nothing here changes a firewall or a management server.
 */
import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  approveCleanupStage, type CleanupCluster, type CleanupFlow, type CleanupObject, type CleanupObjectGateRow, type CleanupRunAnswer,
  type CleanupRunDetail,
} from "./policyCleanupRunApi";

/** The most objects or gate rows one screen lists; the rest is counted ("+N more"). */
const ROWS_SHOWN = 200;

export const isObjectFlow = (flow: CleanupFlow) => flow === "UNUSED_OBJECTS" || flow === "DUPLICATE_OBJECTS";

type Act = (work: () => Promise<CleanupRunAnswer>) => Promise<void>;

const words = (code: string | null | undefined) => (code ? code.replace(/_/g, " ").toLowerCase() : "unknown");
const GRADE_WORDS: Record<string, string> = {
  PROVEN: "Management reports it unused", INDICATED: "No collected reference (not proven unused)",
};
const EXCLUDED_WORDS: Record<string, string> = {
  NOT_IN_DOMAIN_INVENTORY: "objects defined outside this domain", DYNAMIC_OR_UNRESOLVED: "dynamic or unresolved objects",
  NOT_EVALUABLE: "objects whose use could not be decided", DEFINED_IN_MORE_THAN_ONE_SCOPE: "objects also defined in another scope",
};
const OBSERVATION_WORDS: Record<string, string> = {
  PENDING: "not observed yet", REMOVAL_OBSERVED: "removal observed", REPLACE_OBSERVED: "replacement observed",
  DRIFTED: "changed differently", KEPT_VALID: "kept, unchanged", KEPT_INVALIDATED: "kept object changed",
};
const toggle = (set: Set<string>, id: string, on: boolean) => { const next = new Set(set); if (on) next.add(id); else next.delete(id); return next; };

export function ObjectRunStages({ run, closed, mayApprove, busy, act }: { run: CleanupRunDetail; closed: boolean; mayApprove: boolean; busy: boolean; act: Act }) {
  const items = run.objectItems ?? [];
  const excluded = Object.entries(run.excluded ?? {});
  return (
    <Box data-cleanup-objects sx={{ mt: 1 }}>
      <Typography variant="caption" display="block" data-cleanup-object-count>
        Objects in the scope: {run.objectCountBefore ?? "UNKNOWN"} when the run started, {run.objectCount ?? "UNKNOWN"} in the latest collection
      </Typography>
      {excluded.length > 0 && (
        <Typography variant="caption" display="block" data-cleanup-excluded>
          Not offered: {excluded.map(([k, n]) => `${n} ${EXCLUDED_WORDS[k] ?? words(k)}`).join(" · ")}
        </Typography>
      )}
      {(run.uncounted ?? []).map((u) => (
        <Typography key={u} variant="caption" display="block" color="warning.main">
          {run.flow === "DUPLICATE_OBJECTS" ? "Check by hand before deleting. " : ""}{u}
        </Typography>
      ))}
      {!closed && run.objects && (
        <UnusedStage run={run} objects={run.objects} mayApprove={mayApprove} busy={busy} act={act} />
      )}
      {!closed && run.clusters && <ClusterStage run={run} clusters={run.clusters} mayApprove={mayApprove} busy={busy} act={act} />}
      {!closed && run.gate && (
        <ObjectGate run={run} gate={run.gate as unknown as CleanupObjectGateRow[]} mayApprove={mayApprove} busy={busy} act={act} />
      )}
      {items.slice(0, ROWS_SHOWN).map((i) => (
        <Typography key={i.itemId} variant="caption" display="block" data-cleanup-object-item={i.observation}>
          Stage {i.stage} · {i.objectName} · {i.option === "KEEP_WITH_REASON" ? "keep" : i.option === "CONSOLIDATE_OBJECT" ? "replace" : "delete"}
          {" "}· {OBSERVATION_WORDS[i.observation] ?? words(i.observation)}
        </Typography>
      ))}
      {items.length > ROWS_SHOWN && <Typography variant="body2">+{items.length - ROWS_SHOWN} more objects are not listed.</Typography>}
    </Box>
  );
}

function UnusedStage({ run, objects, mayApprove, busy, act }: { run: CleanupRunDetail; objects: CleanupObject[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const stage = run.gateStage ?? 1;
  const shown = objects.slice(0, ROWS_SHOWN);
  const [picked, setPicked] = useState<Set<string>>(() => new Set(shown.filter((o) => o.preselected).map((o) => o.objectId)));
  const [kept, setKept] = useState<Set<string>>(() => new Set());
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const total = run.objectsTotal ?? objects.length;
  const selections = shown.filter((o) => picked.has(o.objectId)).map((o) => (kept.has(o.objectId)
    ? { objectId: o.objectId, option: "KEEP_WITH_REASON", reason: reasons[o.objectId] ?? "" }
    : { objectId: o.objectId, option: "REMOVE_OBJECT" }));
  const reasonMissing = selections.some((s) => "reason" in s && (s.reason ?? "").trim().length < 10);
  return (
    <Box sx={{ mt: 1 }}>
      {total === 0 && <Typography variant="body2">No unused object is offered by the latest stored collection.</Typography>}
      {stage > 1 && <Typography variant="body2">Stage {stage}: objects the removed ones released.</Typography>}
      {shown.map((o) => (
        <Stack key={o.objectId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-object={o.grade}>
          <Checkbox size="small" checked={picked.has(o.objectId)} disabled={!mayApprove} inputProps={{ "aria-label": `Select object ${o.objectName}` }}
            onChange={(e) => setPicked((prev) => toggle(prev, o.objectId, e.target.checked))} />
          <Typography variant="body2" sx={{ minWidth: 240 }}>{o.objectName}</Typography>
          <Typography variant="caption">
            {o.objectType} · {GRADE_WORDS[o.grade] ?? words(o.grade)} · named by {o.ruleCount} rules and {o.groupCount} groups
          </Typography>
          <TextField select size="small" value={kept.has(o.objectId) ? "KEEP_WITH_REASON" : "REMOVE_OBJECT"} disabled={!mayApprove} sx={{ minWidth: 180 }}
            inputProps={{ "aria-label": `Option for object ${o.objectName}` }}
            onChange={(e) => setKept((prev) => toggle(prev, o.objectId, e.target.value === "KEEP_WITH_REASON"))}>
            <MenuItem value="REMOVE_OBJECT">Delete the object</MenuItem>
            <MenuItem value="KEEP_WITH_REASON">Keep (with reason)</MenuItem>
          </TextField>
          {kept.has(o.objectId) && picked.has(o.objectId) && (
            <TextField size="small" label={`Reason for object ${o.objectName}`} value={reasons[o.objectId] ?? ""}
              onChange={(e) => setReasons((prev) => ({ ...prev, [o.objectId]: e.target.value }))} helperText="At least 10 characters" />
          )}
        </Stack>
      ))}
      {total > shown.length && <Typography variant="body2" data-cleanup-more>+{total - shown.length} more objects are not listed; only listed objects can be approved here.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0 || reasonMissing}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage, selections }))}>
          {`Approve stage ${stage} (${selections.length} objects)`}
        </Button>
      )}
    </Box>
  );
}

function ClusterStage({ run, clusters, mayApprove, busy, act }: { run: CleanupRunDetail; clusters: CleanupCluster[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  const [canonical, setCanonical] = useState<Record<string, string>>({});
  const [kept, setKept] = useState<Set<string>>(() => new Set());
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const total = run.clustersTotal ?? clusters.length;
  const chosen = clusters.filter((c) => picked.has(c.clusterId));
  const reasonMissing = chosen.some((c) => kept.has(c.clusterId) && (reasons[c.clusterId] ?? "").trim().length < 10);
  return (
    <Box sx={{ mt: 1 }} data-cleanup-clusters>
      {total === 0 && <Typography variant="body2">No set of duplicate objects is offered by the latest stored collection.</Typography>}
      {total > 0 && (
        <Typography variant="caption" display="block">
          Stage 1 replaces every collected reference of a duplicate by the canonical object. Stage 2 deletes the duplicate after that is observed.
        </Typography>
      )}
      {clusters.map((c, index) => (
        <Box key={c.clusterId} data-cleanup-cluster={index + 1} sx={{ my: 1 }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Checkbox size="small" checked={picked.has(c.clusterId)} disabled={!mayApprove} inputProps={{ "aria-label": `Select set ${index + 1}` }}
              onChange={(e) => setPicked((prev) => toggle(prev, c.clusterId, e.target.checked))} />
            <Typography variant="body2">{c.members.length} {c.objectType} objects with equal values</Typography>
            <TextField select size="small" label={`Canonical object of set ${index + 1}`} value={canonical[c.clusterId] ?? c.canonicalId}
              disabled={!mayApprove} sx={{ minWidth: 240 }} onChange={(e) => setCanonical((prev) => ({ ...prev, [c.clusterId]: e.target.value }))}>
              {c.members.map((m) => <MenuItem key={m.objectId} value={m.objectId}>{m.objectName}</MenuItem>)}
            </TextField>
            <TextField select size="small" value={kept.has(c.clusterId) ? "KEEP_WITH_REASON" : "CONSOLIDATE_OBJECT"} disabled={!mayApprove}
              sx={{ minWidth: 180 }} inputProps={{ "aria-label": `Option for set ${index + 1}` }}
              onChange={(e) => setKept((prev) => toggle(prev, c.clusterId, e.target.value === "KEEP_WITH_REASON"))}>
              <MenuItem value="CONSOLIDATE_OBJECT">Replace and delete</MenuItem>
              <MenuItem value="KEEP_WITH_REASON">Keep (with reason)</MenuItem>
            </TextField>
            {kept.has(c.clusterId) && picked.has(c.clusterId) && (
              <TextField size="small" label={`Reason for set ${index + 1}`} value={reasons[c.clusterId] ?? ""}
                onChange={(e) => setReasons((prev) => ({ ...prev, [c.clusterId]: e.target.value }))} helperText="At least 10 characters" />
            )}
          </Stack>
          {c.members.slice(0, ROWS_SHOWN).map((m) => (
            <Typography key={m.objectId} variant="caption" display="block">{m.objectName} · {m.referenceCount} collected references</Typography>
          ))}
          {c.members.length > ROWS_SHOWN && <Typography variant="caption">+{c.members.length - ROWS_SHOWN} more members</Typography>}
        </Box>
      ))}
      {total > clusters.length && <Typography variant="body2" data-cleanup-more>+{total - clusters.length} more sets are not listed; only listed sets can be approved here.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || chosen.length === 0 || reasonMissing}
          onClick={() => void act(() => approveCleanupStage(run.runId, {
            stage: 1,
            clusters: chosen.map((c) => ({
              clusterId: c.clusterId, canonicalId: canonical[c.clusterId] ?? c.canonicalId,
              ...(kept.has(c.clusterId) ? { option: "KEEP_WITH_REASON", reason: reasons[c.clusterId] ?? "" } : { option: "CONSOLIDATE_OBJECT" }),
            })),
          }))}>
          {`Approve stage 1 (${chosen.length} sets)`}
        </Button>
      )}
    </Box>
  );
}

function ObjectGate({ run, gate, mayApprove, busy, act }: { run: CleanupRunDetail; gate: CleanupObjectGateRow[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const [left, setLeft] = useState<Set<string>>(() => new Set());
  const [overriding, setOverriding] = useState<Set<string>>(() => new Set());
  const [overrides, setOverrides] = useState<Record<string, string>>({});
  const shown = gate.slice(0, ROWS_SHOWN);
  const passing = gate.filter((g) => g.result === "PASS" && !left.has(g.itemId)).length;
  const overridden = gate.filter((g) => overriding.has(g.itemId));
  const reasonMissing = overridden.some((g) => (overrides[g.itemId] ?? "").trim().length < 10);
  return (
    <Box sx={{ mt: 1 }} data-cleanup-gate>
      <Typography variant="body2">Stage 2 gate: a held object is left out unless you override it with a reason.</Typography>
      {shown.map((g) => (
        <Stack key={g.itemId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-gate-row={g.number}>
          <Typography variant="body2" sx={{ minWidth: 240 }}>{g.objectName} → {g.canonicalName}</Typography>
          <Typography variant="body2" data-cleanup-gate-result={g.result}>{g.result}{g.reason ? `: ${words(g.reason)}` : ""}</Typography>
          <Typography variant="caption">{g.referenceCount} collected references left</Typography>
          {mayApprove && g.result === "PASS" && (
            <Checkbox size="small" checked={!left.has(g.itemId)} inputProps={{ "aria-label": `Include object ${g.number}` }}
              onChange={(e) => setLeft((prev) => toggle(prev, g.itemId, !e.target.checked))} />
          )}
          {mayApprove && g.result !== "PASS" && g.overridable && (
            <>
              <Checkbox size="small" checked={overriding.has(g.itemId)} inputProps={{ "aria-label": `Override object ${g.number}` }}
                onChange={(e) => setOverriding((prev) => toggle(prev, g.itemId, e.target.checked))} />
              {overriding.has(g.itemId) && (
                <TextField size="small" label={`Override reason for object ${g.number}`} value={overrides[g.itemId] ?? ""}
                  onChange={(e) => setOverrides((prev) => ({ ...prev, [g.itemId]: e.target.value }))} helperText="At least 10 characters" />
              )}
            </>
          )}
        </Stack>
      ))}
      {gate.length > shown.length && <Typography variant="body2">+{gate.length - shown.length} more objects of this gate are not listed.</Typography>}
      {mayApprove && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || reasonMissing || passing + overridden.length === 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, {
            stage: 2,
            overrides: overridden.map((g) => ({ itemId: g.itemId, reason: overrides[g.itemId] })),
            excludeItemIds: [...left],
          }))}>
          {`Approve stage 2: delete ${passing + overridden.length} objects`}
        </Button>
      )}
    </Box>
  );
}

import { useRef, useState } from "react";
import { Box, Button, Drawer, Typography } from "@mui/material";
import { getPolicyObjectDuplicates, type PolicyDuplicateSet } from "../../auth/adminApiPolicyDuplicates";
import type { PolicyPanInventory, PolicyTypeState } from "../../auth/adminApi";
import { PRODUCT_NAME } from "../../brand/product";
import { formatStamp } from "../../ui-kit/time";
import { SnapshotFreshnessChip } from "./PolicyRuleViewer";
import { evidenceRange, findDuplicateSet } from "./policyDuplicateSetsModel";

export const DUPLICATE_SET_SENTENCE = `These objects resolve to the same value under different names. Merging them is a change you make on the firewall or in the system that manages it; ${PRODUCT_NAME} changes nothing.`;
export const DUPLICATE_SET_UNREADABLE = "Duplicate set members: UNKNOWN (cannot be read)";

type Phase = { kind: "idle" } | { kind: "loading" } | { kind: "error" } | { kind: "missing"; pagesRead: number } | { kind: "found"; set: PolicyDuplicateSet };

/** The "Duplicate set" button of an object row; opens the members of exactly that set. The route is read when opened, and a found set is kept. */
export function PolicyDuplicateSetButton({ source, domain, duplicateId, objectName }: { source: string; domain: string; duplicateId: string; objectName: string }) {
  const [open, setOpen] = useState(false);
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const run = useRef(0);
  const load = () => {
    const mine = ++run.current;
    setPhase({ kind: "loading" });
    findDuplicateSet(page => getPolicyObjectDuplicates(source, domain, page), duplicateId)
      .then(result => { if (run.current === mine) setPhase(result.kind === "found" ? { kind: "found", set: result.set } : { kind: "missing", pagesRead: result.pagesRead }); })
      .catch(() => { if (run.current === mine) setPhase({ kind: "error" }); });
  };
  const show = () => { setOpen(true); if (phase.kind !== "found" && phase.kind !== "loading") load(); };
  const close = () => setOpen(false);
  const set = phase.kind === "found" ? phase.set : null;
  return <>
    <Button size="small" variant="outlined" aria-label={`Duplicate set: ${objectName}`} onClick={show} sx={{ minWidth: 0, py: 0, px: 1 }}>Duplicate set</Button>
    <Drawer anchor="right" open={open} onClose={close}>
      <Box role="dialog" aria-label="Duplicate set" sx={{ width: { xs: "90vw", sm: 560 }, p: 3 }}>
        <Button onClick={close}>Close</Button>
        <Typography variant="h6">Duplicate set of {objectName}</Typography>
        {phase.kind === "error" && <Typography role="alert">{DUPLICATE_SET_UNREADABLE} <Button onClick={load}>Retry</Button></Typography>}
        {phase.kind === "missing" && <Typography role="alert">UNKNOWN: this duplicate set was not found in the first {phase.pagesRead} {phase.pagesRead === 1 ? "page" : "pages"} of sets <Button onClick={load}>Retry</Button></Typography>}
        {(phase.kind === "loading" || phase.kind === "idle") && <Typography role="status">Loading duplicate set…</Typography>}
        {set && <>
          <Typography variant="caption" display="block">{DUPLICATE_SET_SENTENCE}</Typography>
          <Typography variant="subtitle2" sx={{ mt: 1 }}>Objects in this set: {set.objects.length} listed of {set.total}</Typography>
          <Box component="ul" aria-label="Duplicate set members" sx={{ m: 0, pl: 3 }}>
            {set.objects.map(member => <li key={member.id || member.uid}><Typography component="span">{member.name}</Typography>
              <Typography component="span" variant="caption"> · {member.type}</Typography></li>)}
          </Box>
          {set.total > set.objects.length && <Typography variant="caption" display="block">+{set.total - set.objects.length} more</Typography>}
        </>}
      </Box>
    </Drawer>
  </>;
}

/** One line saying how old the listed object inventory is: the oldest evidence decides the freshness chip. */
export function ObjectEvidenceAge({ types }: { types: readonly PolicyTypeState[] | undefined }) {
  const range = evidenceRange(types);
  if (!range) return null;
  const span = range.oldest === range.newest ? formatStamp(range.oldest) : `${formatStamp(range.oldest)} to ${formatStamp(range.newest)}`;
  return <Box role="note" aria-label="Object evidence age" sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1, my: 1 }}>
    <Typography variant="caption">Inventory collected {span} ({range.withTime} object types with a collection time{range.withoutTime ? `, ${range.withoutTime} without` : ""}); oldest:</Typography>
    <SnapshotFreshnessChip at={range.oldest} now={new Date()} />
  </Box>;
}

/** The words for a Palo Alto inventory state: never a green word for a state that is not RESOLVED. */
const PAN_INVENTORY_REASON: Record<string, string> = {
  PAN_OBJECT_INVENTORY_UNREADABLE: "the stored object inventory of this device group could not be read; only the objects its rules use are listed",
  PAN_SCOPE_READ_FAILED: "the latest read of a scope failed; the retained evidence is shown with its own age",
  PAN_SCOPE_NOT_STORED: "a scope of this device group has no stored inventory",
};
/** What the object list counts and how old each scope's evidence is (the oldest decides the freshness chip). */
export function PanScopeInventoryNote({ inventory }: { inventory: PolicyPanInventory }) {
  const reason = inventory.inventoryReason ? PAN_INVENTORY_REASON[inventory.inventoryReason] ?? "UNKNOWN" : null;
  return <Box role="note" aria-label="Palo Alto object inventory" sx={{ my: 1 }}>
    <Typography variant="caption" display="block">{inventory.inventoryNote}</Typography>
    {inventory.inventoryStatus !== "RESOLVED" && <Typography variant="caption" display="block" role="status">
      Inventory state: {inventory.inventoryStatus === "COLLECTION_FAILED" ? "COLLECTION_FAILED" : "UNKNOWN"}{reason ? ` (${reason})` : ""}</Typography>}
    {inventory.oldestCollectedAt && <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
      <Typography variant="caption">Oldest scope evidence collected {formatStamp(inventory.oldestCollectedAt)}:</Typography>
      <SnapshotFreshnessChip at={inventory.oldestCollectedAt} now={new Date()} />
    </Box>}
    <Box component="ul" aria-label="Inventory scopes" sx={{ m: 0, pl: 3 }}>
      {inventory.scopes.map(scope => <li key={scope.scopeRef}><Typography variant="caption">
        {scope.scopeKind === "SHARED" ? "Shared" : scope.scopeName ?? "Device group"} · {scope.objectCount ?? "UNKNOWN"} objects ·
        {" "}collected {scope.collectedAt ? formatStamp(scope.collectedAt) : "UNKNOWN"}
        {scope.attemptStatus === "RESOLVED" ? "" : ` · latest read ${scope.attemptStatus === "COLLECTION_FAILED" ? "failed" : "UNKNOWN"}`}</Typography></li>)}
    </Box>
  </Box>;
}

/**
 * The policy screen's note for a Check Point policy whose object contents are missing because the stored object inventory was
 * older than the worker's bound (48 h) when the policy was read. The worker records the count at mapping time; a snapshot
 * without it (Palo Alto, older snapshots) has no note.
 */
import type { PolicyMetadata } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";

export function inventoryAgeNote(provenance: PolicyMetadata["inventoryProvenance"]): string | null {
  const missing = provenance?.tooOldMissing ?? 0;
  if (missing <= 0) return null;
  const one = missing === 1;
  const inventory = provenance?.tooOldCollectedAt ? ` (inventory of ${formatStamp(provenance.tooOldCollectedAt)})` : "";
  return `Contents of ${missing} ${one ? "object is" : "objects are"} missing, probably because the object inventory was older than 48 hours when this policy was read${inventory}. `
    + `Checks by address do not see the members of ${one ? "this object" : "these objects"}. `
    + "To fill them in, run Full refresh on the management server; if this note stays, run it once more. Collect changes does not read an unchanged policy again.";
}

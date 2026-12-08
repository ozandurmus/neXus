import { useState } from "react";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { postEventTriggerSource, removeEventTriggerSource } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";

/** Enrol one event source: its opaque id, its address and an optional domain label (PO record 2026-12-02 section 2, control 1). */
export function EnrollSourceDialog({ onClose, onChanged }: { readonly onClose: () => void; readonly onChanged: () => void }) {
  const [sourceId, setSourceId] = useState("");
  const [sourceAddress, setSourceAddress] = useState("");
  const [domainLabel, setDomainLabel] = useState("");
  const fieldsProblem = sourceId.trim() === "" ? "Enter the source id."
    : sourceAddress.trim() === "" ? "Enter the source address." : null;
  return (
    <EventTriggerWriteDialog title="Enroll source" submitLabel="Enroll" fieldsProblem={fieldsProblem}
      onSubmit={(reason) => postEventTriggerSource({
        sourceId: sourceId.trim(), sourceAddress: sourceAddress.trim(),
        domainLabel: domainLabel.trim() === "" ? null : domainLabel.trim(), reason,
      })}
      onDone={onChanged} onClose={onClose}>
      <TextField label="Source id" size="small" fullWidth value={sourceId} onChange={(e) => setSourceId(e.target.value)}
        helperText="An opaque id; it is used as it is, never interpreted." />
      <TextField label="Source address" size="small" fullWidth value={sourceAddress} onChange={(e) => setSourceAddress(e.target.value)} />
      <TextField label="Domain label (optional)" size="small" fullWidth value={domainLabel} onChange={(e) => setDomainLabel(e.target.value)} />
    </EventTriggerWriteDialog>
  );
}

/** Remove one enrolled source after a confirm and a required reason. */
export function RemoveSourceDialog({ sourceId, onClose, onChanged }: {
  readonly sourceId: string;
  readonly onClose: () => void;
  readonly onChanged: () => void;
}) {
  return (
    <EventTriggerWriteDialog title="Remove source" submitLabel="Remove source"
      onSubmit={(reason) => removeEventTriggerSource(sourceId, reason)} onDone={onChanged} onClose={onClose}>
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>
        Remove the enrolled source <Typography component="span" sx={{ ...TYPE.mono, fontWeight: 600 }}>{sourceId}</Typography> from the list of event sources.
      </Typography>
    </EventTriggerWriteDialog>
  );
}

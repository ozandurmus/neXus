import { useState } from "react";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { postEventTriggerSource, removeEventTriggerSource } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import { EVENT_SOURCE_VENDORS, RECORD_ONLY_SOURCE_VENDORS } from "./eventTriggerModel";

/** Enrol one event source: its vendor, opaque id, address and an optional domain label (PO record 2026-12-02 section 2, control 1). */
export function EnrollSourceDialog({ onClose, onChanged }: { readonly onClose: () => void; readonly onChanged: () => void }) {
  const [vendor, setVendor] = useState("CHECK_POINT");
  const [sourceId, setSourceId] = useState("");
  const [sourceAddress, setSourceAddress] = useState("");
  const [domainLabel, setDomainLabel] = useState("");
  const fieldsProblem = sourceId.trim() === "" ? "Enter the source id."
    : sourceAddress.trim() === "" ? "Enter the source address." : null;
  return (
    <EventTriggerWriteDialog title="Enroll source" submitLabel="Enroll" fieldsProblem={fieldsProblem}
      onSubmit={(reason) => postEventTriggerSource({
        sourceId: sourceId.trim(), sourceAddress: sourceAddress.trim(),
        // Check Point is the server's default, so it is not sent.
        ...(vendor === "CHECK_POINT" ? {} : { vendor }),
        domainLabel: domainLabel.trim() === "" ? null : domainLabel.trim(), reason,
      })}
      onDone={onChanged} onClose={onClose}>
      <TextField label="Vendor" select size="small" fullWidth value={vendor} onChange={(e) => setVendor(e.target.value)}
        SelectProps={{ native: true }}
        helperText={RECORD_ONLY_SOURCE_VENDORS.includes(vendor)
          ? "Events of this source are recorded and shown; they start no collection."
          : "A frame of another vendor than this one is dropped and counted."}>
        {EVENT_SOURCE_VENDORS.map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </TextField>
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

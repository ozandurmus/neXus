import { useState } from "react";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { postEventTriggerSource, postEventTriggerSourceBinding, removeEventTriggerSource, type EventTriggerManagerOption, type EventTriggerSourceTrigger } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import { EVENT_SOURCE_VENDORS, RECORD_ONLY_SOURCE_VENDORS } from "./eventTriggerModel";

/** The management server (and optionally one of its domains) whose policy the source's events re-read. */
function BindingFields({ managers, managerId, domainRef, onManager, onDomain }: {
  readonly managers: readonly EventTriggerManagerOption[];
  readonly managerId: string;
  readonly domainRef: string;
  readonly onManager: (value: string) => void;
  readonly onDomain: (value: string) => void;
}) {
  if (managers.length === 0) {
    return (
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="no-manager-option">
        No Check Point management server is enrolled for policy reads, so the source cannot name one yet.
      </Typography>
    );
  }
  const domains = managers.find((m) => m.managerDeviceId === managerId)?.domains ?? [];
  return (
    <>
      <TextField label="Management server" select size="small" fullWidth value={managerId}
        onChange={(e) => { onManager(e.target.value); onDomain(""); }} SelectProps={{ native: true }} InputLabelProps={{ shrink: true }}
        helperText="An event of this source re-reads this server's changed policy. Without one it starts nothing.">
        <option value="">None</option>
        {managers.map((m) => <option key={m.managerDeviceId} value={m.managerDeviceId}>{m.name}</option>)}
      </TextField>
      {managerId === "" ? null : (
        <TextField label="Domain of the server" select size="small" fullWidth value={domainRef} onChange={(e) => onDomain(e.target.value)}
          SelectProps={{ native: true }} InputLabelProps={{ shrink: true }}
          helperText="Pick one only when this address sends for that domain alone.">
          <option value="">All domains (changed ones only)</option>
          {domains.map((d) => <option key={d.domainRef} value={d.domainRef}>{d.name ?? d.domainRef}</option>)}
        </TextField>
      )}
    </>
  );
}

/** Set or clear the management server of one enrolled Check Point source. */
export function BindSourceDialog({ sourceId, binding, managers, onClose, onChanged }: {
  readonly sourceId: string;
  readonly binding: EventTriggerSourceTrigger["binding"];
  readonly managers: readonly EventTriggerManagerOption[];
  readonly onClose: () => void;
  readonly onChanged: () => void;
}) {
  const [managerId, setManagerId] = useState(binding?.managerDeviceId ?? "");
  const [domainRef, setDomainRef] = useState(binding?.domainRef ?? "");
  return (
    <EventTriggerWriteDialog title="Source management server" submitLabel="Save"
      onSubmit={(reason) => postEventTriggerSourceBinding(sourceId, {
        managerId: managerId === "" ? null : managerId, managerDomainRef: domainRef === "" ? null : domainRef, reason,
      })}
      onDone={onChanged} onClose={onClose}>
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>
        Source <Typography component="span" sx={{ ...TYPE.mono, fontWeight: 600 }}>{sourceId}</Typography>
      </Typography>
      <BindingFields managers={managers} managerId={managerId} domainRef={domainRef} onManager={setManagerId} onDomain={setDomainRef} />
    </EventTriggerWriteDialog>
  );
}

/** Enrol one event source: its vendor, opaque id, address and an optional domain label (PO record 2026-12-02 section 2, control 1). */
export function EnrollSourceDialog({ managers = [], onClose, onChanged }: {
  readonly managers?: readonly EventTriggerManagerOption[];
  readonly onClose: () => void;
  readonly onChanged: () => void;
}) {
  const [managerId, setManagerId] = useState("");
  const [domainRef, setDomainRef] = useState("");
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
        domainLabel: domainLabel.trim() === "" ? null : domainLabel.trim(),
        ...(vendor === "CHECK_POINT" && managerId !== "" ? { managerId, ...(domainRef === "" ? {} : { managerDomainRef: domainRef }) } : {}),
        reason,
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
      {vendor === "CHECK_POINT"
        ? <BindingFields managers={managers} managerId={managerId} domainRef={domainRef} onManager={setManagerId} onDomain={setDomainRef} />
        : null}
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

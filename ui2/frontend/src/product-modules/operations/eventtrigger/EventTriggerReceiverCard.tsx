import { useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { putEventTriggerReceiver, type EventTriggerReceiver } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { StatusPill } from "../../../ui-kit/StatusPill";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import {
  PRIVILEGED_PORT_WARNING,
  describeReceiver,
  describeReceiverSetting,
  isPrivilegedPortText,
  portProblem,
  receiverWarningLines,
  unexposedPortWarning,
} from "./eventTriggerModel";

type ChoiceTransport = "UDP" | "TCP" | "NONE";

function EditReceiverDialog({ receiver, onClose, onChanged }: {
  readonly receiver: EventTriggerReceiver;
  readonly onClose: () => void;
  readonly onChanged: () => void;
}) {
  const [transport, setTransport] = useState<ChoiceTransport>(receiver.configured.transport ?? "UDP");
  const [port, setPort] = useState(receiver.configured.port == null ? "" : String(receiver.configured.port));
  const listens = transport !== "NONE";
  const fieldsProblem = listens ? portProblem(port) : null;
  return (
    <EventTriggerWriteDialog title="Edit receiver" submitLabel="Save receiver" fieldsProblem={fieldsProblem}
      onSubmit={(reason) => putEventTriggerReceiver({ transport, port: listens ? Number(port.trim()) : null, reason })}
      onDone={onChanged} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        The stored setting takes effect when the listener binds it; the card shows what is in effect.
      </Typography>}>
      <TextField label="Transport" select size="small" fullWidth value={transport}
        onChange={(e) => setTransport(e.target.value as ChoiceTransport)}
        SelectProps={{ native: true }}>
        <option value="UDP">UDP</option>
        <option value="TCP">TCP</option>
        <option value="NONE">Do not listen</option>
      </TextField>
      <TextField label="Port" size="small" fullWidth value={port} disabled={!listens}
        onChange={(e) => setPort(e.target.value)} inputProps={{ inputMode: "numeric" }}
        helperText={listens ? "1 to 65535" : "No port: the receiver does not listen."} />
      {listens && portProblem(port) === null && unexposedPortWarning(Number(port.trim())) ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="receiver-dialog-port-exposure">{unexposedPortWarning(Number(port.trim()))}</Typography>
      ) : null}
      {listens && isPrivilegedPortText(port) ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="receiver-dialog-privileged-warning">{PRIVILEGED_PORT_WARNING}</Typography>
      ) : null}
    </EventTriggerWriteDialog>
  );
}

/**
 * The syslog receiver card (PO record 2026-12-02 section 2.1): the configured and the effective transport and port, whether
 * the listener is bound, and the one sentence for a problem. A missing or null receiver is UNKNOWN, never "not
 * listening". The edit control exists only when the server says `mayWrite`.
 */
export function EventTriggerReceiverCard({ receiver, onChanged, collapsedRateCaps }: {
  readonly receiver: EventTriggerReceiver | null | undefined;
  readonly onChanged?: () => void;
  /** When no receiver listens, rate caps collapse under the receiver card as a disclosure instead of a standalone card. */
  readonly collapsedRateCaps?: ReactNode;
}) {
  const [editing, setEditing] = useState(false);
  const [capsOpen, setCapsOpen] = useState(false);
  const meta = describeReceiver(receiver);
  const warnings = receiverWarningLines(receiver);
  const exposure = unexposedPortWarning(receiver?.configured?.port);
  return (
    <Card role="region" aria-label="Event receiver" data-testid="event-trigger-receiver" data-receiver-state={meta.pillLabel}
      sx={{ p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` }}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Event receiver</Typography>
          <StatusPill tone={meta.tone} word={meta.pillLabel} dense />
          <Box sx={{ flex: 1 }} />
          {receiver?.mayWrite === true ? (
            <M3Button emphasis="outlined" onClick={() => setEditing(true)}>Edit receiver</M3Button>
          ) : null}
        </Stack>
        {meta.sentence ? (
          <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="receiver-problem">{meta.sentence}</Typography>
        ) : null}
        {warnings.map((line) => (
          <Typography key={line} sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="receiver-warning">{`Warning: ${line}`}</Typography>
        ))}
        {exposure ? (
          <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="receiver-port-exposure">{`Warning: ${exposure}`}</Typography>
        ) : null}
        {receiver ? (
          <Stack direction="row" spacing={3} flexWrap="wrap" useFlexGap>
            <Box data-testid="receiver-configured">
              <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Configured (stored)</Typography>
              <Typography sx={{ ...TYPE.mono, color: m3.onSurface }}>{describeReceiverSetting(receiver.configured)}</Typography>
            </Box>
            <Box data-testid="receiver-effective">
              <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Effective (in use now)</Typography>
              <Typography sx={{ ...TYPE.mono, color: m3.onSurface }}>{describeReceiverSetting(receiver.effective)}</Typography>
            </Box>
          </Stack>
        ) : null}
        {collapsedRateCaps ? (
          <Box
            component="details"
            open={capsOpen}
            onToggle={(e) => setCapsOpen(e.currentTarget.open)}
            data-testid="receiver-rate-caps-disclosure"
            sx={{ pt: 1, borderTop: `1px solid ${m3.outlineVar}` }}
          >
            <Box component="summary" sx={{ ...TYPE.label, fontWeight: 600, color: m3.onSurfaceVar, cursor: "pointer" }}>
              Receiver rate caps
            </Box>
            {capsOpen ? collapsedRateCaps : null}
          </Box>
        ) : null}
      </Stack>
      {editing && receiver ? (
        <EditReceiverDialog receiver={receiver} onClose={() => setEditing(false)}
          onChanged={() => { setEditing(false); onChanged?.(); }} />
      ) : null}
    </Card>
  );
}

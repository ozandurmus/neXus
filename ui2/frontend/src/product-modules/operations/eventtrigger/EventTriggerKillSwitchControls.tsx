import { useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Switch from "@mui/material/Switch";
import Typography from "@mui/material/Typography";

import { putEventTriggerKillSwitch, type EventTriggerKillSwitchLevel } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import { eventTriggerVendorLabel, type EventTriggerKillSwitchSummary } from "./eventTriggerModel";

export const KILL_SWITCH_OFF_WORDING = "Off: nothing can start an event-triggered collection; policy is collected by the schedule only";
export const KILL_SWITCH_ON_WORDING = "On: an event may start a read-only policy collection, subject to the vendor and source switches.";
export const GLOBAL_ON_CONFIRM_SENTENCE = "Events can then start a policy collection.";

interface Target {
  readonly level: EventTriggerKillSwitchLevel;
  readonly key: string;
  readonly label: string;
  readonly enabled: boolean;
}

function ConfirmDialog({ target, onClose, onChanged }: {
  readonly target: Target;
  readonly onClose: () => void;
  readonly onChanged: () => void;
}) {
  const scope = target.level === "GLOBAL" ? "global kill switch" : `${target.level === "VENDOR" ? "vendor" : "source"} switch ${target.label}`;
  return (
    <EventTriggerWriteDialog title={`Turn ${target.enabled ? "on" : "off"} the ${scope}`}
      submitLabel={target.enabled ? "Turn on" : "Turn off"}
      onSubmit={(reason) => putEventTriggerKillSwitch({ level: target.level, key: target.key, enabled: target.enabled, reason })}
      onDone={onChanged} onClose={onClose}>
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>
        {target.enabled ? KILL_SWITCH_ON_WORDING : KILL_SWITCH_OFF_WORDING}
      </Typography>
      {target.level === "GLOBAL" && target.enabled ? (
        <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} data-testid="global-on-confirm">{GLOBAL_ON_CONFIRM_SENTENCE}</Typography>
      ) : null}
    </EventTriggerWriteDialog>
  );
}

function SwitchRow({ label, ariaLabel, checked, testId, onToggle }: {
  readonly label: string;
  readonly ariaLabel: string;
  readonly checked: boolean;
  readonly testId: string;
  readonly onToggle: () => void;
}) {
  return (
    <Stack direction="row" alignItems="center" spacing={1} data-testid={testId}>
      <Switch size="small" checked={checked} onChange={onToggle} inputProps={{ role: "switch", "aria-label": ariaLabel }} />
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>{label}</Typography>
    </Stack>
  );
}

/**
 * Kill-switch controls (PO record 2026-11-26 Q6 safeguard 4), shown only to a session the server lets write: the global
 * switch and the vendor / source switches the summary lists as halted. A change is never applied on the click: it goes
 * through a confirm dialog with a required reason, and the page re-reads the status afterwards.
 */
export function EventTriggerKillSwitchControls({ killSwitch, onChanged }: {
  readonly killSwitch: EventTriggerKillSwitchSummary;
  readonly onChanged?: () => void;
}) {
  const [target, setTarget] = useState<Target | null>(null);
  const globalOn = !killSwitch.failClosedUnknown && killSwitch.globalEnabled;
  return (
    <Card role="region" aria-label="Kill-switch controls" data-testid="event-trigger-kill-switch-controls"
      sx={{ p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` }}>
      <Stack spacing={1}>
        <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Kill-switch controls</Typography>
        <SwitchRow testId="kill-switch-global" label={globalOn ? "Global switch: on" : killSwitch.failClosedUnknown ? "Global switch: UNKNOWN (fail-closed)" : "Global switch: off"}
          ariaLabel="Global kill switch" checked={globalOn}
          onToggle={() => setTarget({ level: "GLOBAL", key: "GLOBAL", label: "global", enabled: !globalOn })} />
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{globalOn ? KILL_SWITCH_ON_WORDING : KILL_SWITCH_OFF_WORDING}</Typography>
        {killSwitch.haltedVendors.length > 0 || killSwitch.haltedSources.length > 0 ? (
          <Box>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Halted switches (turn on to let events start a collection again)</Typography>
            {killSwitch.haltedVendors.map((vendor) => (
              <SwitchRow key={`v:${vendor}`} testId={`kill-switch-vendor-${vendor}`} label={`Vendor ${eventTriggerVendorLabel(vendor)}: off`}
                ariaLabel={`Vendor switch ${eventTriggerVendorLabel(vendor)}`} checked={false}
                onToggle={() => setTarget({ level: "VENDOR", key: vendor, label: eventTriggerVendorLabel(vendor), enabled: true })} />
            ))}
            {killSwitch.haltedSources.map((source) => (
              <SwitchRow key={`s:${source}`} testId={`kill-switch-source-${source}`} label={`Source ${source}: off`}
                ariaLabel={`Source switch ${source}`} checked={false}
                onToggle={() => setTarget({ level: "EVENT_SOURCE", key: source, label: source, enabled: true })} />
            ))}
          </Box>
        ) : null}
      </Stack>
      {target ? <ConfirmDialog target={target} onClose={() => setTarget(null)} onChanged={() => { setTarget(null); onChanged?.(); }} /> : null}
    </Card>
  );
}

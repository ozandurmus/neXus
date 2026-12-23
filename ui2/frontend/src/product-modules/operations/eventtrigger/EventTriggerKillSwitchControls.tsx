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
import { M3Button } from "../../../ui-kit/M3Widgets";
import {
  RECORD_ONLY_SOURCE_VENDORS, eventSourceVendorLabel, eventTriggerVendorKey, eventTriggerVendorLabel, safeUnitDisplayName,
  type EventTriggerKillSwitchSummary,
} from "./eventTriggerModel";

export const KILL_SWITCH_OFF_WORDING = "Off: nothing can start an event-triggered collection; policy is collected by the schedule only";
export const KILL_SWITCH_ON_WORDING = "On: an event may start a read-only policy collection, subject to the vendor and source switches.";
export const GLOBAL_ON_CONFIRM_SENTENCE = "Events can then start a policy collection.";
export const HALT_CONFIRM_WORDING = "Halting stops events of this %s from starting a collection. Scheduled collection continues as the fallback.";
/** Most halt rows listed per kind (vendors, sources); the rest is counted and left to the CLI verb. */
export const HALT_ROWS_CAP = 20;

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
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="kill-switch-confirm-wording">
        {target.enabled ? KILL_SWITCH_ON_WORDING
          : target.level === "GLOBAL" ? KILL_SWITCH_OFF_WORDING
          : HALT_CONFIRM_WORDING.replace("%s", target.level === "VENDOR" ? "vendor" : "source")}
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

/** The source rows the controls may offer a halt for: only `sourceRef` and `vendor` are read. */
export interface HaltableSource {
  readonly sourceRef: string;
  readonly vendor: string;
}

function moreCli(count: number): string {
  return `+${count} more (use the CLI verb event-trigger-kill-switch)`;
}

/**
 * The "Halt a switch that is on" section: one row per vendor and per source of the enrolled-source list that the status
 * does not already list as halted. Shown only for a readable status (never when the kill-switch state is UNKNOWN).
 */
function HaltSection({ killSwitch, sources, sourcesMore, onHalt }: {
  readonly killSwitch: EventTriggerKillSwitchSummary;
  readonly sources: readonly HaltableSource[];
  readonly sourcesMore: number;
  readonly onHalt: (target: Target) => void;
}) {
  const haltedVendorKeys = new Set(killSwitch.haltedVendors.map(eventTriggerVendorKey));
  const haltedSourceRefs = new Set(killSwitch.haltedSources);
  const sourceVendors = [...new Set(sources.map((s) => eventTriggerVendorKey(s.vendor)).filter((v) => v !== ""))];
  // A record-only vendor has no vendor switch, so it is never listed as "on".
  const recordOnly = sourceVendors.filter((v) => RECORD_ONLY_SOURCE_VENDORS.includes(v));
  const vendors = sourceVendors.filter((v) => !RECORD_ONLY_SOURCE_VENDORS.includes(v) && !haltedVendorKeys.has(v));
  const refs = [...new Set(sources.map((s) => s.sourceRef))].filter((r) => r.trim() !== "" && !haltedSourceRefs.has(r));
  if (vendors.length === 0 && refs.length === 0 && recordOnly.length === 0) return null;
  const shownVendors = vendors.slice(0, HALT_ROWS_CAP);
  const shownRefs = refs.slice(0, HALT_ROWS_CAP);
  const listsCapped = (killSwitch.haltedVendorsMore ?? 0) > 0 || (killSwitch.haltedSourcesMore ?? 0) > 0;
  return (
    <Box data-testid="kill-switch-halt-section">
      <Typography sx={{ ...TYPE.label, fontWeight: 600, color: m3.onSurface }}>Halt a switch that is on</Typography>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        {`${vendors.length} vendors and ${refs.length} sources are on, counted from the ${sources.length} enrolled event sources listed on this screen. A halt stops events of that vendor or source from starting a collection; scheduled collection continues.`}
      </Typography>
      {recordOnly.length > 0 ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="kill-switch-record-only-vendors">
          {`No trigger exists for ${recordOnly.map(eventSourceVendorLabel).join(", ")}: their events are recorded and start no collection, whatever a source switch says.`}
        </Typography>
      ) : null}
      {listsCapped ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
          The halted lists above are capped by the server, so a row below may already be halted.
        </Typography>
      ) : null}
      {shownVendors.map((vendor) => {
        const label = eventTriggerVendorLabel(vendor);
        return (
          <Stack key={`hv:${vendor}`} direction="row" alignItems="center" spacing={1} data-testid={`kill-switch-halt-vendor-${vendor}`}>
            <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>{`Vendor ${label}: on`}</Typography>
            <M3Button emphasis="text" onClick={() => onHalt({ level: "VENDOR", key: vendor, label, enabled: false })}>{`Halt vendor ${label}`}</M3Button>
          </Stack>
        );
      })}
      {vendors.length > shownVendors.length ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="kill-switch-halt-vendors-more">{moreCli(vendors.length - shownVendors.length)}</Typography>
      ) : null}
      {shownRefs.map((ref) => {
        const label = safeUnitDisplayName(ref);
        return (
          <Stack key={`hs:${ref}`} direction="row" alignItems="center" spacing={1} data-testid={`kill-switch-halt-source-${ref}`}>
            <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>{`Source ${label}: on`}</Typography>
            <M3Button emphasis="text" onClick={() => onHalt({ level: "EVENT_SOURCE", key: ref, label, enabled: false })}>{`Halt source ${label}`}</M3Button>
          </Stack>
        );
      })}
      {refs.length > shownRefs.length || sourcesMore > 0 ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="kill-switch-halt-sources-more">
          {moreCli(refs.length - shownRefs.length + Math.max(sourcesMore, 0))}
        </Typography>
      ) : null}
    </Box>
  );
}

/**
 * Kill-switch controls (PO record 2026-11-26 Q6 safeguard 4), shown only to a session the server lets write: the global
 * switch and the vendor / source switches the summary lists as halted, plus a halt row for each vendor and source still on. A change is never applied on the click: it goes
 * through a confirm dialog with a required reason, and the page re-reads the status afterwards.
 */
export function EventTriggerKillSwitchControls({ killSwitch, sources = [], sourcesMore = 0, onChanged }: {
  readonly killSwitch: EventTriggerKillSwitchSummary;
  /** The enrolled sources of the status; the halt rows are derived from them. */
  readonly sources?: readonly HaltableSource[];
  /** Enrolled sources the server left out of the capped list. */
  readonly sourcesMore?: number;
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
        {killSwitch.failClosedUnknown ? null : <HaltSection killSwitch={killSwitch} sources={sources} sourcesMore={sourcesMore} onHalt={setTarget} />}
      </Stack>
      {target ? <ConfirmDialog target={target} onClose={() => setTarget(null)} onChanged={() => { setTarget(null); onChanged?.(); }} /> : null}
    </Card>
  );
}

import { Box, Chip, Typography } from "@mui/material";
import type { CpFailoverSummary } from "../../auth/adminApi";
import { Ts } from "../../ui-kit/States";
import { m3 } from "../../theme/m3Theme";
import { pairClaimAge } from "../../ui-kit/time";

const STATE_WORD = { HEALTHY: "Pair healthy", DEGRADED: "Pair degraded", UNKNOWN: "Pair state unknown" } as const;
const REASON_WORD: Record<string, string> = {
  MEMBER_FAILED: "A member reports it has failed",
  ROLES_NOT_COMPLEMENTARY: "Both members report the same role",
  ROLE_NOT_OBSERVED: "A member's role has not been observed",
  ROLE_NOT_RECOGNISED: "A member reports a role this view does not recognise",
  PAIR_INCOMPLETE: "The pair does not have two enrolled members",
};

/** One short sentence per configuration-sync reason code the readiness checks and this view use; any other code prints as itself. */
const SYNC_REASON_WORD: Record<string, string> = {
  NO_READINESS_EVIDENCE: "no readiness run has read it yet",
  NOT_COLLECTED: "not collected for this pair",
  READINESS_NOT_READABLE: "the stored readiness run could not be read",
  SYNC_NOT_PROVEN: "the readiness check did not prove it either way",
  SYNC_DONE: "the configuration sync is done",
  SYNC_SKIPPED_CONFIG_MATCH: "the sync was skipped because the configurations match",
  SYNC_NOT_DONE: "a configuration sync is not done",
  CONFIGURATION_STATE_MISSING: "a member's configuration state was not read",
  SYNC_STATE_NOT_RECOGNISED: "the sync state was not recognised",
  CONFIGURATION_STATUS_MISSING: "a member's configuration status was not reported",
  CHECKSUM_NOT_READ: "the configuration checksums were not read",
  CHECKSUM_NOT_RECOGNISED: "the configuration checksums were not recognised",
  CHECKSUM_DIFFERS: "the configuration checksums differ",
  HA_STATUS_NOT_RECOGNISED: "the HA status was not recognised",
  MEMBERS_NOT_RESOLVED: "the members could not be resolved",
};
const SYNC_BASIS_WORD = { BOTH_MEMBERS: "both members' own state", PRIMARY_REPORT: "as the primary reports" } as const;

/** Role words as the vendor says them; a missing role is "Unknown", never filled in from the other member. */
export function haRoleWord(role: string | null | undefined): string {
  const r = (role ?? "").trim().toLowerCase();
  return !r || r === "unknown" ? "Unknown" : r.charAt(0).toUpperCase() + r.slice(1);
}

/** The member's display name: the masked label when the server sent one, else the observed hostname. */
function memberName(row: CpFailoverSummary, deviceId: string): string {
  const masked = (row as { maskedMembers?: Array<{ device_id: string; maskedLabel: string }> }).maskedMembers?.find(m => m.device_id === deviceId);
  return masked?.maskedLabel ?? row.members?.find(m => m.device_id === deviceId)?.hostname ?? "Unknown member";
}

/** The two vendors whose readiness rows carry a pair verdict (`haView`); Check Point and Palo Alto have their own member checks. */
export const haPairVendor = (vendor: string | null | undefined): boolean => vendor === "cisco_asa" || vendor === "fortinet";

/**
 * The pair verdict of a Cisco ASA or FortiGate row: the stored pair facts when the server sent them, else an UNKNOWN chip that
 * says the facts were not reported. Never HEALTHY without facts (pair existence != pair health). `compact` leaves the member
 * names out, for a table row that already names its members. Check Point and Palo Alto draw nothing.
 */
export function HaPairVerdict({ row, vendor, compact = false }: { row?: CpFailoverSummary; vendor?: string | null; compact?: boolean }) {
  if (!haPairVendor(row?.vendor ?? vendor)) return null;
  if (row?.haView) return <HaPairLine row={row} compact={compact} />;
  return <Box data-ha-pair={row?.vendor ?? vendor} data-ha-pair-unreported sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
    <Chip size="small" label={STATE_WORD.UNKNOWN} sx={{ bgcolor: m3.scHigh, color: m3.onSurfaceVar }} />
    <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>The stored pair facts were not reported for this row; nothing is assumed healthy.</Typography>
  </Box>;
}

/** Members with roles, pair state and sync state for a Cisco ASA failover pair or FortiGate HA cluster; presentation only. */
export function HaPairLine({ row, compact = false }: { row: CpFailoverSummary; compact?: boolean }) {
  const view = row.haView;
  if (!view) return null;
  const tone = view.state === "HEALTHY" ? { bg: m3.successContainer, ink: m3.onSuccessContainer }
    : view.state === "DEGRADED" ? { bg: m3.errorContainer, ink: m3.onErrorContainer } : { bg: m3.scHigh, ink: m3.onSurfaceVar };
  return <Box data-ha-pair={view.vendor} sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
    <Chip size="small" label={STATE_WORD[view.state]} title={view.reason ? REASON_WORD[view.reason] ?? view.reason : undefined}
      sx={{ bgcolor: tone.bg, color: tone.ink }} />
    {!compact && view.members.map(m => <Typography key={m.device_id} variant="body2" data-ha-member={m.device_id}>
      {memberName(row, m.device_id)}: {haRoleWord(m.role)}{m.pairClaim && ` · ${pairClaimAge(m.pairClaim)}`}</Typography>)}
    <HaSyncSentence view={view} />
    {view.reason && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{REASON_WORD[view.reason] ?? view.reason}</Typography>}
  </Box>;
}

/** The configuration-sync sentence; its own tone, never merged with the pair-state chip, and always with the age of the run it came from. */
function HaSyncSentence({ view }: { view: NonNullable<CpFailoverSummary["haView"]> }) {
  const sync = view.sync;
  const reason = view.syncReason ? SYNC_REASON_WORD[view.syncReason] ?? view.syncReason : null;
  const basis = view.syncBasis ? SYNC_BASIS_WORD[view.syncBasis] : null;
  const color = sync === "NOT_IN_SYNC" ? m3.onErrorContainer : undefined;
  const head = sync === "IN_SYNC" ? "Configuration sync: in sync" : sync === "NOT_IN_SYNC" ? "Configuration sync: NOT in sync" : "Configuration sync: unknown";
  return <Typography variant="caption" data-ha-sync={sync} title={view.syncReason ?? undefined}
    sx={sync === "NOT_IN_SYNC" ? { color, bgcolor: m3.errorContainer, px: 0.75, borderRadius: 1 } : undefined}>
    {head}
    {view.syncObservedAt && sync !== "UNKNOWN" && <> · as of <Ts at={view.syncObservedAt} /></>}
    {reason && <> · {reason}</>}
    {basis && <> · {basis}</>}
    {view.syncObservedAt && sync === "UNKNOWN" && <> · readiness run <Ts at={view.syncObservedAt} /></>}
  </Typography>;
}

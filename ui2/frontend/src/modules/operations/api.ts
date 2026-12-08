/**
 * Operations (failover, diagnostics, scripts, static routes, support bundles, system logs, SNMP): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import {
  call, fetchWithTimeout, lastResponseMasked, maskingEpoch, noteMasking, withTimeout, type ApiError,
  type BusinessHoursAckScope
} from "../../auth/apiClient";

export interface DiagnosticTarget {
  readonly deviceId: string;
  readonly target: string;
  readonly vendor: string;
  readonly cluster?: string | null;
  readonly virtualSystems?: readonly string[];
  readonly commands: ReadonlyArray<{ gate_id: string; command_template: string; description?: string; timeout_s: number; runnable: boolean }>;
}

export function listFmgDiagnosticTargets(): Promise<{ targets: DiagnosticTarget[]; canExecute: boolean }> {
  return call("/api/v2/diagnostics/targets", "GET");
}

export interface DiagnosticHistoryRow {
  jobId: string; targetDeviceId: string; target: string; command: string; actor: string;
  submittedAt: string; state: string; exitStatus: number | null;
  description?: string; startedAt?: string | null; finishedAt?: string | null; durationMs?: number | null;
}

export function diagnosticHistory(deviceId: string, page: number, sort = "", order = ""): Promise<{ runs: DiagnosticHistoryRow[] }> {
  const sortQuery = sort ? `&sort=${encodeURIComponent(sort)}${order ? `&order=${encodeURIComponent(order)}` : ""}` : "";
  return call(`/api/v2/diagnostics/history?page=${page}${deviceId ? `&device_id=${encodeURIComponent(deviceId)}` : ""}${sortQuery}`, "GET");
}

export function runDiagnostic(deviceId: string, gateId: string, parameter: string | undefined, requestId: string): Promise<{ job_id: string }> {
  return call("/api/v2/diagnostics", "POST", { device_id: deviceId, gate_id: gateId,
    ...(parameter === undefined ? {} : { parameter }), request_id: requestId });
}

export interface DiagnosticResult extends DiagnosticHistoryRow {
  readonly queuePosition?: number | null;
  readonly terminalReason?: string | null;
  readonly output: string | null;
  readonly masked: boolean;
  readonly legacySummary: boolean;
  readonly jobId: string;
  readonly targetDeviceId: string;
  readonly port: string;
  readonly state: string;
  readonly statusToken: "UP" | "DOWN" | "OTHER" | "ABSENT" | null;
  readonly statusPresent: boolean;
  readonly lineCount: number | null;
  readonly shapeId: string | null;
  readonly maskedOutput: string | null;
}

export function getFmgDiagnostic(jobId: string): Promise<DiagnosticResult> {
  return call(`/api/v2/diagnostics/${encodeURIComponent(jobId)}`, "GET");
}

export type CpFailoverState = "PLANNED" | "PRECHECK" | "FAILING_OVER" | "SWITCHED" | "POSTCHECK" | "RETURNING" | "DONE" | "STOPPED";

export type CpFailoverCheckStatus = "PASS" | "FAIL" | "UNKNOWN" | "WARN" | "NOT_EVALUATED";

export interface ReadinessMember { device_id: string; hostname: string | null; ha_role: string | null }

export interface CpFailoverUnit { maskedName?: string; maskedMembers?: Array<Omit<ReadinessMember, "hostname"> & { maskedLabel: string }>; masked?: boolean; members?: ReadinessMember[]; unitId: string; clusterId: string; cluster_member_ref: string; vendor?: "check_point" | "palo_alto" | "cisco_asa" | "fortinet"; virtual_system?: string;
  /** VSX: the chassis and each Virtual System are separate units; the chassis is listed first (VSX_CHASSIS_FAILOVER_UNIT_2026_10_23.md). */
  unitKind?: "CLUSTER" | "VSX_CHASSIS" | "VIRTUAL_SYSTEM";
  /** Set when the server offers no failover for this unit (a VSX chassis whose mode is unknown); approvals and starts are refused with this code. */
  failoverRefusal?: string | null;
  /** VSX chassis (PO_DECISION_RECORD_2026_11_23_VSX_VS0_INDEPENDENT.md): VS0 and every VS are independent units. The VS0 mode
   * of its latest readiness; `chassisAction` FAILOVER = "Fail over VS0" (HA or VSLS mode; null while the mode is unknown);
   * `chassisStartRefusal` why a VS0 start would be refused now (the chassis's own readiness); `sequenceAction` the optional
   * "Fail over all virtual systems" (one VS run after another) and `sequenceStartRefusal` why it would be refused now (a VS
   * not ready); the latest such sequence. */
  chassisMode?: "HA" | "VSLS" | "UNKNOWN"; chassisAction?: "FAILOVER" | null;
  chassisStartRefusal?: string | null; sequenceAction?: "FAILOVER_ALL_VIRTUAL_SYSTEMS" | null; sequenceStartRefusal?: string | null;
  sequence?: CpFailoverSequence;
  canApprove: boolean; canStart: boolean; canSchedule: boolean; canRunReadiness?: boolean; mode?: string; recoveryMode?: "ACTIVE_UP" | "PRIMARY_UP" | "UNKNOWN"; refusalReason?: string | null; readinessObservedAt?: string | null;
  /** Palo Alto units only: the server's config-sync facts (PAN_CONFIG_SYNC_REMEDIATION_2026_10_24.md §6). */
  configSync?: PanConfigSyncFacts;
  /**
   * FortiGate units only (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md): true while the server offers the failover
   * itself (readiness on, the execution switch ON, the global mutation switch on); absent or false = readiness only.
   */
  executionOffered?: boolean }

export type PanConfigSyncState = "QUEUED" | "READING_STATE" | "SYNCING" | "DONE" | "STOPPED";

/** One configuration sync request and its end; opaque member ids only. */
export interface PanConfigSyncRecord { syncId: string; state: PanConfigSyncState; outcome: string | null; deviceStatus: "success" | "error" | null;
  sourceRef: string; targetRef: string; requestedAt: string; startedAt: string | null; finishedAt: string | null; mutationPossible: boolean;
  readinessRunId: string | null; readinessRefusal: string | null }

/**
 * `offered`: the newest readiness recorded check 4 (Configuration sync) FAIL. `canRun`: the server offers this session the
 * button. `refusal`: why the server would refuse now (the button is then disabled with it). The UI decides nothing itself.
 */
export interface PanConfigSyncFacts { offered: boolean; canRun: boolean; refusal: string | null; sourceRef: string | null; targetRef: string | null;
  readinessObservedAt: string | null; readinessOutcome?: "PASS" | "FAIL" | "IN_PROGRESS" | "UNKNOWN" | null; settling?: boolean; latest: PanConfigSyncRecord | null }

export interface ReadinessCheck { device_id?: string; checkNo: number; title: string; member: string; result: CpFailoverCheckStatus; summary: string; blocking: boolean;
  /** The stored derived evidence (an object from the summary, a JSON string from a run detail) and its observation time. */
  derived?: unknown; observedAt?: string;
  /** Palo Alto check 4 with config sync off on a member: this row's own member state; absent on older evidence. */
  memberSync?: "off" | "on" | "unknown" }

/** One "Fail over all virtual systems" sequence of a VSLS chassis; opaque references and VSIDs only. */
export interface CpFailoverSequence { sequenceId: string; state: "RUNNING" | "DONE" | "STOPPED"; outcome: string | null; total: number;
  started: number; vsIds: string[]; currentRunId: string | null; failedVsId: string | null; requestedAt: string; finishedAt: string | null }

export interface HaPairViewFacts { vendor: string; state: "HEALTHY" | "DEGRADED" | "UNKNOWN"; reason: string | null;
  sync: "IN_SYNC" | "NOT_IN_SYNC" | "UNKNOWN"; syncReason: string | null; syncObservedAt?: string | null;
  syncBasis?: "BOTH_MEMBERS" | "PRIMARY_REPORT" | null; members: Array<{ device_id: string; role: string }> }

export interface CpFailoverSummary extends Pick<CpFailoverUnit, "unitId" | "clusterId" | "cluster_member_ref" | "vendor" | "virtual_system" | "members" | "masked" | "mode" | "refusalReason" | "readinessObservedAt" | "unitKind" | "failoverRefusal" | "configSync" | "chassisMode" | "chassisAction" | "sequenceAction" | "executionOffered"> {
  activeWindow: boolean; lastRunState: string | null; lastRunOutcome: string | null; lastRunAt: string | null; canRunReadiness: boolean;
  /** False for a listed pair whose vendor has no readiness yet (Cisco ASA while its readiness switch is off): shown, never run. */
  readinessAvailable?: boolean;
  /**
   * The platform's two readiness switches by vendor id (ids and booleans only), the reason a Cisco ASA or FortiGate pair has no
   * readiness. Absent when the server could not read them: that is "unknown", never "off".
   */
  readinessSwitches?: { cisco_asa?: boolean; fortinet?: boolean };
  /** Cisco ASA / FortiGate pairs only: the stored HA roles in cluster-view form; `sync` comes from the latest stored readiness run's Configuration sync check. */
  haView?: HaPairViewFacts;
  readiness: { status: "READY" | "NOT_READY" | "UNKNOWN"; observedAt: string; failedCheck: string; stopCode?: string; checks: Array<ReadinessCheck & { status: CpFailoverCheckStatus; derived: Record<string, unknown> }> } | null;
}

export interface CpFailoverApproval { approvalId: string; windowFrom: string; windowUntil: string; reason: string; revokedAt: string | null; requestId?: string; revision?: number; policy?: "ADMIN_SINGLE" | "OPERATION_ADMIN_TWO_PERSON"; approved?: boolean; executionNonce?: string; canStart?: boolean; canApprove?: boolean }

export interface CpFailoverRun {
  runId: string; approvalId: string; scheduledFor: string; state: CpFailoverState; step: string;
  outcome: string | null; failedCheck: string | null; message: string | null; steps: string[]; kind?: "FAILOVER" | "READINESS";
  mutationPossible?: boolean | null; incidentRef?: string | null; lastConfirmedRoles?: Record<string, string>;
  /**
   * Check Point FAILOVER runs: the stored facts of the run's resume, once one exists (the list carries these only; the detail
   * carries the whole block, see {@link CpFailoverRunDetail}).
   */
  resume?: CpFailoverResumeFacts | CpFailoverResume;
}

/** EXPIRED: a request that never started and outlived its 30 minutes (contract §2.1 row 12); terminal, spent. */
export type CpFailoverResumeState = "PENDING_APPROVAL" | "QUEUED" | "READING_STATE" | "RETURNING" | "POST_RETURN" | "DONE" | "STOPPED" | "EXPIRED";

/** What the history line is built from (contract §4.3): stored facts of the resume; principals are USR- tokens in the masked view. */
export interface CpFailoverResumeFacts {
  state?: CpFailoverResumeState; step?: string; outcome?: string | null; message?: string | null; requestedAt?: string;
  /** Who asked for the resume; null when not recorded. */
  initiatedBy?: string | null;
  /** Who approved it; null when nobody did (single-admin policy, or still pending). */
  approvedBy?: string | null;
  /** When the resume ended; null while it has not. */
  finishedAt?: string | null;
}

/** The server's resume verdict for a stopped run and, once requested, the resume's own state. Opaque member refs only. */
export interface CpFailoverResume extends CpFailoverResumeFacts {
  eligible: boolean; refusal: string | null; canResume: boolean; businessHoursInside: boolean; businessHours: string;
  resumeId?: string; failedCheck?: string | null;
  policy?: "ADMIN_SINGLE" | "OPERATION_ADMIN_TWO_PERSON"; expiresAt?: string;
  businessHoursAcknowledged?: boolean; approved?: boolean; formerActiveRef?: string; peerRef?: string; canApprove?: boolean;
}

/** Workers write "post_return" for the checks after the return step; "final" is the older name, still accepted. */
export interface CpFailoverCheck extends ReadinessCheck { phase: "pre" | "post" | "post_return" | "final"; device_id: string; hostname: string | null; cluster_member_ref: string; checkNo: 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16; status: CpFailoverCheckStatus; derived: string; observedAt: string }

export interface CpFailoverRunDetail extends CpFailoverRun {
  checks: CpFailoverCheck[];
  /** Check Point FAILOVER runs only: "Resume return step" (CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md §6). */
  resume?: CpFailoverResume;
}

/** Cisco ASA has the read endpoints and the readiness request only (PO_DECISION_REQUEST_2026_11_13_ASA_FAILOVER_READINESS.md). */
/** FortiGate likewise, plus the Palo Alto write flow while its execution switch is on (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md). */
const failoverPath = (vendor?: string) => vendor === "palo_alto" ? "/api/v2/pan-failover" : vendor === "cisco_asa" ? "/api/v2/asa-failover" : vendor === "fortinet" ? "/api/v2/fgt-failover" : "/api/v2/cp-failover";

const cpQuery = (unit: CpFailoverUnit) => `clusterId=${encodeURIComponent(unit.clusterId)}&unitId=${encodeURIComponent(unit.unitId)}`;

/** By a member's device id; display names are masked by the server for aiview. */
export const listCpFailoverUnits = (memberDeviceId: string, vendor?: string) => call<CpFailoverUnit[]>(`${failoverPath(vendor)}/units?memberDeviceId=${encodeURIComponent(memberDeviceId)}`, "GET");

export const listCpFailoverSummary = () => call<CpFailoverSummary[]>("/api/v2/cp-failover/summary", "GET");

export const listCpFailoverApprovals = (unit: CpFailoverUnit) => call<CpFailoverApproval[]>(`${failoverPath(unit.vendor)}/approvals?${cpQuery(unit)}`, "GET");

export const listCpFailoverRuns = (unit: CpFailoverUnit) => call<CpFailoverRun[]>(`${failoverPath(unit.vendor)}/runs?${cpQuery(unit)}`, "GET");

export const getCpFailoverRun = (runId: string, vendor?: string) => call<CpFailoverRunDetail>(`${failoverPath(vendor)}/runs/${encodeURIComponent(runId)}`, "GET");

/** `operation`: omitted for the unit's own failover (a VSX chassis's VS0 run); FAILOVER_ALL_VIRTUAL_SYSTEMS for the chassis sequence. */
export const approveCpFailover = (unit: CpFailoverUnit, from: string, until: string, reason: string, requestId: string,
  operation?: CpFailoverOperation) =>
  call<CpFailoverApproval>(`${failoverPath(unit.vendor)}/approvals`, "POST", { clusterId: unit.clusterId, unitId: unit.unitId, windowFrom: from, windowUntil: until, reason, requestId,
    ...(operation && operation !== "FAILOVER" ? { operation } : {}) });

export type CpFailoverOperation = "FAILOVER" | "FAILOVER_ALL_VIRTUAL_SYSTEMS";

export const secondApproveCpFailover = (unit: CpFailoverUnit, requestId: string, revision: number) =>
  call<CpFailoverApproval>(`${failoverPath(unit.vendor)}/approvals/${encodeURIComponent(requestId)}/approve`, "POST", { clusterId: unit.clusterId, unitId: unit.unitId, revision });

/** Why a withdrawal did not happen (an older server sends no `reason`): the server refuses once a run or a sequence started. */
export type CpFailoverRevokeReason = "REVOKED" | "ALREADY_REVOKED" | "ALREADY_USED" | "NOT_FOUND";
/** Withdraw a request that has not started a run; `revoked: false` = it was already withdrawn, used or unknown (`reason` says which). */
export const revokeCpFailoverApproval = (unit: CpFailoverUnit, approvalId: string) =>
  call<{ revoked: boolean; reason?: CpFailoverRevokeReason }>(`${failoverPath(unit.vendor)}/approvals/${encodeURIComponent(approvalId)}/revoke`, "POST", {});

export const startCpFailover = (unit: CpFailoverUnit, binding: { requestId: string; revision: number; executionNonce: string; warningConfirmed: true }) =>
  call<{ runId: string }>(`${failoverPath(unit.vendor)}/runs`, "POST", { clusterId: unit.clusterId, unitId: unit.unitId, scheduledFor: null, ...binding });

/** {@code scope}: only the bulk readiness run passes one, so its units share one business-hours confirmation. */
export const runCpFailoverReadiness = (unit: Pick<CpFailoverUnit, "clusterId" | "unitId" | "vendor">, scope?: BusinessHoursAckScope) =>
  call<{ runId: string }>(`${failoverPath(unit.vendor)}/units/${encodeURIComponent(unit.unitId)}/readiness`, "POST",
    { clusterId: unit.clusterId, unitId: unit.unitId }, scope);

/** Request "Resume return step" for a stopped Check Point run; the actor is the session, never the body. */
export const resumeCpFailoverReturn = (runId: string, expectedIncidentId: string, reason: string, businessHoursAck: boolean) =>
  call<{ runId: string; resumeId: string; state: "QUEUED" | "PENDING_APPROVAL" }>(`/api/v2/cp-failover/runs/${encodeURIComponent(runId)}/resume-return`,
    "POST", { expectedIncidentId, reason, businessHoursAck });

/** A second, distinct administrator approves a pending two-person resume. */
export const approveCpFailoverResume = (runId: string, resumeId: string, businessHoursAck: boolean) =>
  call<{ runId: string; resumeId: string; state: "QUEUED" }>(`/api/v2/cp-failover/runs/${encodeURIComponent(runId)}/resume-return/approve`,
    "POST", { resumeId, businessHoursAck });

/** Palo Alto only: sync the running configuration from the named active member to the named passive one. */
export const requestPanConfigSync = (unit: Pick<CpFailoverUnit, "clusterId" | "unitId">, sourceDeviceId: string, targetDeviceId: string) =>
  call<PanConfigSyncRecord>(`/api/v2/pan-failover/units/${encodeURIComponent(unit.unitId)}/config-sync`, "POST",
    { clusterId: unit.clusterId, sourceDeviceId, targetDeviceId });

export const getPanConfigSync = (syncId: string) =>
  call<PanConfigSyncRecord>(`/api/v2/pan-failover/config-syncs/${encodeURIComponent(syncId)}`, "GET");

/** One open failover incident, or a stopped run whose unresolved send blocks every failover in the estate. */
export interface FailoverIncident {
  incidentRef: string; clusterId: string; unitId: string; cluster_member_ref: string; maskedName?: string;
  vendor?: string | null; reason: string; openedAt: string; incidentActive: boolean; blocksEstate: boolean;
  unresolvedSends: number; members: Array<{ device_id: string }>;
}

export interface FailoverIncidents { canRelease: boolean; roleNote: string | null; incidents: FailoverIncident[] }

export const listFailoverIncidents = () => call<FailoverIncidents>("/api/v2/cp-failover/incidents", "GET");

/** security_admin only; the server takes the actor from the session, the body carries the reason only. */
export const releaseFailoverIncident = (incidentRef: string, reason: string) =>
  call<{ incidentRef: string; status: string }>(`/api/v2/cp-failover/runs/${encodeURIComponent(incidentRef)}/incident/release`, "POST", { reason });

// ---------------------------------------------------------------------------------------------------------------
// System logs, phase B read side (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 14). The server decides what a session
// may see: `can_view_unmasked` is a flag the server computes, and every text page says whether it was masked.
// ---------------------------------------------------------------------------------------------------------------

export interface SystemLogSource {
  readonly source_key: string;
  /** OK, BACKLOG, GAP, UNKNOWN, or another outcome word (ABSENT, UNSUPPORTED, TOO_LARGE, STORAGE_REFUSED). */
  readonly status: string;
  readonly last_outcome: string | null;
  readonly last_run_at: string | null;
  readonly last_job_id: string | null;
  readonly last_bytes_read: number | null;
  readonly last_bytes_stored: number | null;
  readonly pending_bytes: number;
  readonly fast_rotating: boolean;
  readonly retention_horizon_seconds: number | null;
  readonly cursor: { readonly offset_bytes: number | null; readonly device_epoch_at_read: number | null; readonly pan_last_receive_time: string | null; readonly updated_at: string | null } | null;
  readonly stored: { readonly chunks: number; readonly bytes: number; readonly lines: number; readonly newest_chunk_at: string | null };
}

export interface SystemLogSources {
  readonly device_id: string;
  /**
   * `DISABLED_ON_MANAGEMENT` and `VENDOR_UNSUPPORTED` are answers (200, no sources, with `code` and `message`), not
   * errors: the device is not one the collection covers. A GET never answers 409 for that.
   */
  readonly collection_state: "NO_COLLECTION_YET" | "COLLECTED" | "DISABLED_ON_MANAGEMENT" | "VENDOR_UNSUPPORTED";
  /** Present with the two "does not apply" states: the stable code and a sentence. */
  readonly code?: string;
  readonly message?: string;
  readonly can_view_unmasked: boolean;
  readonly default_page_bytes: number;
  readonly max_page_bytes: number;
  readonly last_job: {
    readonly job_id: string;
    readonly at: string | null;
    readonly outcomes: Record<string, number>;
    readonly window_from: string | null;
    readonly window_to: string | null;
    readonly window_time_basis: string;
  } | null;
  readonly sources: readonly SystemLogSource[];
}

export interface SystemLogChunk {
  readonly chunk_id: string;
  readonly source_key: string;
  readonly job_id: string;
  readonly collected_at: string | null;
  readonly log_day: string;
  readonly start_offset: number;
  readonly end_offset: number;
  readonly bytes: number;
  readonly lines: number;
  readonly first_line_time: string | null;
  readonly last_line_time: string | null;
  readonly line_time_basis: string;
  readonly redaction_count: number;
  readonly redaction_rule_set: string | null;
  readonly flags: readonly string[];
  readonly stored_bytes: number;
  readonly outcome: string | null;
  readonly pruned: boolean;
  readonly prune_reason: string | null;
}

export interface SystemLogChunks {
  readonly device_id: string;
  readonly source: string | null;
  readonly day: string | null;
  readonly truncated: boolean;
  readonly chunks: readonly SystemLogChunk[];
}

export interface SystemLogGap {
  readonly gap_id: string;
  readonly device_id: string;
  readonly source_key: string;
  readonly job_id: string;
  readonly kind: string;
  readonly known_lost_bytes: number;
  readonly pending_bytes: number;
  readonly extent_unknown: boolean;
  readonly window_start_epoch: number | null;
  readonly window_end_epoch: number | null;
  readonly recorded_at: string | null;
}

export interface SystemLogCrashFile {
  readonly entry_id: string;
  readonly device_id: string;
  readonly directory: string;
  readonly process: string;
  readonly size: number;
  readonly mtime_epoch: number;
  readonly state: "NEW" | "PRESENT" | "PRESENT_BEFORE_MONITORING" | "REMOVED";
  readonly first_seen_at: string | null;
  readonly removed_at: string | null;
}

export interface SystemLogCrashFiles {
  readonly device_id: string | null;
  readonly new_window_days: number;
  readonly counts: Record<string, number>;
  readonly truncated: boolean;
  readonly files: readonly SystemLogCrashFile[];
  readonly alerts: readonly { readonly alert_id: string; readonly process: string; readonly file_count: number; readonly newest_mtime_epoch: number; readonly recorded_at: string | null }[];
}

export interface SystemLogHcpFile {
  readonly file_id: string;
  readonly name_time: string | null;
  readonly size: number;
  readonly mtime_epoch: number;
  readonly status: string;
  readonly flags: readonly string[];
  readonly collected_at: string | null;
  readonly expires_at: string | null;
  readonly pruned: boolean;
  readonly stored_bytes: number;
  /** LISTED | PRUNED | CORRUPT | UNREADABLE | NOT_LISTED_BOUND; absent on an older answer. */
  readonly member_listing_state?: string;
  /** Only for UNREADABLE: STORE_UNAVAILABLE, ARTEFACT_MISSING, ARTEFACT_UNREADABLE, ARCHIVE_UNREADABLE, MASKING_UNAVAILABLE. */
  readonly member_listing_code?: string | null;
  /** All members of a LISTED archive; null for every other state. */
  readonly member_count?: number | null;
  /** At most 200 members of a LISTED archive; the name is already masked by the server. */
  readonly members?: readonly SystemLogHcpMember[];
  /** Members beyond the cap, not returned. */
  readonly members_truncated?: number;
  /** Members whose name could not be masked; never returned raw. */
  readonly members_dropped?: number;
}

/** One masked member of a stored HCP archive (name, type and size only; never content). */
export interface SystemLogHcpMember {
  readonly name: string;
  /** file | dir | symlink | other */
  readonly type: string;
  readonly size: number;
}

export interface SystemLogHcp {
  readonly device_id: string;
  /** LISTED, PARTIAL (a file was unreadable or not listed) or NOT_AVAILABLE (the device-gate paths, no files). */
  readonly member_listing: string;
  readonly files: readonly SystemLogHcpFile[];
}

/** One member-name class of a Spike Detective data directory (a class, never a name). */
export interface SystemLogSpikeMemberClass {
  readonly type: string;
  readonly class: string;
  readonly count: number;
  readonly bytes: number;
  readonly fetched: number;
}

export interface SystemLogSpikeDirectory {
  readonly directory_id: string;
  readonly name_class: string;
  readonly mtime_epoch: number;
  /** COLLECTED, NOTHING_TO_FETCH, TOO_LARGE, NAME_REJECTED or ABSENT (baseline rows are only counted). */
  readonly state: string;
  readonly member_count: number;
  readonly fetched_files: number;
  readonly member_bytes: number;
  readonly fetched_bytes: number;
  readonly member_classes: readonly SystemLogSpikeMemberClass[];
  readonly recorded_at: string | null;
  readonly expires_at: string | null;
  readonly pruned: boolean;
  readonly stored_bytes: number | null;
}

export interface SystemLogSpikeData {
  readonly device_id: string;
  readonly enabled: boolean;
  readonly retention_days?: number;
  /** Directory rows per state, BASELINE ("present before monitoring") included. */
  readonly counts: Record<string, number>;
  readonly truncated?: boolean;
  readonly directories: readonly SystemLogSpikeDirectory[];
}

export interface SystemLogTextPage {
  readonly text: string;
  /** The masked projection of `text` on an unmasked page, so a pseudonym filter still finds and highlights the real line; null on a masked page. */
  readonly masked_text?: string | null;
  /** What the server did, from its own header: never what the browser asked for. */
  readonly masked: boolean;
  readonly source: string;
  readonly offset: number;
  readonly next_offset: number;
  readonly eof: boolean;
  readonly lines: number;
  /** The masking rule set a masked page went through (`X-Syslog-Mask-Rules`, e.g. `logmask-v5`); null when unmasked or not sent. */
  readonly mask_rules: string | null;
}

const syslogBase = (deviceId: string) => `/api/v2/system-logs/${encodeURIComponent(deviceId)}`;

export const getSystemLogSources = (deviceId: string) => call<SystemLogSources>(`${syslogBase(deviceId)}/sources`, "GET");

export function getSystemLogChunks(deviceId: string, source?: string, day?: string): Promise<SystemLogChunks> {
  const q = new URLSearchParams();
  if (source) q.set("source", source);
  if (day) q.set("day", day);
  const qs = q.toString();
  return call<SystemLogChunks>(`${syslogBase(deviceId)}/chunks${qs ? `?${qs}` : ""}`, "GET");
}

export const getSystemLogGaps = (deviceId: string) =>
  call<{ readonly device_id: string | null; readonly truncated: boolean; readonly gaps: readonly SystemLogGap[] }>(
    `/api/v2/system-logs/gaps?deviceId=${encodeURIComponent(deviceId)}`, "GET");

export const getSystemLogCrashFiles = (deviceId: string) =>
  call<SystemLogCrashFiles>(`/api/v2/system-logs/crash-files?deviceId=${encodeURIComponent(deviceId)}`, "GET");

export const getSystemLogHcp = (deviceId: string) => call<SystemLogHcp>(`${syslogBase(deviceId)}/hcp`, "GET");

export const getSystemLogSpikeData = (deviceId: string) => call<SystemLogSpikeData>(`${syslogBase(deviceId)}/spike-data`, "GET");

// ---------------------------------------------------------------------------------------------------------------
// Log detection engine, phases P1 & P2 (`/api/v2/log-findings`, `/api/v2/config/log-detection`,
// docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9).
// Findings carry counts, device-local times, closed-vocabulary templates/labels and pointers; never a raw log line.
export type LogFindingSeverity = "CRITICAL" | "ATTENTION" | "INFO" | "UNKNOWN";

export type LogFindingLayerBKind = "NEW_ON_DEVICE" | "FLEET_RARE" | "RATE_SPIKE" | "SILENCE" | "BOOT_BURST" | (string & {});

export interface LogFindingLayerB {
  readonly template_id: string;
  /** Closed-vocabulary template text only (non-vocabulary words replaced by `<W>`, variables by typed placeholders). */
  readonly template_text: string;
  readonly kinds: readonly LogFindingLayerBKind[];
  readonly z: number | null;
  readonly baseline_median: number | null;
  readonly baseline_mad: number | null;
  readonly device_first_seen: string | null;
  readonly fleet_first_seen: string | null;
  readonly prevalence: string;
}

/**
 * The peer member's own count beside a finding on a cluster member (design section 9). Detail route only; a device that is no
 * cluster member has no `peer`. Never corroboration: one member's lines are one member's lines (AGENTS.md evidence laws).
 * `label` is the registry name, a pseudonym for the replay viewer; `device_ref` is an opaque device id.
 */
export type LogFindingPeerReason = "PEER_NOT_RESOLVED" | "PEER_AMBIGUOUS" | "PEER_COVERAGE_NOT_EVALUATED" | "PEER_NOT_INDEXED" | "PEER_READ_FAILED";

export interface LogFindingPeer {
  readonly device_ref: string | null;
  readonly label: string | null;
  readonly cluster_member_ref?: string | null;
  readonly source: string;
  readonly marker_id: string | null;
  /** Present on a layer B finding: the template compared under the same catalog version. */
  readonly template_id?: string;
  readonly day: string;
  readonly state: "COUNT" | "UNKNOWN";
  /** Only for COUNT: the peer's lines of the marker (or template) on its device-local day; 0 only where its coverage was evaluated. */
  readonly lines?: number;
  /** Only for UNKNOWN. */
  readonly reason?: LogFindingPeerReason | (string & {});
  readonly note: string;
}

export interface LogFindingSuppressionRef {
  readonly suppression_id: string;
  /** Operator free text (masked for aiview by the server). */
  readonly reason: string;
  readonly expires_at: string;
  /** The finding was also acknowledged on its own; revoking the suppression leaves that as it was. */
  readonly acknowledged: boolean;
}

/**
 * Who acknowledged a finding, when, and the optional note (design section 7.3); only on a finding read as ACKNOWLEDGED, and
 * absent or null when the stored row could not be read. `by` is the stored principal (a user token for aiview); `note` is
 * operator free text (masked for aiview by the server), null when none was written.
 */
export interface LogFindingAcknowledgement {
  readonly at: string | null;
  readonly by: string | null;
  readonly note: string | null;
}

export interface LogFinding {
  readonly finding_id: string;
  readonly device_id: string;
  readonly source_key: string;
  readonly phase?: string;
  readonly layer: string;
  readonly rule_id: string;
  readonly rule_version?: string;
  readonly kind: string;
  readonly marker_id: string;
  readonly key_token: string;
  readonly window_day: string;
  readonly window_start: string;
  readonly window_end: string;
  readonly time_basis: string;
  readonly severity: LogFindingSeverity;
  readonly severity_rule: string;
  readonly score: { readonly s: number; readonly r: number | null; readonly c: number | null; readonly score: number | null; readonly note: string };
  readonly layer_b?: LogFindingLayerB | null;
  readonly provenance: string;
  readonly counts: {
    readonly lines: number; readonly peak_bucket_lines: number; readonly history_days: number; readonly baseline_days: number;
    readonly presence_days: number; readonly cohort_devices: number; readonly prevalence_devices: number; readonly counts: string;
  };
  readonly chronic: boolean;
  readonly fleet_background: boolean;
  readonly labels: readonly string[];
  readonly incident_group: string;
  readonly coverage_state: string;
  readonly evidence_pointers: readonly { readonly chunk_id: string; readonly offset: number; readonly length: number }[];
  /**
   * Whether the evidence behind the finding can still be read (design section 8.5). EXPIRED: rolled up or removed by retention; the
   * counts above stay as stored. UNKNOWN: the store could not be read or shows neither evidence nor a roll-up; never an expiry.
   * Absent on an older server: read as AVAILABLE only where the pointers say so, never as expired.
   */
  readonly evidence_state?: "AVAILABLE" | "EXPIRED" | "UNKNOWN";
  readonly evidence_note?: string;
  readonly versions: {
    readonly masking_rule_set: string;
    readonly marker_list: string;
    readonly config: string;
    readonly catalog: string | null;
    readonly normaliser?: string | null;
  };
  readonly review_state: "OPEN" | "ACKNOWLEDGED" | "SUPPRESSED" | "CLOSED";
  /** The suppression that holds a SUPPRESSED finding (design section 7.3); null on every other finding. */
  readonly suppression?: LogFindingSuppressionRef | null;
  /** The newest acknowledgement of an ACKNOWLEDGED finding; null on every other finding (a reopened one shows none). */
  readonly acknowledgement?: LogFindingAcknowledgement | null;
  readonly review_at: string | null;
  readonly first_raised_at: string | null;
  readonly updated_at: string | null;
  /** The detail route only (`getLogFinding`), and only for a device that is a cluster member. */
  readonly peer?: LogFindingPeer;
}

/** Closed reason a layer B (P2) run is or is not active; unknown codes from a newer server stay displayable. */
export type LogP2Reason = "ACTIVE" | "P1_SWITCH_OFF" | "P2_SWITCH_OFF" | "NO_FROZEN_CATALOG" | (string & {});

/** The compact read-only engine readiness block of the findings and coverage answers: switches, active FROZEN catalog, analysed sources. */
export interface LogP2Status {
  readonly p1_enabled: boolean;
  readonly p2_enabled: boolean;
  readonly frozen_catalog_version: string | null;
  readonly template_count: number;
  readonly analysed_sources: readonly string[];
  readonly p2_reason: LogP2Reason;
}

export interface LogFindingEnvelope {
  readonly enabled: boolean;
  readonly shadow: boolean;
  readonly shadow_until: string | null;
  readonly phase: string;
  readonly layers: readonly string[];
  readonly p2_enabled?: boolean;
  /** Absent from a server that predates the readiness block (findings and coverage answers only). */
  readonly p2_status?: LogP2Status;
  readonly time_basis: string;
}

/** One evidence line of a scenario card: what is counted, and its value (design section 5). */
export interface LogScenarioCardLine {
  readonly label: string;
  readonly value: string;
}

/** A layer C scenario card of one device-day, derived by the server from the stored layer A findings (`card.memory.dimm`, `card.disk`). */
export interface LogScenarioCard {
  readonly card_id: string;
  readonly name: string;
  readonly device_id: string;
  readonly window_day: string;
  readonly state: "RAISED" | "NOT_EVALUATED";
  readonly severity: LogFindingSeverity | null;
  readonly severity_rule: string | null;
  readonly provenance: string;
  readonly labels: readonly string[];
  readonly evidence: readonly LogScenarioCardLine[];
  readonly action_text: string | null;
  readonly finding_ids: readonly string[];
  readonly review_state: string;
  readonly reason: string | null;
}

export interface LogFindingsAnswer extends LogFindingEnvelope {
  readonly device_id: string | null;
  readonly days: number;
  readonly truncated: boolean;
  readonly findings: readonly LogFinding[];
  /** Absent from a server that predates the cards. */
  readonly cards?: readonly LogScenarioCard[];
  /** False when the findings read reached its bound: a card may be missing or its counts partial. */
  readonly cards_complete?: boolean;
  readonly cards_counts?: string;
}

export interface LogCoverageSummary {
  readonly windows_total: number;
  readonly windows_evaluated: number;
  readonly by_state: Readonly<Record<string, number>>;
  readonly counts: string;
}

export interface LogCoverageAnswer extends LogFindingEnvelope {
  readonly device_id: string;
  readonly window_days: number;
  readonly summary: LogCoverageSummary;
  readonly sources: readonly (LogCoverageSummary & { readonly source_key: string })[];
  readonly windows: readonly { readonly source_key: string; readonly job_id: string; readonly window_day: string; readonly state: string; readonly reason: string; readonly history_days: number }[];
  /** The device timeline's boot anchors (device-local, labelled by `time_basis`); absent from a server that predates them. */
  readonly boot_anchors?: readonly LogBootAnchor[];
  /** What `boot_anchors` counts, as the server words it. */
  readonly boot_anchors_counts?: string;
  /** True when the server's read cap was reached: older anchors are not listed. */
  readonly boot_anchors_truncated?: boolean;
}

/** One stored `kern.boot` anchor: a device-local time (yyyy-MM-ddTHH:mm:ss) and its device-local day. Nothing else. */
export interface LogBootAnchor {
  readonly at: string;
  readonly day: string;
}

export interface LogFindingChipData {
  readonly device_id: string;
  readonly state: "FINDINGS" | "NO_FINDINGS" | "UNKNOWN";
  readonly severity: LogFindingSeverity | null;
  readonly count: number;
  readonly text: string;
  readonly coverage: LogCoverageSummary;
}

export interface LogFindingChipsAnswer extends LogFindingEnvelope {
  readonly window_days: number;
  readonly counts: string;
  readonly chips: readonly LogFindingChipData[];
  readonly truncated: boolean;
  readonly truncated_note?: string;
}

export const getLogFindings = (deviceId: string, days = 7) =>
  call<LogFindingsAnswer>(`/api/v2/log-findings?device_id=${encodeURIComponent(deviceId)}&days=${days}`, "GET");

export const getLogCoverage = (deviceId: string) =>
  call<LogCoverageAnswer>(`/api/v2/log-findings/coverage?device_id=${encodeURIComponent(deviceId)}`, "GET");

export const getLogFinding = (findingId: string) =>
  call<LogFindingEnvelope & { readonly finding: LogFinding }>(`/api/v2/log-findings/${encodeURIComponent(findingId)}`, "GET");

export const getLogFindingChips = () =>
  call<LogFindingChipsAnswer>("/api/v2/log-findings/chips", "GET");

export const acknowledgeLogFinding = (findingId: string, note?: string) =>
  call<LogFindingEnvelope & { readonly finding: LogFinding }>(
    `/api/v2/log-findings/${encodeURIComponent(findingId)}/acknowledge`, "POST", note ? { note } : {});

// Suppression of a finding rule on chosen devices (`/api/v2/log-suppressions`, design section 7.3).
export interface LogSuppression {
  readonly suppression_id: string;
  readonly rule_kind: "MARKER" | "TEMPLATE";
  readonly rule_key: string;
  /** DEVICES: `device_ids` lists 1 to 20 devices. COHORT: no devices; every device of `cohort_vendor` with log source `cohort_source_key`. */
  readonly scope?: "DEVICES" | "COHORT";
  readonly device_ids: readonly string[];
  readonly cohort_vendor?: string;
  readonly cohort_source_key?: string;
  /** "Cohort: Check Point, source cp messages" (closed words; no device name). */
  readonly cohort_label?: string;
  readonly state: "ACTIVE" | "EXPIRED" | "REVOKED";
  readonly reason: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly revoked_at: string | null;
  readonly revoke_reason: string | null;
}

/** The cohort a suppression of one device's finding would name (design 6.4: same vendor and same source). */
export interface LogCohortPreview {
  /** False when the device's vendor is not stored or no stored device of that vendor has coverage of the source. */
  readonly available: boolean;
  readonly vendor?: string;
  readonly vendor_words?: string;
  readonly source_key?: string;
  readonly source_words?: string;
  /** Stored devices of the vendor with log coverage of the source today. */
  readonly devices?: number;
  readonly counts?: string;
  readonly note?: string;
}

export interface LogSuppressionsAnswer {
  readonly suppressions: readonly LogSuppression[];
  /** Present when the request named a device and a source (see {@link getLogCohortPreview}). */
  readonly cohort_preview?: LogCohortPreview;
  readonly include: "active" | "expired";
  readonly counts: string;
  /** Whether this session may create and revoke; decided by the server, so no role is read here. */
  readonly may_write: boolean;
}

export const getLogSuppressions = (includeExpired = false) =>
  call<LogSuppressionsAnswer>(`/api/v2/log-suppressions${includeExpired ? "?include=expired" : ""}`, "GET");

export const getLogCohortPreview = (deviceId: string, sourceKey: string) =>
  call<LogSuppressionsAnswer>(
    `/api/v2/log-suppressions?cohort_device_id=${encodeURIComponent(deviceId)}&cohort_source_key=${encodeURIComponent(sourceKey)}`, "GET");

export type LogSuppressionRequest =
  | { readonly rule_key: string; readonly device_ids: readonly string[]; readonly days: number; readonly reason: string }
  | { readonly rule_key: string; readonly scope: "COHORT"; readonly vendor: string; readonly source_key: string; readonly days: number; readonly reason: string };

export const createLogSuppression = (body: LogSuppressionRequest) =>
  call<{ readonly suppression: LogSuppression }>("/api/v2/log-suppressions", "POST", body);

export const revokeLogSuppression = (suppressionId: string, reason: string) =>
  call<{ readonly suppression: LogSuppression }>(`/api/v2/log-suppressions/${encodeURIComponent(suppressionId)}/revoke`, "POST", { reason });

export interface LogDetectionSettings {
  readonly enabled: boolean;
  readonly shadow_until: string | null;
  readonly shadow: boolean;
  readonly p2_enabled: boolean;
  readonly p2_runs: boolean;
  /** Send one syslog line and one mail row per CRITICAL card of the closed list; off by default (V337). */
  readonly notify_critical: boolean;
  /** Fleet finding: the same new template first counted on at least this many devices of one vendor within 24 h (V340). */
  readonly fleet_finding_min_devices: number;
  /** Alert budget targets (design section 7.2): a tuning target, not a filter (V340). */
  readonly budget_median_device_week: number;
  readonly budget_p95_device_week: number;
  readonly budget_fleet_day: number;
  /** The default and the technical range of each tuning number. */
  readonly tuning_limits: LogDetectionTuningLimits;
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write?: boolean;
}

export type LogDetectionTuningKey =
  | "fleet_finding_min_devices"
  | "budget_median_device_week"
  | "budget_p95_device_week"
  | "budget_fleet_day";

export interface LogDetectionTuningLimit {
  readonly default: number;
  readonly min: number;
  readonly max: number;
}

export type LogDetectionTuningLimits = Readonly<Record<LogDetectionTuningKey, LogDetectionTuningLimit>>;

export interface LogDetectionSettingsPatch {
  readonly enabled?: boolean;
  readonly shadow_days?: number;
  readonly p2_enabled?: boolean;
  readonly notify_critical?: boolean;
  readonly fleet_finding_min_devices?: number;
  readonly budget_median_device_week?: number;
  readonly budget_p95_device_week?: number;
  readonly budget_fleet_day?: number;
}

export interface LogCatalogSummary {
  readonly catalog_version: string;
  readonly state: "DRAFT" | "FROZEN" | (string & {});
  readonly previous_version: string | null;
  readonly template_count: number;
  readonly digest: string;
  readonly created_at: string | null;
  readonly frozen_at: string | null;
}

export interface LogCatalogBuildState {
  readonly state: "IDLE" | "RUNNING" | "DONE" | "REFUSED" | "FAILED" | (string & {});
  readonly from?: string;
  readonly to?: string;
  readonly started_at?: string;
  readonly finished_at?: string;
  readonly reason?: string;
  readonly catalog_version?: string | null;
  readonly templates?: number;
  readonly chunks_read?: number;
  readonly chunks_skipped?: number;
  readonly digest?: string | null;
}

export interface LogCatalogListAnswer {
  readonly catalogs: readonly LogCatalogSummary[];
  readonly active: string | null;
  readonly build: LogCatalogBuildState;
  readonly note: string;
}

export interface LogCatalogDiffShareEntry {
  readonly template_id: string;
  readonly source_key: string;
  readonly line_share: number;
}

export interface LogCatalogDiffPayload {
  readonly from_version?: string | null;
  readonly to_version?: string;
  readonly added?: readonly LogCatalogDiffShareEntry[];
  readonly removed?: readonly LogCatalogDiffShareEntry[];
  readonly merged?: readonly (LogCatalogDiffShareEntry & { readonly from: readonly string[] })[];
  readonly split?: readonly (LogCatalogDiffShareEntry & { readonly into: readonly string[]; readonly history: string })[];
  readonly class_changes?: readonly {
    readonly template_id: string;
    readonly class_from: string;
    readonly class_to: string;
    readonly s_from: number;
    readonly s_to: number;
    readonly marker_from: string | null;
    readonly marker_to: string | null;
    /** True when a security admin reclassified this template in the DRAFT (design section 7.3). */
    readonly reclassified?: boolean;
  }[];
  readonly mapping?: Readonly<Record<string, readonly string[]>>;
  readonly marker_list?: { readonly from: string; readonly to: string };
  readonly normaliser?: { readonly from: string; readonly to: string };
  readonly masking_rule_set?: { readonly from: string; readonly to: string };
  readonly counts?: {
    readonly templates_from: number;
    readonly templates_to: number;
    readonly added: number;
    readonly removed: number;
    readonly merged: number;
    readonly split: number;
    readonly class_changes: number;
  };
}

export interface LogCatalogManifest {
  readonly catalog_version?: string;
  readonly normaliser_version?: string;
  readonly vocabulary_version?: string;
  readonly masking_rule_set?: string;
  readonly marker_list_version?: string;
  readonly drain?: { readonly depth: number; readonly similarity: number; readonly max_children?: number; readonly max_clusters_per_source?: number; readonly max_tokens?: number };
  readonly training_window?: { readonly from: string; readonly to: string; readonly time_basis: string };
  readonly sources?: readonly string[];
  readonly source_lines?: Readonly<Record<string, number>>;
  readonly cohort_devices?: Readonly<Record<string, number>>;
  readonly chunks?: number;
  readonly lines?: number;
  readonly unparsed_lines?: number;
  readonly overflow_lines?: number;
  readonly outside_window_lines?: number;
  readonly truncated?: boolean;
  readonly truncated_reason?: string | null;
  readonly template_count?: number;
  readonly baseline_grain?: string;
  readonly segments?: string;
}

export interface LogCatalogDetailAnswer {
  readonly catalog_version?: string;
  readonly state?: string;
  readonly previous_version?: string | null;
  readonly manifest?: LogCatalogManifest | null;
  readonly diff: LogCatalogDiffPayload | null;
  readonly class_counts?: Readonly<Record<string, Readonly<Record<string, number>>>>;
}

export interface LogCatalogFreezeAnswer {
  readonly catalog_version: string;
  readonly state: string;
  readonly previous_version: string | null;
  readonly digest: string;
  readonly diff: LogCatalogDiffPayload | null;
}

export const getLogDetectionSettings = () =>
  call<LogDetectionSettings>("/api/v2/config/log-detection", "GET");

export const saveLogDetectionSettings = (patch: LogDetectionSettingsPatch) =>
  call<LogDetectionSettings>("/api/v2/config/log-detection", "PUT", patch);

/** `GET /api/v2/log-findings/pipeline`: how far the log detection indexer is and what it could not read. Counts only, no device id. */
export type LogPipelineState = "OFF" | "INDEXING" | "COMPLETE" | "NO_CHUNKS" | "UNKNOWN";

export interface LogPipelineStatusRow {
  readonly status: string;
  readonly chunks: number;
  readonly meaning: string;
}

export interface LogPipelineSource {
  readonly source_key: string;
  readonly lines: number;
  readonly unparsed_lines: number;
  /** Null when the source has no indexed line: the share is UNKNOWN, never 0. */
  readonly unparsed_share: number | null;
  readonly over_limit: boolean;
  readonly sentence: string;
}

export interface LogPipelineStatus {
  readonly marker_list_version: string;
  readonly masking_rule_set: string;
  readonly pass_chunks: number;
  readonly pass_minutes: number;
  readonly enabled: boolean | null;
  readonly shadow: boolean | null;
  readonly shadow_until: string | null;
  readonly switch_sentence: string;
  readonly state: LogPipelineState;
  readonly headline: string;
  readonly chunks: {
    readonly stored: number;
    readonly indexed: number;
    readonly pending: number;
    readonly not_indexed: number;
    readonly statuses: readonly LogPipelineStatusRow[];
  } | null;
  readonly estimate: { readonly passes: number; readonly minutes: number; readonly estimate: boolean; readonly sentence: string } | null;
  readonly sources: readonly LogPipelineSource[] | null;
  readonly newest_indexed_at: string | null;
  readonly newest_indexed_age_minutes: number | null;
  readonly findings: {
    readonly total: number;
    readonly devices: number;
    readonly by_severity: Readonly<Record<string, number>>;
  } | null;
  readonly findings_sentence: string | null;
}

export const getLogPipelineStatus = () =>
  call<LogPipelineStatus>("/api/v2/log-findings/pipeline", "GET");

export const listLogCatalogs = () =>
  call<LogCatalogListAnswer>("/api/v2/config/log-detection/catalogs", "GET");

export const getLogCatalogDetail = (version: string, from?: string) =>
  call<LogCatalogDetailAnswer>(
    `/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}${from ? `?from=${encodeURIComponent(from)}` : ""}`,
    "GET",
  );

export const startLogCatalogBuild = (window: { readonly from: string; readonly to: string }) =>
  call<LogCatalogBuildState>("/api/v2/config/log-detection/catalogs", "POST", window);

export const freezeLogCatalog = (version: string) =>
  call<LogCatalogFreezeAnswer>(`/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}/freeze`, "POST", {});

// Templates of one catalog version and the reclassification of a DRAFT template (design section 7.3; CLI
// `log-templates-draft`, `log-template-reclassify`). Vocabulary form only, never a log line; the reason is operator free text.
export type LogTemplateClass = "MARKER" | "VENDOR_SEVERITY" | "UNCLASSED";

export interface LogCatalogTemplate {
  readonly template_id: string;
  readonly source_key: string;
  readonly template_text: string;
  readonly template_class: LogTemplateClass;
  readonly s_weight: number;
  readonly marker_id: string | null;
  readonly provenance: string;
  readonly prevalence_devices: number;
  readonly cohort_devices: number;
  readonly line_count: number;
  readonly reclassified: boolean;
  readonly reclassified_reason?: string;
  readonly reclassified_at?: string | null;
  /** Lines / usable days summed over the devices that have the template (one decimal); null with NOT_MEASURED when unread or nothing to divide. */
  readonly lines_per_day?: number | null;
  readonly lines_per_day_state?: "OK" | "NOT_MEASURED";
  /** Devices with a baseline row of the template, and the chronic ones (present on at least 80 % of at least 7 usable days). */
  readonly stat_devices?: number | null;
  readonly chronic_devices?: number | null;
  readonly chronic_share?: number | null;
  readonly chronic_state?: "OK" | "NO_BASELINE" | "NOT_MEASURED";
  /** Active suppressions whose rule is this template or its marker; null with NOT_MEASURED when the read failed. */
  readonly active_suppressions?: number | null;
  readonly suppressions_state?: "OK" | "NOT_MEASURED";
}

export interface LogCatalogTemplatesAnswer {
  readonly catalog_version: string;
  readonly state: string;
  /** Templates matching the filter (all pages). */
  readonly matching: number;
  readonly shown: number;
  /** Matching templates not shown ("+N more"). */
  readonly more: number;
  readonly limit: number;
  readonly templates: readonly LogCatalogTemplate[];
}

export interface LogTemplateReclassifyRequest {
  readonly s_weight?: number;
  readonly template_class?: LogTemplateClass;
  readonly reason: string;
}

export interface LogTemplateReclassifyAnswer {
  readonly catalog_version: string;
  readonly template_id: string;
  readonly from: { readonly template_class: LogTemplateClass; readonly s_weight: number };
  readonly to: { readonly template_class: LogTemplateClass; readonly s_weight: number };
  readonly reclassified: boolean;
  readonly digest: string;
  readonly warning?: string;
}

export const listLogCatalogTemplates = (
  version: string,
  filter: { readonly source?: string; readonly q?: string; readonly limit?: number } = {},
) => {
  const pairs: string[] = [];
  if (filter.source) pairs.push(`source=${encodeURIComponent(filter.source)}`);
  if (filter.q) pairs.push(`q=${encodeURIComponent(filter.q)}`);
  if (filter.limit) pairs.push(`limit=${filter.limit}`);
  return call<LogCatalogTemplatesAnswer>(
    `/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}/templates${pairs.length ? `?${pairs.join("&")}` : ""}`,
    "GET",
  );
};

export const reclassifyLogTemplate = (version: string, templateId: string, body: LogTemplateReclassifyRequest) =>
  call<LogTemplateReclassifyAnswer>(
    `/api/v2/config/log-detection/catalogs/${encodeURIComponent(version)}/reclassify`,
    "POST",
    { template_id: templateId, ...body },
  );

// ---------------------------------------------------------------------------------------------------------------
// Fleet rare log events (`GET /api/v2/log-templates`, `GET /api/v2/log-templates/{id}`; CLI `log-templates`, `log-template`;
// LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9). Read-only: template ids, vocabulary forms, counts and closed words,
// never a log line.

export type LogRareState = "P2_OFF" | "NO_FROZEN_CATALOG" | "NOT_ENOUGH_COVERAGE" | "OK";

export type LogRareTrend = "NEW" | "RISING" | "FALLING" | "FLAT" | "UNKNOWN";

export interface LogRareCoverage {
  readonly source_key: string;
  readonly cohort_devices: number;
  readonly cohort_devices_needed: number;
  readonly device_days_needed: number;
  readonly indexed_days: number;
  readonly newest_indexed_day: string | null;
  readonly judged: boolean;
}

export interface LogRareTemplate {
  readonly template_id: string;
  readonly template_text: string | null;
  readonly source_key: string;
  readonly provenance: string;
  readonly severity_weight: number;
  readonly template_class: string;
  readonly devices: number;
  readonly cohort_devices: number;
  readonly fleet_first_seen: string | null;
  readonly fleet_first_seen_basis: string;
  readonly first_counted_day: string | null;
  readonly lines: number;
  readonly trend: LogRareTrend;
  readonly max_score: number | null;
}

export interface LogRareEnvelope {
  readonly state: LogRareState;
  readonly p2_enabled: boolean;
  readonly catalog_version: string | null;
  readonly window: { readonly days: number; readonly from: string; readonly to: string; readonly basis: string };
  readonly time_basis: string;
  readonly coverage: readonly LogRareCoverage[];
  readonly cohort_devices: number;
  readonly indexed_days: number;
  readonly newest_indexed_day: string | null;
  readonly counts: string;
  readonly summary: string;
}

export interface LogRareAnswer extends LogRareEnvelope {
  readonly total: number;
  readonly shown: number;
  readonly more: number;
  readonly more_text: string | null;
  readonly templates: readonly LogRareTemplate[];
}

export interface LogRareDevice {
  readonly device_id: string;
  readonly hostname: string | null;
}

export interface LogRareDay {
  readonly day: string;
  readonly lines: number;
  readonly devices: number;
  readonly indexed: boolean;
}

export interface LogRareFinding extends LogRareDevice {
  readonly finding_id: string;
  readonly severity: string;
  readonly score: number;
  readonly review_state: string;
  readonly window_day: string;
}

/**
 * One example pointer of a template ("Show an example", design section 9): a masked device name, the source, the device-local day and
 * the pointer into a stored chunk. Never a line: the line is read through the masked log read path.
 */
export interface LogTemplateExample {
  readonly device: string | null;
  readonly source: string;
  readonly day: string;
  readonly chunk_id: string;
  readonly offset: number;
  readonly length: number;
}

/** OK; NO_STORED_POINTER (counted, no pointer stored); NOT_MEASURED (the read failed: UNKNOWN, never "no example"). */
export type LogTemplateExamplesState = "OK" | "NO_STORED_POINTER" | "NOT_MEASURED";

export interface LogRareTemplateDetail extends LogRareTemplate {
  readonly examples: readonly LogTemplateExample[];
  readonly examples_state: LogTemplateExamplesState;
  readonly rare: boolean | null;
  readonly other_devices: number | null;
  readonly rare_reason: string | null;
  readonly daily: readonly LogRareDay[];
  readonly device_list: readonly LogRareDevice[];
  readonly devices_total: number;
  readonly devices_more: number;
  readonly devices_more_text: string | null;
  readonly findings: readonly LogRareFinding[];
  readonly findings_total: number;
  readonly findings_total_is_lower_bound: boolean;
  readonly findings_more: number;
  readonly findings_more_text: string | null;
}

export interface LogRareDetailAnswer extends LogRareEnvelope {
  readonly template: LogRareTemplateDetail | null;
}

export const getLogRareTemplates = (days = 7, source = "", limit = 50) =>
  call<LogRareAnswer>(
    `/api/v2/log-templates?rare=true&days=${days}&limit=${limit}${source ? `&source=${encodeURIComponent(source)}` : ""}`, "GET");

export const getLogRareTemplate = (templateId: string, days = 7) =>
  call<LogRareDetailAnswer>(`/api/v2/log-templates/${encodeURIComponent(templateId)}?days=${days}`, "GET");

// ---------------------------------------------------------------------------------------------------------------
// Operations › Device health (`GET /api/v2/system-logs/health`, `syslog-health`; docs/design/SYSTEM_HEALTH_SCREEN_2026_10_20.md).
// Counters and state words over what the system-log programme already stores; the server computes a snapshot in the
// background and says so (`computation.state`): COMPUTING until the first snapshot, REFRESHING while a stale one is served.
// ---------------------------------------------------------------------------------------------------------------

export type HealthFactLevel = "CRITICAL" | "ATTENTION" | "NORMAL" | "UNKNOWN" | "NOT_APPLICABLE";

export type HealthState = "CRITICAL" | "ATTENTION" | "NORMAL" | "UNKNOWN";

export interface SystemHealthSarDay {
  readonly day: string;
  readonly status: "PARSED" | "UNREADABLE" | "CORRUPT" | string;
  readonly p95_percent: number | null;
  readonly max_percent: number | null;
  readonly samples: number | null;
  readonly cpus: number | null;
  readonly unparsed_rows: number | null;
}

export interface SystemHealthDevice {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly vendor_hint: string;
  readonly role: string;
  readonly cluster_member_ref: string | null;
  readonly monitored: boolean;
  readonly state: HealthState;
  readonly state_reason: string | null;
  readonly cpu: {
    readonly level: HealthFactLevel; readonly reason: string | null; readonly threshold_percent: number;
    readonly newest_p95_percent: number | null; readonly days_over_threshold: number; readonly longest_run_over_threshold: number;
    readonly days: readonly SystemHealthSarDay[]; readonly day_basis: string;
    /** Where CPU came from: SNMP samples, sar texts (Check Point fallback), or null (no source). */
    readonly source?: "SNMP" | "SAR" | null;
    /** Palo Alto over SNMP: the data plane's newest-day p95 (cpu is the management plane). */
    readonly dataplane_newest_p95_percent?: number | null;
  };
  readonly memory: {
    readonly level: "EVIDENCED" | "UNKNOWN" | "NOT_APPLICABLE"; readonly reason: string | null; readonly newest_used_p95_percent: number | null;
    readonly source?: "SNMP" | "SAR" | null;
  };
  readonly restarts: {
    readonly level: HealthFactLevel; readonly reason: string | null; readonly count: number | null; readonly max_in_one_hour: number | null;
    readonly termination_lines: number | null; readonly busiest_hour: string | null; readonly rule: string;
  };
  readonly crash: { readonly level: HealthFactLevel; readonly reason: string | null; readonly new_alerts: number | null; readonly newest_alert_at: string | null };
  readonly collection: {
    readonly state: "OK" | "FAILED" | "UNSUPPORTED" | "OFF" | "NEVER"; readonly reason: string | null;
    readonly last_job_at: string | null; readonly last_job_id: string | null; readonly outcomes: Readonly<Record<string, string>>;
  };
  readonly logs_day: string | null;
}

export interface SystemHealth {
  readonly computation: {
    readonly state: "COMPUTING" | "REFRESHING" | "READY" | "FAILED";
    readonly computed_at: string | null;
    readonly duration_ms: number | null;
    readonly snapshot_ttl_seconds: number;
    readonly store_available: boolean;
    readonly scheduling_enabled?: boolean;
    readonly reason?: string | null;
    readonly error?: string | null;
  };
  readonly window_days: number;
  readonly cpu_p95_threshold_percent: number;
  readonly time_basis: string;
  readonly rules: {
    readonly critical: readonly string[]; readonly attention: readonly string[]; readonly normal: string; readonly unknown: string;
    readonly state_order: readonly HealthState[]; readonly p95: string;
    readonly restart_rule: { readonly id: string; readonly status: string; readonly text: string };
  };
  readonly kpis: {
    readonly monitored: { readonly devices: number; readonly by_vendor: Readonly<Record<string, number>>; readonly not_collected_listed: number } | null;
    readonly crash_alerts: { readonly devices: number; readonly alerts: number; readonly truncated: boolean } | null;
    readonly cpu_over_threshold: { readonly devices: number; readonly evidenced: number; readonly unknown: number; readonly not_applicable: number; readonly basis: string } | null;
    readonly collection_not_ok: { readonly devices: number; readonly by_state: Readonly<Record<string, number>> } | null;
  };
  readonly devices: readonly SystemHealthDevice[];
}

export const getSystemHealth = () => call<SystemHealth>("/api/v2/system-logs/health", "GET");

// ---------------------------------------------------------------------------------------------------------------
// Operations › Event trigger (`GET /api/v2/event-trigger/status`; docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md §7).
// Read-only: the kill-switch state, the liveness of each event source and the per-unit trigger state. Names arrive
// already projected by the server (pseudonyms and keyed tokens for aiview); the page never decides masking.
// ---------------------------------------------------------------------------------------------------------------

export interface EventTriggerStatusUnitRow {
  readonly unitKind: string;
  readonly displayName: string;
  readonly vendor: string;
  readonly livenessState: string;
  readonly livenessHealthy: boolean;
  readonly lastDeviceEventAt: string | null;
  readonly lastReceivedAt: string | null;
  readonly lastPolicyCollectedAt: string | null;
  readonly pendingDeferState: string;
  readonly pendingStatusText: string | null;
  readonly triggerDueAt: string | null;
  readonly noChangeEventsFlag: boolean;
  readonly noChangeEventsCode: string | null;
  readonly noChangeEventsMessage: string | null;
  readonly noChangeEventsAlarm: boolean;
}

export interface EventTriggerStatusSourceRow {
  readonly sourceRef: string;
  readonly vendor: string;
  readonly transport: string;
  readonly livenessState: string;
  readonly livenessHealthy: boolean;
  readonly lastEventAt: string | null;
  readonly lastHeartbeatAt: string | null;
  /** Optional label of the domain the source belongs to; absent on an older server. */
  readonly domainLabel?: string | null;
  /** Events counted per word since the service started (in memory, not stored); a null or missing record is not measured, never zero. */
  readonly countsSinceStart?: Readonly<Record<string, number>> | null;
  /** Stored event rows of the last 24 hours (durable store); absent = not reported, `null` = the store could not be read (never zero). */
  readonly eventsStoredTotal24h?: number | null;
  /** The per-source debounce scope; absent = not reported. `UNKNOWN` carries a `reason` word. */
  readonly scope?: EventTriggerStatusScope | null;
}

export interface EventTriggerStatusScope {
  readonly state: "IDLE" | "DEBOUNCING" | "UNKNOWN";
  readonly triggerDueAt: string | null;
  readonly maxDueAt: string | null;
  /** Always says that this build starts no collection. */
  readonly note: string;
  readonly reason: string | null;
}

export type EventTriggerReceiverTransport = "UDP" | "TCP";
export type EventTriggerReceiverProblem = "NONE" | "NOT_CONFIGURED" | "BIND_FAILED" | "DEDUPE_KEY_MISSING";

export interface EventTriggerReceiverSetting {
  readonly transport: EventTriggerReceiverTransport | null;
  readonly port: number | null;
}

/** The syslog receiver as the server reports it; a missing or `null` receiver means it could not be read (UNKNOWN). */
export interface EventTriggerReceiver {
  readonly configured: EventTriggerReceiverSetting;
  readonly effective: EventTriggerReceiverSetting;
  readonly listening: boolean;
  readonly problem: EventTriggerReceiverProblem;
  /** Closed words, e.g. `PRIVILEGED_PORT`. */
  readonly warnings: readonly string[];
  /** The server's own decision whether this session may change the receiver, the sources and the kill switches. */
  readonly mayWrite: boolean;
}

export interface EventTriggerStatusTraffic {
  readonly countedSince: string;
  readonly unenrolledRfc1918: number;
  readonly unenrolledOtherIpv4: number;
  readonly unenrolledIpv6: number;
  readonly refusedRateLimited: number;
  readonly refusedQueueFull: number;
  readonly refusedFloodFuse: number;
}

export interface EventTriggerStatus {
  readonly masked: boolean;
  readonly generatedAt: string;
  readonly killSwitch: {
    readonly globalEnabled: boolean;
    readonly haltedVendors: readonly string[];
    readonly haltedVendorsMore: number;
    readonly haltedSources: readonly string[];
    readonly haltedSourcesMore: number;
    readonly failClosedUnknown: boolean;
  };
  /** False when the server could not read the event source status: UNKNOWN, no claim about configured sources. */
  readonly sourceStatusAvailable: boolean;
  readonly eventSourceConfigured: boolean;
  readonly emptyStateMessage: string | null;
  readonly fallbackMessage: string;
  readonly sources: readonly EventTriggerStatusSourceRow[];
  readonly sourcesMore: number;
  readonly projection: {
    readonly masked: boolean;
    readonly projectedAt: string;
    readonly units: readonly EventTriggerStatusUnitRow[];
    readonly fleetCoverageByVendor: Readonly<Record<string, { readonly vendor: string; readonly healthyLiveUnits: number; readonly totalUnits: number }>>;
  };
  readonly unitsMore: number;
  /** `null`: the counters are not measured (never zero). */
  readonly traffic: EventTriggerStatusTraffic | null;
  /** Absent (older server) or `null`: the receiver state could not be read, which is UNKNOWN, never "not listening". */
  readonly receiver?: EventTriggerReceiver | null;
}

export const getEventTriggerStatus = () => call<EventTriggerStatus>("/api/v2/event-trigger/status", "GET");

// Event trigger settings writes (security_admin; PO record 2026-12-02 section 2.1). Each write is one request, the status
// is re-read afterwards and is the only source of truth; a refusal is a 4xx `{ code, message }` the screen shows as sent.

export interface EventTriggerReceiverPut {
  readonly transport: EventTriggerReceiverTransport | "NONE";
  readonly port: number | null;
  readonly reason: string;
}

export interface EventTriggerSourcePost {
  readonly sourceId: string;
  readonly sourceAddress: string;
  readonly domainLabel: string | null;
  readonly reason: string;
}

export type EventTriggerKillSwitchLevel = "GLOBAL" | "VENDOR" | "EVENT_SOURCE";

export interface EventTriggerKillSwitchPut {
  readonly level: EventTriggerKillSwitchLevel;
  readonly key: string;
  readonly enabled: boolean;
  readonly reason: string;
}

// Pilot measurement (`GET /api/v2/event-trigger/pilot-measurement?days=N`, N 1 to 14) and receiver rate caps
// (`GET` and `PUT /api/v2/event-trigger/receiver-limits`). Both answer in snake_case. Either route may be absent on an older
// server: a 404, a missing field or a null reads as "not reported", never as zero, healthy or OK.

export type EventTriggerPilotDayState = "COMPLETE" | "INCOMPLETE" | "NOT_RECORDED";

export interface EventTriggerPilotSourceRow {
  /** Opaque reference, as the server sends it (a keyed token for aiview). */
  readonly source_ref: string;
  readonly frames_by_outcome: Readonly<Record<string, number>> | null;
}

export interface EventTriggerPilotDay {
  readonly date: string;
  readonly partial: boolean;
  readonly hours_recorded: number;
  readonly hours_expected: number;
  readonly hours_missing: number;
  readonly state: EventTriggerPilotDayState;
  /** `null` when the day is NOT_RECORDED: unknown, never zero. */
  readonly frames_by_outcome: Readonly<Record<string, number>> | null;
  readonly accepted_share_percent?: number | null;
  readonly source_frames_by_outcome?: readonly EventTriggerPilotSourceRow[] | null;
  readonly sources_omitted?: number | null;
  readonly unenrolled_frames_by_outcome?: Readonly<Record<string, number>> | null;
}

export interface EventTriggerPilotMeasurement {
  readonly generated_at: string;
  readonly window_days: number;
  readonly window_first_date: string;
  readonly window_last_date: string;
  readonly time_basis: string;
  readonly retention_days: number;
  readonly frames_by_outcome_note: string;
  readonly days: readonly EventTriggerPilotDay[];
}

export const getEventTriggerPilotMeasurement = (days: number) =>
  call<EventTriggerPilotMeasurement | { readonly masked: boolean; readonly body: EventTriggerPilotMeasurement }>(
    `/api/v2/event-trigger/pilot-measurement?days=${encodeURIComponent(String(days))}`, "GET");

export type EventTriggerLimitKey = "per_source_rate_per_sec" | "per_source_burst" | "global_rate_per_sec" | "global_burst";
export type EventTriggerLimitsSource = "STORED" | "DEFAULT" | "UNKNOWN";

export interface EventTriggerLimits {
  readonly source: EventTriggerLimitsSource;
  readonly per_source_rate_per_sec: number | null;
  readonly per_source_burst: number | null;
  readonly global_rate_per_sec: number | null;
  readonly global_burst: number | null;
  readonly effective_per_source_rate_per_sec: number | null;
  readonly effective_per_source_burst: number | null;
  readonly effective_global_rate_per_sec: number | null;
  readonly effective_global_burst: number | null;
  /** The value the receiver ships with: the server refuses anything above it. */
  readonly ceilings: Readonly<Record<EventTriggerLimitKey, number>>;
  readonly updated_at: string | null;
  readonly may_write: boolean;
  /** Only on a PUT answer. */
  readonly changed?: boolean;
  /** Only on a PUT answer after a lowering; never a refusal. */
  readonly warning?: string | null;
}

export type EventTriggerLimitsPut = Partial<Record<EventTriggerLimitKey, number>> & { readonly reason: string };

export const getEventTriggerLimits = () =>
  call<{ readonly limits: EventTriggerLimits }>("/api/v2/event-trigger/receiver-limits", "GET");
export const putEventTriggerLimits = (body: EventTriggerLimitsPut) =>
  call<{ readonly limits: EventTriggerLimits }>("/api/v2/event-trigger/receiver-limits", "PUT", body);

export const putEventTriggerReceiver = (body: EventTriggerReceiverPut) =>
  call<{ readonly receiver: EventTriggerReceiver }>("/api/v2/event-trigger/receiver", "PUT", body);
export const postEventTriggerSource = (body: EventTriggerSourcePost) =>
  call<{ readonly source: EventTriggerStatusSourceRow }>("/api/v2/event-trigger/sources", "POST", body);
export const removeEventTriggerSource = (sourceId: string, reason: string) =>
  call<{ readonly removed: true }>(`/api/v2/event-trigger/sources/${encodeURIComponent(sourceId)}/remove`, "POST", { reason });
export const putEventTriggerKillSwitch = (body: EventTriggerKillSwitchPut) =>
  call<{ readonly killSwitch: EventTriggerStatus["killSwitch"] }>("/api/v2/event-trigger/kill-switch", "PUT", body);

// ---------------------------------------------------------------------------------------------------------------
// System-log collection settings (contract section 14, `GET/PUT /api/v2/config/system-logs`; Administration › Platform ›
// System logs). One row: retention, caps and the two switches. `can_write` is the server's own decision about this
// session; the screen offers edit controls only when it is true and never decides that itself.
// ---------------------------------------------------------------------------------------------------------------

export const SYSTEM_LOG_SETTING_KEYS = [
  "raw_retention_days", "device_cap_bytes", "hcp_retention_days", "spike_data_retention_days", "spike_data_cap_bytes",
  "ledger_retention_days", "include_management_servers", "spike_data_enabled",
  "health_cpu_p95_threshold_percent", "health_cpu_days_critical", "health_restarts_per_hour_attention",
] as const;

export type SystemLogSettingKey = (typeof SYSTEM_LOG_SETTING_KEYS)[number];

export interface SystemLogSettingsView {
  readonly raw_retention_days: number;
  readonly device_cap_bytes: number;
  readonly hcp_retention_days: number;
  readonly spike_data_retention_days: number;
  readonly spike_data_cap_bytes: number;
  readonly ledger_retention_days: number;
  readonly include_management_servers: boolean;
  readonly spike_data_enabled: boolean;
  /** Device health: CPU p95 above this percent counts as a day over the threshold (1 to 100, default 85). */
  readonly health_cpu_p95_threshold_percent: number;
  /** Device health: this many consecutive stored days over the threshold make a device Critical (1 to 7, default 3). */
  readonly health_cpu_days_critical: number;
  /** Device health: this many process restarts in one hour make a device Attention (1 to 60, default 3). */
  readonly health_restarts_per_hour_attention: number;
  /** When the row was last written (the database clock), or null before any write. */
  readonly updated_at: string | null;
  /** Who wrote it last: an actor fingerprint, or the migration that seeded the defaults. */
  readonly updated_by: string | null;
  /** Whether this session may change the row (holds the write action and is not the aiview persona). */
  readonly can_write: boolean;
  /** The service's own bounds per key, so the form limits what it offers. */
  readonly bounds: Readonly<Record<SystemLogSettingKey, { readonly type: "integer" | "boolean"; readonly min?: number; readonly max?: number }>>;
}

/** Any subset of the documented keys; the service merges it over the stored row and refuses the whole body on any problem. */
export type SystemLogSettingsPatch = Partial<Pick<SystemLogSettingsView, SystemLogSettingKey>>;

export const getSystemLogSettings = () => call<SystemLogSettingsView>("/api/v2/config/system-logs", "GET");

export const saveSystemLogSettings = (patch: SystemLogSettingsPatch) =>
  call<SystemLogSettingsView>("/api/v2/config/system-logs", "PUT", patch);

// ---------------------------------------------------------------------------------------------------------------
// SNMP polling (SNMP_DEVICE_METRICS_DESIGN_2026_11_24.md section 11, option B; `GET/PUT /api/v2/config/snmp-polling`).
// The fleet switch, the interval, the fleet default credential and per-vendor / per-device rows. Credentials are
// picked from the credential store by opaque reference; the browser never sees a secret or a username.
// ---------------------------------------------------------------------------------------------------------------

export type SnmpScopeMode = "VENDORS" | "DEVICES";

export interface SnmpVendorRow {
  readonly vendor: string;
  readonly in_scope: boolean;
  readonly credential_reference_id: string | null;
}

export interface SnmpDeviceRow {
  readonly device_id: string;
  readonly in_scope: boolean;
  readonly credential_reference_id: string | null;
}

export interface SnmpCredentialOption {
  readonly credential_reference_id: string;
  readonly display_name: string;
  readonly security_level: string | null;
  readonly auth_protocol: string | null;
  readonly priv_protocol: string | null;
  /** authPriv with SHA-2 authentication and AES privacy: the only kind the poller uses. */
  readonly suitable: boolean;
}

export interface SnmpPollingView {
  readonly enabled: boolean;
  readonly interval_s: number;
  readonly scope_mode: SnmpScopeMode;
  readonly default_credential_reference_id: string | null;
  readonly raw_retention_days: number;
  readonly hourly_retention_days: number;
  readonly vendors: readonly SnmpVendorRow[];
  readonly devices: readonly SnmpDeviceRow[];
  readonly credentials: readonly SnmpCredentialOption[];
  readonly eligible_devices: readonly { readonly device_id: string; readonly vendor: string }[];
  /** Devices by the outcome of their last poll in the last day (OK, PARTIAL, SNMP_NO_ANSWER, ...). */
  readonly last_outcome_counts: Readonly<Record<string, number>>;
  readonly pilot_vendors: readonly string[];
  readonly interval_min_s: number;
  readonly interval_max_s: number;
  readonly warnings: readonly string[];
  readonly updated_at: string | null;
  readonly updated_by: string | null;
  readonly can_write: boolean;
}

export interface SnmpPollingPatch {
  readonly enabled?: boolean;
  readonly interval_s?: number;
  readonly scope_mode?: SnmpScopeMode;
  readonly default_credential_reference_id?: string | null;
  readonly vendors?: readonly SnmpVendorRow[];
  readonly devices?: readonly SnmpDeviceRow[];
}

export const getSnmpPolling = () => call<SnmpPollingView>("/api/v2/config/snmp-polling", "GET");

export const saveSnmpPolling = (patch: SnmpPollingPatch) =>
  call<SnmpPollingView>("/api/v2/config/snmp-polling", "PUT", patch);

export interface SystemLogCollectOutcome {
  readonly targets: number;
  readonly admitted: number;
  readonly deduplicated: number;
  readonly refused: number;
  readonly refusal_codes: readonly string[];
  readonly job_ids?: readonly string[];
}

export const requestSystemLogCollect = (deviceId?: string) =>
  call<SystemLogCollectOutcome>(
    "/api/v2/system-logs/collect",
    "POST",
    deviceId ? { device_id: deviceId } : {},
  );

function decodeBase64Utf8(value: string): string {
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return value;
  }
}

/**
 * One page of a chunk's text. The page is `text/plain` (or `application/json` on an unmasked page carrying its masked
 * projection alongside) with its paging facts in `X-Syslog-*` headers; a response without them (a proxy that stripped
 * them, a truncated body) is an error, never an empty page that reads as the end.
 */
export async function getSystemLogText(chunkId: string, options: { readonly offset?: number; readonly limit?: number; readonly unmasked?: boolean } = {}): Promise<SystemLogTextPage> {
  const q = new URLSearchParams({ offset: String(options.offset ?? 0) });
  if (options.limit) q.set("limit", String(options.limit));
  if (options.unmasked) q.set("unmasked", "true");
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(`/api/v2/system-logs/chunks/${encodeURIComponent(chunkId)}/text?${q.toString()}`,
    { method: "GET", credentials: "include", headers: { Accept: "application/json, text/plain" } }, 30_000);
  if (epoch === maskingEpoch) noteMasking(response);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const error: ApiError = { status: response.status, body };
    throw error;
  }
  const h = (name: string) => response.headers.get(name);
  const contentType = h("Content-Type") ?? "";
  let text: string;
  let maskedText: string | null = null;
  if (contentType.includes("application/json")) {
    const body = (await response.json()) as { text?: unknown; masked_text?: unknown };
    text = typeof body.text === "string" ? body.text : "";
    maskedText = typeof body.masked_text === "string" ? body.masked_text : null;
  } else {
    text = await response.text();
    const headerMasked = h("X-Syslog-Masked-Text");
    if (headerMasked !== null) {
      maskedText = decodeBase64Utf8(headerMasked);
    }
  }
  const next = Number(h("X-Syslog-Next-Offset"));
  const masked = h("X-Syslog-Masked");
  if (h("X-Syslog-Eof") === null || masked === null || !Number.isFinite(next)) {
    throw { status: 200, body: { error: "SYSTEM_LOG_TEXT_HEADERS_MISSING" } } satisfies ApiError;
  }
  const isMasked = masked === "true";
  return {
    text, masked_text: isMasked ? null : maskedText, masked: isMasked, source: h("X-Syslog-Source") ?? "",
    offset: Number(h("X-Syslog-Offset") ?? options.offset ?? 0), next_offset: next, eof: h("X-Syslog-Eof") === "true",
    lines: Number(h("X-Syslog-Lines") ?? 0), mask_rules: h("X-Syslog-Mask-Rules"),
  };
}

// ---- Support bundles (docs/design/SUPPORT_BUNDLE_COLLECTION_DESIGN_2026_11_14.md, FROZEN 2026-11-15) -------------------
export interface SupportBundleItem {
  readonly kind: string; readonly ordinal: number; readonly state: string; readonly outcome_code: string | null;
  readonly size_bytes: number | null; readonly digest_prefix: string | null; readonly detail: string | null;
  readonly vs_id?: number | null; readonly domain_ref?: string | null;
}

export interface SupportBundleRequest {
  readonly id: string; readonly device_id: string; readonly device_pseudonym: string; readonly vendor: string;
  readonly run_mode: string; readonly run_at: string; readonly requested_at: string;
  readonly started_at?: string | null; readonly finished_at: string | null;
  readonly expires_at: string; readonly expiry_warning: boolean; readonly downloaded_at: string | null; readonly download_count: number;
  readonly state: string; readonly outcome: string | null; readonly items: readonly SupportBundleItem[];
  readonly previous_request_id?: string | null; readonly retry_request_id?: string | null;
  readonly auto_retry?: boolean; readonly retry_outcome?: string | null;
  readonly hold_reasons?: readonly string[]; readonly not_started_summary?: string | null;
  /** A work directory the run left on the device and did not remove (V240); the admin may have it removed. */
  readonly work_dir_pending?: boolean; readonly cleanup_state?: string | null; readonly cleanup_outcome?: string | null;
  /** Absent for the replay viewer (aiview). */
  readonly reason?: string; readonly case_ref?: string | null; readonly requested_by?: string;
}

export interface SupportBundleKindRow {
  readonly kind: string; readonly vendor: string; readonly load: string; readonly default_ticked: boolean;
  readonly enabled: boolean; readonly heavy: boolean;
  /** Offered for a Check Point management server or Multi-Domain Server (heavy items and the presence read). */
  readonly check_point_management?: boolean;
}

export interface SupportBundleCatalogueResponse {
  readonly kinds: SupportBundleKindRow[];
  readonly module_draining?: boolean;
  readonly collection_window_open?: boolean;
  readonly collection_window_ends_at?: string | null;
}

export interface SupportBundleRequestInput {
  readonly kinds: string[];
  readonly reason: string;
  readonly run_at?: string;
  readonly case_ref?: string;
  readonly previous_request_id?: string;
  readonly vs_ids?: readonly number[];
  readonly domain_ref?: string;
}

const SUPPORT_BUNDLES = "/api/v2/support-bundles";

export const getSupportBundleCatalogue = () => call<SupportBundleCatalogueResponse>(`${SUPPORT_BUNDLES}/catalogue`, "GET");

export const listSupportBundles = () => call<{ support_bundles: SupportBundleRequest[] }>(SUPPORT_BUNDLES, "GET");

export const requestSupportBundle = (deviceId: string, input: SupportBundleRequestInput) =>
  call<{ id: string; job_id: string; status: string; mds_warning?: boolean; warning?: string }>(`/api/v2/devices/${encodeURIComponent(deviceId)}/support-bundles`, "POST", input);

export const cancelSupportBundle = (id: string, reason: string) =>
  call<{ id: string; state: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/cancel`, "POST", { reason });

export const deleteSupportBundle = (id: string, reason: string) =>
  call<{ id: string; state: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/delete`, "POST", { reason });

export const requestSupportBundleDownloadTicket = (id: string, reason: string, sanitized: boolean) =>
  call<{ ticket: string; href: string; expires_in_s: number }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/download-ticket`, "POST",
    sanitized ? { reason, mode: "sanitized" } : { reason });

export const cleanupSupportBundleWorkDir = (id: string, reason: string) =>
  call<{ id: string; job_id: string; status: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/cleanup-workdir`, "POST", { reason, confirm: true });

/** Vendor upload (V240; PO 2026-11-15/16): no four-eyes, the credential is typed per upload and never stored or shown again. */
export interface SupportBundleUploadDestination {
  readonly id: string; readonly label: string; readonly method: string; readonly vendor: string | null;
  readonly host: string | null; readonly port: number; readonly generic: boolean;
}

export interface SupportBundleUpload {
  readonly id: string; readonly request_id: string; readonly destination: string; readonly destination_host: string;
  readonly destination_port: number; readonly remote_name: string; readonly state: string; readonly started_at: string | null;
  readonly finished_at: string | null; readonly attempts: number; readonly bytes_total: number | null; readonly bytes_sent: number;
  readonly sha256: string | null; readonly remote_status: string | null; readonly error_code: string | null;
  readonly error_detail: string | null; readonly host_key_changed: boolean; readonly item_count: number;
  /** Absent for the replay viewer (aiview). */
  readonly requested_by?: string; readonly remote_user?: string; readonly case_ref?: string | null; readonly reason?: string;
}

export const getSupportBundleUploadDestinations = () =>
  call<{ destinations: SupportBundleUploadDestination[]; manual_only_vendors: string[] }>(`${SUPPORT_BUNDLES}/upload-destinations`, "GET");

export const listSupportBundleUploads = (id: string) =>
  call<{ uploads: SupportBundleUpload[] }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/uploads`, "GET");

export interface SupportBundleUploadInput {
  readonly destination: string; readonly user: string; readonly password: string; readonly reason: string;
  readonly item_kinds?: readonly string[]; readonly case_ref?: string; readonly host?: string; readonly port?: number;
}

export const startSupportBundleUpload = (id: string, input: SupportBundleUploadInput) =>
  call<{ upload_id: string; status: string }>(`${SUPPORT_BUNDLES}/${encodeURIComponent(id)}/uploads`, "POST", { ...input, confirm: true });

// ---- Operations > Static routes, Phase R0 (OPERATIONS_STATIC_ROUTE_R0_READ_COMMANDS_2026_11_18.md, APPROVED) ----
export interface StaticRouteTargetOption {
  readonly unit_id: string;
  readonly device_id: string;
  readonly cluster_id: string | null;
  readonly target_label: string;
  readonly vendor: "check_point" | "palo_alto" | "cisco_asa";
  readonly ha_role: string;
  readonly routing_contexts: readonly string[];
  readonly interfaces: readonly string[];
}

export interface StaticRoutePreCheckRow {
  readonly check_number: number;
  readonly check_id: string;
  readonly stage: string;
  readonly status: "PASS" | "FAIL" | "WARN" | "UNKNOWN";
  readonly reason_code: string;
  readonly detail: string;
}

export interface StaticRouteBeforePath {
  readonly representative_host: string;
  readonly verdict: string;
  readonly reason_code: string;
  readonly selected_prefix: string | null;
  readonly next_hop_ip: string | null;
  readonly egress_interface: string | null;
  readonly protocol: string | null;
  readonly digest: string | null;
}

export interface StaticRoutePreviewStep {
  readonly step_no: number;
  readonly phase: string;
  readonly member_device_id: string;
  readonly member_label: string;
  readonly command_text: string;
  readonly command_sha256: string;
}

export interface StaticRouteCommandPlan {
  readonly gate_version: string;
  readonly request_digest: string;
  readonly mutation_possible: false;
  readonly note: string;
  readonly forward_steps: readonly StaticRoutePreviewStep[];
  readonly approved_command_sha256_set: readonly string[];
  readonly inverse_steps: readonly StaticRoutePreviewStep[];
  readonly inverse_command_sha256_set: readonly string[];
}

export interface StaticRoutePreviewRecord {
  readonly preview_id: string;
  readonly idempotency_key: string;
  readonly requested_at: string;
  readonly completed_at: string | null;
  readonly requested_by: string | null;
  readonly unit_id: string;
  readonly target_device_id: string;
  readonly target_label: string;
  readonly vendor: string;
  readonly routing_context: string;
  readonly operation: "ADD" | "DELETE";
  readonly destination_prefix: string;
  readonly next_hop_ip: string;
  readonly interface_name: string | null;
  readonly distance: number | null;
  readonly metric: number | null;
  readonly priority: number | null;
  readonly route_name: string | null;
  readonly device_comment: string | null;
  readonly representative_host: string;
  readonly change_ticket_ref: string | null;
  readonly reason: string | null;
  readonly job_id: string | null;
  readonly job_state: string | null;
  readonly state: "QUEUED" | "RUNNING" | "DONE" | "STOPPED";
  readonly verdict: "PENDING" | "PASS" | "FAIL" | "UNKNOWN";
  readonly stop_code: string | null;
  readonly mutation_possible: false;
  readonly preview_badge: string;
  readonly pre_route_table_sha256: string | null;
  readonly pre_checks: readonly StaticRoutePreCheckRow[];
  readonly before_path: StaticRouteBeforePath | null;
  readonly command_plan: StaticRouteCommandPlan | null;
  readonly inverse_plan: readonly StaticRoutePreviewStep[];
}

export interface StaticRoutePreviewListResponse {
  readonly preview_badge: string;
  readonly mutation_possible: false;
  readonly targets: readonly StaticRouteTargetOption[];
  readonly previews: readonly StaticRoutePreviewRecord[];
}

export interface StaticRoutePreviewInput {
  readonly idempotency_key: string;
  readonly unit_id: string;
  readonly vendor?: string;
  readonly routing_context: string;
  readonly operation: "ADD" | "DELETE";
  readonly destination_prefix: string;
  readonly next_hop_ip: string;
  readonly interface_name?: string;
  readonly distance?: number;
  readonly metric?: number;
  readonly priority?: number;
  readonly route_name?: string;
  readonly device_comment?: string;
  readonly representative_host?: string;
  readonly change_ticket_ref?: string;
  readonly reason?: string;
}

const STATIC_ROUTE_PREVIEW_BASE = "/api/v2/operations/static-route/preview";

export function listStaticRoutePreviews(): Promise<StaticRoutePreviewListResponse> {
  return call(STATIC_ROUTE_PREVIEW_BASE, "GET");
}

export function getStaticRoutePreview(previewId: string): Promise<StaticRoutePreviewRecord> {
  return call(`${STATIC_ROUTE_PREVIEW_BASE}/${encodeURIComponent(previewId)}`, "GET");
}

export function submitStaticRoutePreview(input: StaticRoutePreviewInput): Promise<StaticRoutePreviewRecord> {
  return call(STATIC_ROUTE_PREVIEW_BASE, "POST", input);
}

// ---- Operations > Script execution, slices 1 + reworked slice 2 + slice 4 (SCRIPT_EXECUTION_CONTRACT.md §3.6, FROZEN,
//      amended by PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md and Amendment 2026-11-18 (b)) ----
export type ScriptKind = "sh" | "bash" | "py" | "jar" | "js" | "mjs" | "pl" | "rb" | "bin";

export type ScriptNotifyMode = "syslog" | "smtp" | "both" | "none";

export interface ScriptSecretFindingItem {
  readonly line: number;
  readonly pattern_class: string;
}

export interface ScriptSecretFindings {
  readonly count: number;
  readonly line_numbers: readonly number[];
  readonly findings: readonly ScriptSecretFindingItem[];
}

export interface ScriptVersionSummary {
  readonly version: number;
  readonly sha256: string;
  readonly size_bytes: number;
  readonly secret_findings: ScriptSecretFindings;
  readonly credential_refs: readonly string[];
  readonly egress_device_targets: readonly string[];
  readonly created_by: string;
  readonly created_at: string;
}

export interface ScriptSummary {
  readonly script_id: string;
  readonly name: string;
  readonly kind: ScriptKind | string;
  readonly current_version: number;
  readonly sha256: string | null;
  readonly size_bytes: number;
  readonly secret_findings: ScriptSecretFindings;
  readonly enabled: boolean;
  readonly schedule: string | null;
  readonly next_five_fires: readonly string[];
  readonly timeout_s: number;
  readonly egress: readonly string[];
  readonly egress_device_targets: readonly string[];
  readonly credential_refs: readonly string[];
  readonly notify: ScriptNotifyMode | string;
  /** V266: the run-end mail only for a run that did not succeed (with notify smtp or both). */
  readonly notify_mail_on_failure_only?: boolean;
  readonly run_as: string;
  readonly created_by_actor_fingerprint: string;
  readonly created_at: string;
  readonly updated_at: string;
  readonly warnings: readonly string[];
  /** Outcome token of the latest FINISHED run (SUCCESS, FAILURE, TIMED_OUT, ...); null when the script never finished a run. */
  readonly last_run_outcome?: string | null;
  /** Finish time (ISO-8601) of that run; null together with `last_run_outcome`. */
  readonly last_run_at?: string | null;
  readonly versions?: readonly ScriptVersionSummary[];
  readonly can_write?: boolean;
  readonly can_run?: boolean;
  readonly can_read_output?: boolean;
  readonly runner_available?: boolean;
  readonly run_as_options?: readonly string[];
  readonly schedule_zone?: string;
}

export interface ScriptListResponse {
  readonly scripts: readonly ScriptSummary[];
  readonly masked: boolean;
  readonly can_write?: boolean;
  readonly can_run?: boolean;
  readonly can_read_output?: boolean;
  readonly runner_available?: boolean;
  readonly run_as_options?: readonly string[];
  readonly schedule_zone?: string;
}

export interface ScriptRunSummary {
  readonly job_id: string;
  readonly run_id: string;
  readonly script_id: string;
  readonly version: number;
  readonly state: string;
  readonly outcome: string | null;
  readonly trigger_kind: string;
  readonly scheduled_slot: string | null;
  readonly run_as: string;
  readonly requested_by: string;
  readonly requested_at: string;
  readonly started_at: string | null;
  readonly finished_at: string | null;
  readonly duration_ms: number | null;
  readonly exit_code: number | null;
  readonly stdout_bytes: number;
  readonly stderr_bytes: number;
  readonly stdout_truncated: boolean;
  readonly stderr_truncated: boolean;
  readonly has_output: boolean;
  readonly output_sha256: string | null;
  readonly output_size_bytes: number | null;
  readonly output_tail: string | null;
  /** True once the run finished before the stored output retention (default 30 days, 1 to 365): no output or tail is served for it (PO 2026-11-30). */
  readonly output_expired?: boolean;
  readonly egress: readonly string[];
  readonly egress_device_targets: readonly string[];
  readonly credential_refs_used: readonly string[];
  readonly failure_reason: string | null;
  /** V266: the run-end notification outcome; null until the notification forwarder records it. */
  readonly notification?: ScriptRunNotification | null;
}

export type ScriptRunNotificationState = "SENT" | "FAILED" | "SKIPPED" | "NOT_REQUESTED";

export interface ScriptRunNotification {
  readonly syslog: ScriptRunNotificationState | string;
  readonly syslog_code: string | null;
  readonly smtp: ScriptRunNotificationState | string;
  readonly smtp_code: string | null;
  readonly notified_at: string;
}

export interface ScriptRunListResponse {
  readonly script_id: string;
  readonly runs: readonly ScriptRunSummary[];
  readonly masked: boolean;
}

export interface CreateScriptInput {
  readonly name?: string;
  readonly file_name?: string;
  readonly kind?: string;
  readonly body?: string;
  readonly content_base64?: string;
  readonly schedule?: string;
  readonly enabled?: boolean;
  readonly timeout_s?: number;
  readonly egress?: readonly string[];
  readonly credential_refs?: readonly string[];
  readonly notify?: ScriptNotifyMode;
  readonly notify_mail_on_failure_only?: boolean;
  readonly run_as?: string;
}

export interface NewScriptVersionInput {
  readonly file_name?: string;
  readonly kind?: string;
  readonly body?: string;
  readonly content_base64?: string;
  readonly credential_refs?: readonly string[];
}

export interface PatchScriptSettingsInput {
  readonly schedule?: string;
  readonly clear_schedule?: boolean;
  readonly enabled?: boolean;
  readonly timeout_s?: number;
  readonly egress?: readonly string[];
  readonly credential_refs?: readonly string[];
  readonly notify?: ScriptNotifyMode;
  readonly notify_mail_on_failure_only?: boolean;
  readonly run_as?: string;
}

export async function listScripts(): Promise<ScriptListResponse> {
  const raw = await call<{
    scripts?: readonly ScriptSummary[];
    masked?: boolean;
    can_write?: boolean;
    can_run?: boolean;
    can_read_output?: boolean;
    runner_available?: boolean;
    run_as_options?: readonly string[];
    schedule_zone?: string;
  }>("/api/v2/scripts", "GET");
  return {
    scripts: raw.scripts ?? [],
    masked: lastResponseMasked || raw.masked === true,
    can_write: raw.can_write,
    can_run: raw.can_run,
    can_read_output: raw.can_read_output,
    runner_available: raw.runner_available,
    run_as_options: raw.run_as_options,
    schedule_zone: raw.schedule_zone,
  };
}

export function getScript(scriptId: string): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}`, "GET");
}

export function createScript(input: CreateScriptInput): Promise<ScriptSummary> {
  return call("/api/v2/scripts", "POST", input);
}

export function addScriptVersion(scriptId: string, input: NewScriptVersionInput): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/versions`, "POST", input);
}

export function updateScriptSettings(scriptId: string, input: PatchScriptSettingsInput): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}`, "PATCH", input);
}

export function enableScript(scriptId: string): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/enable`, "POST", {});
}

export function disableScript(scriptId: string): Promise<ScriptSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/disable`, "POST", {});
}

export function runScriptNow(scriptId: string): Promise<ScriptRunSummary> {
  return call(`/api/v2/scripts/${encodeURIComponent(scriptId)}/run`, "POST", {});
}

export async function listScriptRuns(scriptId: string): Promise<ScriptRunListResponse> {
  const raw = await call<{ script_id?: string; runs?: readonly ScriptRunSummary[] }>(
    `/api/v2/scripts/${encodeURIComponent(scriptId)}/runs`,
    "GET",
  );
  return {
    script_id: raw.script_id ?? scriptId,
    runs: raw.runs ?? [],
    masked: lastResponseMasked,
  };
}

export function getScriptRun(runId: string): Promise<ScriptRunSummary> {
  return call(`/api/v2/scripts/runs/${encodeURIComponent(runId)}`, "GET");
}

/**
 * Operator+ audited output download ({@code GET /api/v2/scripts/runs/{runId}/output}, {@code SCRIPT_EXECUTION_CONTRACT.md}
 * Amendment 2026-11-18 (b) item 11): records one audit row server-side before returning the masked UTF-8 capture.
 */
export async function downloadScriptRunOutput(runId: string): Promise<string> {
  const epoch = maskingEpoch;
  const response = await fetchWithTimeout(
    `/api/v2/scripts/runs/${encodeURIComponent(runId)}/output`,
    { credentials: "include" },
    60_000,
  );
  if (epoch === maskingEpoch) noteMasking(response);
  if (!response.ok) {
    const error: ApiError = { status: response.status, body: await response.json().catch(() => ({})) };
    throw error;
  }
  return withTimeout(response.text(), 60_000);
}

/**
 * The FortiGate failover execution switch (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2): ON, OFF, or UNKNOWN when the
 * server could not read it (never shown as off). `canChange`: this session is a security_admin outside the masked view.
 */
export interface FgtExecutionSwitch { state: "ON" | "OFF" | "UNKNOWN"; updatedAt: string | null; executionOffered: boolean; canChange?: boolean }
export const getFgtExecutionSwitch = () => call<FgtExecutionSwitch>("/api/v2/fgt-failover/execution-switch", "GET");
/** security_admin only; the reason (8 to 500 characters) is recorded in the audit log. */
export const setFgtExecutionSwitch = (enabled: boolean, reason: string) =>
  call<FgtExecutionSwitch>("/api/v2/fgt-failover/execution-switch", "POST", { enabled, reason });

/**
 * {@code GET /api/v2/scripts/schedule-preview?schedule=...} (SCRIPT_EXECUTION_CONTRACT.md section 3.6): the next five fires
 * of a schedule, or the closed reason it is refused, from the parser the save path uses. Stores and runs nothing.
 */
export interface ScriptSchedulePreview {
  readonly valid: boolean;
  readonly next_five_fires?: readonly string[];
  readonly timezone?: string;
  readonly reason?: string;
  readonly detail?: string;
  readonly message?: string;
}
export const previewScriptSchedule = (schedule: string) =>
  call<ScriptSchedulePreview>(`/api/v2/scripts/schedule-preview?schedule=${encodeURIComponent(schedule)}`, "GET");

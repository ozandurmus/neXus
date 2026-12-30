/**
 * Operations (failover, diagnostics, scripts, static routes, support bundles, system logs, log findings): this module's API client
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

/** The answer's shape: devices with the same permitted commands share one entry of `commandSets`. */
interface DiagnosticTargetsBody {
  readonly targets: ReadonlyArray<Omit<DiagnosticTarget, "commands"> & { readonly commandSet: number }>;
  readonly commandSets: ReadonlyArray<DiagnosticTarget["commands"]>;
  readonly canExecute: boolean;
}

export async function listFmgDiagnosticTargets(): Promise<{ targets: DiagnosticTarget[]; canExecute: boolean }> {
  const body = await call<DiagnosticTargetsBody>("/api/v2/diagnostics/targets", "GET");
  return { canExecute: body.canExecute, targets: body.targets.map(({ commandSet, ...target }) => {
    const commands = body.commandSets[commandSet];
    // A device without its set is an unreadable answer, never a device with no approved reads.
    if (!commands) throw new Error("Diagnostic targets answer is incomplete");
    return { ...target, commands };
  }) };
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
  syncBasis?: "BOTH_MEMBERS" | "PRIMARY_REPORT" | null; members: Array<{ device_id: string; role: string; pairClaim?: import("../../contracts/dtos").PairClaimDto }> }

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
   * The server's stored times: startedAt = when the run was released to its job (not when a device command was sent),
   * finishedAt = when it became DONE or STOPPED, durationSeconds = whole seconds from release to end (null unless both exist
   * and the end is not before the release). Null or absent = not recorded.
   */
  startedAt?: string | null; finishedAt?: string | null; durationSeconds?: number | null;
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

/**
 * Palo Alto runs: the run's own "Sessions carried" check (check 6), as stored. It compares two active-session counts (the new
 * active's at least 80 % of the pre-check active's); it is not proof that sessions survived. NOT_RUN: no comparison was made.
 * Counts are null unless both could be read back from the evidence; `reason` is a closed word and only set for UNKNOWN.
 */
export interface PanSessionsCarried {
  status: "PASS" | "FAIL" | "WARN" | "UNKNOWN" | "NOT_RUN"; preCount: number | null; postCount: number | null;
  source: "session meter" | "session info" | null; reason: string | null;
}

export interface CpFailoverRunDetail extends CpFailoverRun {
  checks: CpFailoverCheck[];
  /** Check Point, FortiGate and Cisco ASA runs: continuity is not measured. Palo Alto runs carry {@link PanSessionsCarried} instead. */
  sessionContinuity?: "NOT_EVALUATED";
  sessionsCarried?: PanSessionsCarried;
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
// Log detection engine, phases P1 & P2 (`/api/v2/log-findings`; the settings and catalogs are platform-shared,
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
  /**
   * The suppression of the card id that holds a SUPPRESSED card (design section 7.3; the object a suppressed finding carries);
   * null on every other card. Absent from a server that predates card suppression.
   */
  readonly suppression?: LogFindingSuppressionRef | null;
  /** True when a suppression names this card but a severity-weight-1.0 marker raised it: it keeps its findings' review state. */
  readonly suppression_not_applied?: boolean;
  /** The server's sentence for `suppression_not_applied`; null otherwise. */
  readonly suppression_note?: string | null;
}

export interface LogFindingsAnswer extends LogFindingEnvelope {
  readonly device_id: string | null;
  readonly days: number;
  readonly truncated: boolean;
  /** The server's sentence for a capped list; absent when it sends none. */
  readonly truncated_note?: string;
  /** The findings of the selection in all (rows returned plus rows left out); absent from a server that predates the overflow counts. */
  readonly total_matching?: number;
  /** How many findings the read limit left out; 0 when nothing was; null when the count could not be read (UNKNOWN, never 0). */
  readonly overflow_total?: number | null;
  /** The left-out findings per severity (server order, only severities above 0); null when the count could not be read. */
  readonly overflow_by_severity?: Readonly<Record<string, number>> | null;
  /** The server's sentence for the overflow counts (or why they are UNKNOWN). */
  readonly overflow_counts?: string;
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
  /**
   * Device summary only (design 7.4, amendment 2026-12-13): the calendar days from the first recorded day up to yesterday on which
   * no source wrote a coverage row. Each is one UNKNOWN window (reason NO_COVERAGE_RECORD). Absent from a server that predates it
   * (and from a per-source summary): then the number is unknown, never zero.
   */
  readonly silent_days?: number;
  /** The silent days by name, at most 14, newest last. */
  readonly silent_day_list?: readonly string[];
  /** `windows_total + silent_days`: the windows the days of the span call for. */
  readonly windows_expected?: number;
  /**
   * Amendment 2026-12-13 (history days): the days with an indexed chunk (all time) of the least-covered source whose newest window
   * is still learning. Null when no source is learning (no history word is needed) or its history is unreadable; absent from a
   * server that predates it: then no history words are printed, never "0 days".
   */
  readonly history_days_least?: number | null;
  /** What `history_days_least` counts, as the server words it. */
  readonly history_days_counts?: string;
}

export interface LogCoverageAnswer extends LogFindingEnvelope {
  readonly device_id: string;
  readonly window_days: number;
  readonly summary: LogCoverageSummary;
  readonly sources: readonly (LogCoverageSummary & { readonly source_key: string })[];
  /** The unparsed share limit in force (basis points of lines, 500 = 5 %); absent from a server that predates it. */
  readonly unparsed_share_limit_bp?: number;
  readonly windows: readonly { readonly source_key: string; readonly job_id: string; readonly window_day: string; readonly state: string; readonly reason: string; readonly history_days: number; /** The collection contract's sentence of the stored reason word; null when the server has none for that word (print "reason code <word>"); absent from a server that predates it. */ readonly reason_sentence?: string | null; /** First stored line time of the window's chunks (device-local, yyyy-MM-ddTHH:mm:ss); null when unknown; absent from a server that predates it. Never the time of collection. */ readonly window_start?: string | null; /** Last stored line time of the window's chunks (same form). */ readonly window_end?: string | null }[];
  /** What `window_start` and `window_end` are, as the server words it. */
  readonly windows_counts?: string;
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

/** The review states of a finding, the server's closed set (`state` of `GET /api/v2/log-findings`). */
export type LogFindingReviewState = LogFinding["review_state"];

/** The narrowing of one device's findings read; every field is optional and an absent one is not sent. */
export interface LogFindingsReadOptions {
  /** Window in days, 1 to 180 (the server clamps); default 7. */
  readonly days?: number;
  readonly severity?: LogFindingSeverity;
  readonly state?: LogFindingReviewState;
  /** Rows, 1 to 500 (the server clamps); absent: the server's default. */
  readonly limit?: number;
}

/** `getLogFindings(id)` and `getLogFindings(id, 7)` send exactly the query they always sent: `device_id` and `days`. */
export const getLogFindings = (deviceId: string, options: number | LogFindingsReadOptions = {}) => {
  const o: LogFindingsReadOptions = typeof options === "number" ? { days: options } : options;
  let query = `device_id=${encodeURIComponent(deviceId)}&days=${o.days ?? 7}`;
  if (o.severity) query += `&severity=${encodeURIComponent(o.severity)}`;
  if (o.state) query += `&state=${encodeURIComponent(o.state)}`;
  if (o.limit !== undefined) query += `&limit=${o.limit}`;
  return call<LogFindingsAnswer>(`/api/v2/log-findings?${query}`, "GET");
};

export const getLogCoverage = (deviceId: string) =>
  call<LogCoverageAnswer>(`/api/v2/log-findings/coverage?device_id=${encodeURIComponent(deviceId)}`, "GET");

/** The counts-only retention read: the sentence of what is kept (built from the ages in force) and per-table counts. */
export interface LogRetentionAnswer {
  readonly kept?: string;
  readonly retention_event_count_days?: number;
  readonly retention_keep_days?: number;
  readonly state?: string;
}

export const getLogRetention = () => call<LogRetentionAnswer>("/api/v2/log-findings/retention", "GET");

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
  /** Present when the request named a source, with or without a device (see {@link getLogCohortPreview}, {@link getLogSourceCohortPreview}). */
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

/**
 * The cohort a suppression of one log source would name when no device is at hand (the template catalog row): the vendor is read
 * from the stored coverage of the source and is `available: false` with a note when none or more than one is stored.
 */
export const getLogSourceCohortPreview = (sourceKey: string) =>
  call<LogSuppressionsAnswer>(`/api/v2/log-suppressions?cohort_source_key=${encodeURIComponent(sourceKey)}`, "GET");

export type LogSuppressionRequest =
  | { readonly rule_key: string; readonly device_ids: readonly string[]; readonly days: number; readonly reason: string }
  | { readonly rule_key: string; readonly scope: "COHORT"; readonly vendor: string; readonly source_key: string; readonly days: number; readonly reason: string };

export const createLogSuppression = (body: LogSuppressionRequest) =>
  call<{ readonly suppression: LogSuppression }>("/api/v2/log-suppressions", "POST", body);

export const revokeLogSuppression = (suppressionId: string, reason: string) =>
  call<{ readonly suppression: LogSuppression }>(`/api/v2/log-suppressions/${encodeURIComponent(suppressionId)}/revoke`, "POST", { reason });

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

/** One run outcome of the collection section: runs and distinct devices of the last `window_days` days, with the contract's own sentence. */
export interface LogPipelineCollectionOutcome {
  readonly outcome: string;
  readonly runs: number;
  readonly devices: number;
  /** Runs of this outcome whose reason is the closed word ARTEFACT_VOLUME_LOW_SPACE; no other reason is surfaced. */
  readonly low_space_runs: number;
  readonly meaning: string;
}

export interface LogPipelineCollectionSource {
  readonly source_key: string;
  readonly runs: number;
  /** Runs per outcome (every closed outcome is present; 0 is a real 0). */
  readonly outcomes: Readonly<Record<string, number>>;
  readonly low_space_runs: number;
  /**
   * The smallest percent of the artefact volume free that any low-space run of the window recorded (the run's `free_percent`). Null is
   * UNKNOWN, never 0: no low-space run carries it (older runs, or a volume that could not be measured). Absent on an older server.
   */
  readonly lowest_free_percent?: number | null;
  /** The free-space guard (percent) the newest low-space run recorded; null when none recorded it. Absent on an older server. */
  readonly guard_percent_newest?: number | null;
  readonly newest_run_at: string | null;
  readonly newest_run_age_minutes: number | null;
}

/** How the collection runs of the last days ended (read from the stored run records; independent of the detection switch). */
export interface LogPipelineCollectionKnown {
  readonly state?: undefined;
  readonly window_days: number;
  readonly runs: number;
  readonly devices: number;
  readonly not_collected_runs: number;
  readonly not_collected_devices: number;
  readonly by_outcome: readonly LogPipelineCollectionOutcome[];
  readonly sources: readonly LogPipelineCollectionSource[];
  readonly sentence: string;
  readonly counts: string;
}

/** The run records could not be read: no number, only the sentence. */
export interface LogPipelineCollectionUnknown {
  readonly state: "UNKNOWN";
  readonly sentence: string;
}

export type LogPipelineCollection = LogPipelineCollectionKnown | LogPipelineCollectionUnknown;

export interface LogPipelineStatus {
  readonly marker_list_version: string;
  readonly masking_rule_set: string;
  readonly pass_chunks: number;
  readonly pass_minutes: number;
  /** The unparsed share limit in force (basis points of lines, 500 = 5 %); null while the switch cannot be read, absent from an older server. */
  readonly unparsed_share_limit_bp?: number | null;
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
  /** Absent from an older server: the panel then prints nothing about collection (never "all collected"). */
  readonly collection?: LogPipelineCollection | null;
}

export const getLogPipelineStatus = () =>
  call<LogPipelineStatus>("/api/v2/log-findings/pipeline", "GET");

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

// One device's own template list ("Templates seen"; `GET /api/v2/log-templates?device_id=`, CLI `log-templates device=<id>`; design
// section 3.3: an evidence row that does not become a finding stays countable and visible). Counts, vocabulary forms and ids only.

/**
 * What an empty or missing list means: OK (rows); NO_TEMPLATES_IN_WINDOW (read succeeded, the device has indexed days and no count
 * row); NOT_INDEXED (no indexed day: UNKNOWN, not "no templates"); NOT_MEASURED (the read failed: UNKNOWN, never an empty list);
 * P2_OFF and NO_FROZEN_CATALOG (nothing is matched).
 */
export type LogDeviceTemplatesState = "OK" | "NO_TEMPLATES_IN_WINDOW" | "NOT_INDEXED" | "NOT_MEASURED" | "P2_OFF" | "NO_FROZEN_CATALOG";

export interface LogDeviceTemplate {
  readonly template_id: string;
  readonly template_text: string | null;
  readonly source_key: string;
  readonly provenance: string;
  readonly template_class: string;
  /** Counted lines of THIS device in the window. */
  readonly lines: number;
  /** Distinct device-local days with a count row of the template. */
  readonly days_seen: number;
  readonly first_seen: string | null;
  readonly last_seen: string | null;
  /** The fleet view's rare flag; null = UNKNOWN (the source is not judged). */
  readonly rare: boolean | null;
  readonly rare_reason: string | null;
  readonly fleet_devices: number | null;
  readonly cohort_devices: number | null;
  /** Whether a layer B finding of this device cites the template; null = UNKNOWN. */
  readonly evidence: boolean | null;
  readonly evidence_finding_id: string | null;
}

export interface LogDeviceTemplatesAnswer {
  readonly state: LogRareState | "NOT_MEASURED";
  readonly device_state: LogDeviceTemplatesState;
  readonly p2_enabled?: boolean;
  readonly catalog_version?: string | null;
  readonly newest_indexed_day?: string | null;
  readonly indexed_days_of_device?: number;
  readonly window: { readonly days: number; readonly from: string; readonly to: string; readonly basis: string };
  readonly time_basis: string;
  readonly device: LogRareDevice;
  readonly counts?: string;
  readonly total: number | null;
  readonly shown: number | null;
  readonly more: number | null;
  readonly more_text: string | null;
  readonly templates: readonly LogDeviceTemplate[];
  readonly summary: string;
}

export const getLogDeviceTemplates = (deviceId: string, days = 7, limit = 50) =>
  call<LogDeviceTemplatesAnswer>(
    `/api/v2/log-templates?device_id=${encodeURIComponent(deviceId)}&days=${days}&limit=${limit}`, "GET");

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
  /** Stored policies their manager no longer delivers; null when unreadable, absent from an older service. */
  readonly policies_not_delivered?: number | null;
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
  /** PO 2026-12-15 (Mythos M-01): the current version holds a user name or password in clear text (the value is never sent). */
  readonly contains_credentials?: boolean;
  /** The pattern kinds that matched (closed words such as CREDENTIAL_ASSIGNMENT); never a value or a line of the script. */
  readonly credential_pattern_kinds?: readonly string[];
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
  /** The cut the server applied (1-499, default 100); null when the answer did not carry it. */
  readonly limit: number | null;
  /** True when the server holds older runs than the ones sent; absent or false means none were cut. */
  readonly truncated: boolean;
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

/**
 * The script list answer exactly as the server sent it, with nothing defaulted (`listScripts` turns a missing `scripts` into an
 * empty list): the Home attention row (design note rule 22) must see a body that lacks a field as unreadable, never as "no scripts".
 */
export const getScriptsAnswerRaw = (): Promise<unknown> => call<unknown>("/api/v2/scripts", "GET");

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

/** The largest run history cut the server accepts (`limit` 1-499). */
export const SCRIPT_RUNS_MAX_LIMIT = 499;

export async function listScriptRuns(scriptId: string, limit?: number): Promise<ScriptRunListResponse> {
  const query = limit === undefined ? "" : `?limit=${encodeURIComponent(String(limit))}`;
  const raw = await call<{
    script_id?: string;
    runs?: readonly ScriptRunSummary[];
    limit?: number;
    truncated?: boolean;
  }>(`/api/v2/scripts/${encodeURIComponent(scriptId)}/runs${query}`, "GET");
  return {
    script_id: raw.script_id ?? scriptId,
    runs: raw.runs ?? [],
    masked: lastResponseMasked,
    limit: typeof raw.limit === "number" ? raw.limit : null,
    truncated: raw.truncated === true,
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

/**
 * Generic Devices: starts the confirm (DRAFT switch) or the regular read (enrolled switch) by hand. {@code scope} and
 * {@code run}: only a bulk run passes them, so its devices share one business-hours confirmation and the service knows that
 * this start is one of many (an F5 account on hold stops the rest of a run, never a unit started by itself).
 */
export function requestGenericDeviceRead(deviceId: string,
    scope?: BusinessHoursAckScope, run?: string): Promise<{ outcome: "CONFIRM_REQUESTED" | "READ_REQUESTED"; job_id: string }> {
  const suffix = run ? `?run=${encodeURIComponent(run)}` : "";
  return call(`/api/v2/generic-device-reads/${encodeURIComponent(deviceId)}${suffix}`, "POST", {}, scope);
}

/** Reads the switch's configuration text now (one literal, on the one registered switch, by hand only). */
export function requestSwitchConfigurationRead(deviceId: string): Promise<{ outcome: "CONFIGURATION_READ_REQUESTED"; job_id: string }> {
  return call(`/api/v2/generic-device-reads/${encodeURIComponent(deviceId)}/configuration`, "POST", {});
}

/** Generic Devices: queues a connection check; the worker does it (no login, no command). */
export function requestGenericDeviceCheck(deviceId: string,
    scope?: BusinessHoursAckScope): Promise<{ outcome: "REQUESTED" | "ALREADY_REQUESTED" }> {
  return call(`/api/v2/generic-device-checks/${encodeURIComponent(deviceId)}`, "POST", {}, scope);
}

/**
 * The product's one presenter map (UI review 2026-10-18, Fable F-11): machine identifiers become plain words in one
 * place, and the raw value stays reachable -- on hover through `<Presented>` or as a muted suffix.
 *
 * Every map has a fallback that returns the raw value, never an invented word: an id this file does not know is shown
 * as it arrived, so a new capability or reason code is visible rather than silently mislabelled. `UNKNOWN` is never
 * rewritten (AGENTS.md "UNKNOWN / fail-closed law"): it stays the word UNKNOWN.
 *
 * Exported for the device screens too: `vendorLabel`, `jobTypeLabel`, `readinessReasonLabel`, `jobStateWord`,
 * `outcomeLine`, `presentRaw`, `completedReasonOutcome`, `actorLabel`.
 */
import { PRODUCT_NAME } from "../brand/product";
import { DISPLAY_TZ, formatDuration, formatStamp } from "./time";
import type { Tone } from "./tone";
import { FAILOVER_CHECK_STOP_WORDS, isClosedStopCode, unlistedStopWords } from "./failoverStopWords";
import { ruleChangeReasonWords } from "./ruleChangeWords";

/** A presented value: the plain label, and the raw identifier it came from (null when the raw value is the label). */
export interface PresentedValue {
  readonly label: string;
  readonly raw: string | null;
  /** True when the map knew the identifier; false means the label is the raw value itself. */
  readonly known: boolean;
}

/** Wraps a map lookup so a caller can show the label and keep the raw value for a tooltip or a muted suffix. */
export function presentRaw(raw: string | null | undefined, label: (raw: string) => string, absent = "UNKNOWN"): PresentedValue {
  const value = (raw ?? "").trim();
  if (!value) return { label: absent, raw: null, known: false };
  const mapped = label(value);
  return { label: mapped, raw: mapped === value ? null : value, known: mapped !== value };
}

// -------------------------------------------------------------------------------------------------------------------
// Vendors
// -------------------------------------------------------------------------------------------------------------------

const VENDOR_LABELS: Readonly<Record<string, string>> = {
  check_point: "Check Point",
  palo_alto: "Palo Alto",
  fortinet: "Fortinet",
  cisco_asa: "Cisco ASA",
  bluecoat: "Blue Coat",
  infoblox: "Infoblox",
  radware: "Radware",
  pulse_secure: "Pulse Secure",
  nexus: "Nexus",
  citrix_adc: "Citrix ADC (NetScaler)",
  cisco_nxos: "Cisco Nexus switch",
  cisco_apic: "Cisco APIC (ACI)",
  f5_bigip: "F5 BIG-IP",
  cisco_iosxr: "Cisco IOS XR router",
  cisco_ios: "Cisco IOS router",
};

export type VendorBadgeKind = "cp" | "vsx" | "pan" | "asa" | "ftnt" | "rdw" | "bc" | "ibx" | "pls" | "unknown";

const VENDOR_BADGE_KIND: Readonly<Record<string, VendorBadgeKind>> = {
  check_point: "cp",
  checkpoint: "cp",
  cp: "cp",
  vsx: "vsx",
  palo_alto: "pan",
  paloalto: "pan",
  pan: "pan",
  cisco_asa: "asa",
  asa: "asa",
  fortinet: "ftnt",
  fortigate: "ftnt",
  fgt: "ftnt",
  radware: "rdw",
  rdw: "rdw",
  bluecoat: "bc",
  blue_coat: "bc",
  bc: "bc",
  infoblox: "ibx",
  ibx: "ibx",
  pulse_secure: "pls",
  pls: "pls",
};

/** Canonical swatch/monogram key for any vendor hint or backend vendor token. */
export function vendorBadgeKind(vendor: string | null | undefined, vsx = false): VendorBadgeKind {
  if (vsx) return "vsx";
  const key = (vendor ?? "").trim().toLowerCase();
  return VENDOR_BADGE_KIND[key] ?? "unknown";
}

/** The vendor's display name. An unknown id is returned as it came; an absent value is `UNKNOWN`. */
export function vendorLabel(id: string | null | undefined): string {
  const value = (id ?? "").trim();
  if (!value) return "UNKNOWN";
  return VENDOR_LABELS[value] ?? value;
}

// -------------------------------------------------------------------------------------------------------------------
// Job types (capability ids)
// -------------------------------------------------------------------------------------------------------------------

/** Job-type prefixes and the product name that goes in front of the object phrase. */
const JOB_PREFIX_VENDORS: ReadonlyArray<readonly [string, string]> = [
  ["cp_mds_", "Check Point MDS"], ["cp_", "Check Point"], ["pan_", "Palo Alto"], ["fgt_", "FortiGate"], ["fmg_", "FortiManager"],
  ["asa_", "Cisco ASA"], ["rdw_cc_", "Radware Cyber Controller"], ["rdw_", "Radware"], ["bcmc_", "Blue Coat"], ["proxysg_", "Blue Coat"],
  ["ib_", "Infoblox"], ["pulse_", "Pulse Secure"],
];

/** The vendor named by a `device_confirm_<x>` capability, and the `vendorHint` ids that arrive from the device list. */
const CONFIRM_VENDORS: Readonly<Record<string, string>> = {
  check_point: "Check Point", palo_alto: "Palo Alto", fortigate: "FortiGate", cisco_asa: "Cisco ASA",
};

/** Whole-id labels where the object phrase is not derivable from the suffix. */
export const JOB_TYPE_LABELS: Readonly<Record<string, string>> = {
  cp_failover_readiness: "Check Point readiness check",
  pan_failover_readiness: "Palo Alto readiness check",
  asa_cluster_failover: "Cisco ASA readiness check",
  fgt_failover_readiness: "FortiGate readiness check",
  fgt_cluster_failover: "FortiGate failover",
  pan_failover_config_sync: "Palo Alto HA configuration sync",
  cp_failover_start: "Check Point failover",
  pan_failover_start: "Palo Alto failover",
  cp_system_log_collect: "Check Point log collection",
  pan_system_log_collect: "Palo Alto log collection",
  cp_spike_layout_review: "Check Point Spike Detective layout review",
  cp_syslog_measure: "Check Point log measurement",
  pan_syslog_measure: "Palo Alto log measurement",
  cp_gaia_snapshot: "Check Point Gaia snapshot",
  cp_mds_export: "Check Point MDS export",
  credential_canary: "Backup credential check",
  cp_gateway_backup: "Check Point backup",
  cp_spark_sftp_backup: "Check Point Spark backup",
  cp_backup: "Check Point backup",
  cp_diagnostic_cpview_measure: "Check Point diagnostic measurement",
  cp_policy_collect: "Check Point policy collection",
  cp_policy_object_lists: "Object lists",
  pan_policy_collect: "Palo Alto policy collection",
  pan_policy_rule_hit_count: "Palo Alto rule hit-count read",
  pan_policy_nat_rule_hit_count: "Palo Alto NAT rule hit-count read",
  cp_scheduled_policy_request: "Check Point scheduled policy request",
  pan_device_state_backup: "Palo Alto backup",
  pan_set_config_read: "Palo Alto backup (set-format read)",
  pan_config_backup: "Palo Alto backup",
  fgt_config_backup: "FortiGate backup",
  fgt_gateway_backup: "FortiGate backup",
  asa_config_backup: "Cisco ASA backup",
  rdw_cc_config_backup: "Radware Cyber Controller backup",
  rdw_cc_backup_create: "Radware Cyber Controller backup creation",
  rdw_cc_backup_export: "Radware Cyber Controller backup export",
  rdw_cc_backup_delete: "Radware Cyber Controller backup removal",
  mds_export: "Check Point MDS export",
  fmg_diagnostic_run: "FortiManager diagnostic run",
  fmg_diagnostic_read: "FortiManager diagnostic read",
  https_inventory_collect: "HTTPS inventory read",
  https_vendor_backup: "HTTPS vendor backup",
  packet_analysis_run: "Packet analysis",
  packet_analysis_analyze: "Packet analysis",
  data_sanitize_run: "Data sanitizer run",
  data_sanitize_revert: "Data sanitizer revert",
  data_sanitize_prune: "Data sanitizer prune",
  data_sanitize_info: "Data sanitizer info",
  policy_offline_analysis: "Policy offline analysis",
  preflight_readiness: "Readiness pre-check",
  discovery_run: "Discovery run",
  cp_configuration_collect: "Check Point configuration read",
  pan_configuration_collect: "Palo Alto configuration read",
  support_bundle_collect: "Support bundle collection",
  zone_matrix_evaluate: "Zone matrix evaluation",
  rule_usage_import: "Rule usage import",
};

/** Object phrases for the `<vendor>_<suffix>` families. */
const JOB_SUFFIX_PHRASES: ReadonlyArray<readonly [string, string]> = [
  ["_inventory_collect", "inventory read"],
  ["_configuration_collect", "configuration read"],
  ["_discovery_enumerate", "discovery"],
  ["_failover_readiness", "readiness check"],
  ["_system_log_collect", "log collection"],
  ["_policy_collect", "policy collection"],
  ["_config_backup", "backup"],
  ["_gateway_backup", "backup"],
  ["_device_state_backup", "backup"],
  ["_snapshot", "backup"],
  ["_export", "backup"],
];

/**
 * The plain label of a worker capability id (`pan_failover_readiness` becomes "Palo Alto readiness check"). An id the
 * map cannot name is returned unchanged. `vendorHint` names the vendor for the vendor-neutral `device_confirm_https`
 * and `*_diagnostic` ids, exactly as the device list reports it.
 */
export function jobTypeLabel(capabilityId: string, vendorHint?: string): string {
  const id = (capabilityId ?? "").trim();
  if (!id) return "UNKNOWN";
  const whole = JOB_TYPE_LABELS[id];
  if (whole) return whole;
  const hinted = vendorHint ? (VENDOR_LABELS[vendorHint] ?? undefined) : undefined;
  if (id.startsWith("device_confirm_")) {
    const named = CONFIRM_VENDORS[id.slice("device_confirm_".length)] ?? hinted;
    return named ? `${named} identity check` : "Identity check";
  }
  const prefixVendor = JOB_PREFIX_VENDORS.find(([prefix]) => id.startsWith(prefix))?.[1];
  const phrase = JOB_SUFFIX_PHRASES.find(([suffix]) => id.endsWith(suffix))?.[1]
    ?? (id.includes("diagnostic") ? "diagnostic read" : undefined);
  if (phrase) {
    const vendor = prefixVendor ?? hinted;
    return vendor ? `${vendor} ${phrase}` : phrase.charAt(0).toUpperCase() + phrase.slice(1);
  }
  return id;
}

// -------------------------------------------------------------------------------------------------------------------
// Stored artefact classes (Administration > System)
// -------------------------------------------------------------------------------------------------------------------

const ARTEFACT_CLASS_LABELS: Readonly<Record<string, string>> = {
  backup: "Backup", configuration: "Configuration", system_log: "System log", snapshot: "Snapshot", report: "Report",
};

/** A stored artefact class in words (`system_log` becomes "System log"); an unknown class is returned as it came. */
export function artefactClassLabel(id: string | null | undefined): string {
  const value = (id ?? "").trim();
  if (!value) return "UNKNOWN";
  return ARTEFACT_CLASS_LABELS[value] ?? value;
}

// -------------------------------------------------------------------------------------------------------------------
// Readiness reasons and other machine reason codes
// -------------------------------------------------------------------------------------------------------------------

/** Why a worker did not start a backup it claimed (BK-12 / BW-4): nothing was sent to the device in any of these. */
export const BACKUP_CLAIM_REFUSAL_WORDS: Readonly<Record<string, string>> = {
  DEVICE_NOT_ELIGIBLE_AT_CLAIM_TIME: "the device is disabled or not enrolled",
  BACKUP_TARGET_REMOVED: "the device is no longer a backup target",
  BACKUP_REQUESTER_NOT_ALLOWED: "the requester may no longer run backups",
  BACKUP_SCHEDULE_DISABLED: "the backup schedule was switched off",
  BACKUP_AUTHORIZATION_UNREADABLE: "the authorization could not be checked",
};

/** The device ended the SSH connection before any credential was submitted: not a refused login. */
export const CONNECTION_CLOSED_WORDS = "The device closed the connection before the login. The password was not sent.";

/** The device's disconnect message came after the password and refused nothing. The same words as the server's. */
export const CONNECTION_CLOSED_AFTER_PASSWORD_WORDS =
  "The device closed the connection after the password was sent. Whether the login was accepted is not known.";

const REASON_LABELS: Readonly<Record<string, string>> = {
  CONNECTION_CLOSED_BEFORE_LOGIN: CONNECTION_CLOSED_WORDS,
  CONNECTION_CLOSED_BEFORE_PASSWORD: CONNECTION_CLOSED_WORDS,
  CONNECTION_CLOSED_AFTER_PASSWORD: CONNECTION_CLOSED_AFTER_PASSWORD_WORDS,
  ...Object.fromEntries(Object.entries(BACKUP_CLAIM_REFUSAL_WORDS).map(([code, words]) => [code, `Not started: ${words}`])),
  CHECK_NOT_READY: "Pre-check failed",
  INSUFFICIENT_EVIDENCE: "Insufficient evidence",
  COMMAND_UNAVAILABLE: "Command not available on device (login environment)",
  TRUSTED_CONNECTION_REQUIRED: "Trusted connection required",
  TRUSTED_HOST_KEY_REQUIRED: "Trusted SSH host key required",
  READINESS_NOT_READY: "Readiness check found blockers",
  UNSUPPORTED_MODE: "Cluster mode not supported",
  UNSUPPORTED_HA_MODE: "HA mode not supported",
  IDENTITY_NOT_RECORDED: "Device identity not recorded",
  UNSUPPORTED: "Not supported",
  OPEN_INCIDENT: "Open failover incident",
  OUTSIDE_JOB_WINDOW: "Outside the job window",
  BUSINESS_HOURS_CONFIRM_REQUIRED: "Not started: business hours were not confirmed",
  INVENTORY_REQUIRED: "Inventory read required",
  CLUSTER_STATE_NOT_READY: "Cluster state not ready",
  CLOCK_UNTRUSTED: "Device clock not trusted",
  NOT_EVALUATED: "Not evaluated",
  COLLECTION_FAILED: "Collection failed",
  RELATIONSHIP_INCONSISTENT: "Relationship inconsistent",
  PREFLIGHT_BLOCKING_CONDITIONS_PRESENT: "Pre-flight found blocking conditions",
  VSX_CONTEXT_INCOMPLETE: "Virtual system context incomplete",
  VSX_CHASSIS_COMMANDS_NOT_APPROVED: "VSX chassis reads await command approval",
  VSX_CHASSIS_FAILOVER_NOT_APPROVED: "VSX chassis failover is not enabled",
  VSX_CHASSIS_MODE_UNKNOWN: "VSX chassis mode not known: run the chassis pre-checks",
  VSX_CHASSIS_MODE_VSLS_USE_SEQUENCE: "VSLS chassis: fail over all virtual systems instead",
  VSX_CHASSIS_MODE_CHANGED: "The chassis mode changed since the approval: request a new one",
  VSX_CHASSIS_READINESS_NOT_READY: "The chassis pre-checks are not ready",
  VIRTUAL_SYSTEM_NOT_READY: "A virtual system of this chassis is not ready",
  SEQUENCE_SCHEDULE_NOT_SUPPORTED: "Failing over all virtual systems cannot be scheduled",
  SEQUENCE_ALREADY_RUNNING: "All virtual systems are already being failed over",
  VIRTUAL_SYSTEM_RUN_NOT_SUCCEEDED: "Stopped: a virtual system run did not succeed",
  ALL_VIRTUAL_SYSTEMS_FAILED_OVER: "All virtual systems failed over",
  VSX_VIRTUAL_SYSTEM_NOT_MOVED: "Stopped: a virtual system did not move with the chassis",
  VSX_VIRTUAL_SYSTEM_NOT_RETURNED: "Stopped: a virtual system did not settle after the return",
  VSX_VIRTUAL_SYSTEM_NOT_ON_ACTIVE_MEMBER: "Stopped before the switch: a virtual system is not on the chassis's active member",
  VS_RUN_ACTIVE: "A virtual system failover is open on this cluster",
  CHASSIS_RUN_ACTIVE: "A chassis run is open on this cluster",
  WRONG_ROLE: "Member holds the wrong role",
  INITIATOR_NOT_AUTHORIZED_AT_START: "Stopped before contact: the requesting administrator no longer holds the role or is disabled",
  APPROVER_NOT_AUTHORIZED_AT_START: "Stopped before contact: the approving administrator no longer holds the role or is disabled",
  APPROVER_IS_INITIATOR_AT_START: "Stopped before contact: the approver and the requester are the same person",
  DIRECTORY_AUTHORITY_STALE_AT_START: "Stopped before contact: directory group membership was not refreshed in time",
  DIRECTORY_UNREACHABLE_AT_START: "Not started: the directory could not be reached to refresh group membership — retry",
  ALL_CHECKS_PASSED: "No blocking conditions observed",
  FAILOVER_VENDOR_NOT_AVAILABLE: "Failover is not available for this vendor",
  ASA_READINESS_SWITCH_OFF: "Cisco ASA readiness is switched off",
  FGT_READINESS_SWITCH_OFF: "FortiGate readiness is switched off",
  // FortiGate failover execution (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md): stop reasons in words.
  // Neutral wording: the run view and the history say separately whether anything was sent (shared codes such as
  // POSTCHECK_FAILED also name readiness stops).
  FGT_FAILOVER_EXECUTION_OFF: "FortiGate failover execution is switched off",
  FGT_SCHEDULE_NOT_OFFERED: "A FortiGate failover starts immediately; it cannot be scheduled",
  FAILED_PRECHECK: "Stopped at the pre-checks",
  SENT_NOT_CONFIRMED: "The switch was sent but the new roles were not confirmed in time",
  POSTCHECK_FAILED: "A post-check did not pass",
  UNEXPECTED_PROMPT_NOT_ANSWERED: "The device asked a question that was not answered",
  WRITE_REFUSED_BY_DEVICE: "The device refused the switch command",
  PRIMARY_CHANGED_BEFORE_WRITE: "The primary changed after the pre-checks",
  PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE: "The primary could not be identified before the switch",
  ANSWERING_UNIT_NOT_IDENTIFIED: "The unit answering on the cluster address could not be identified",
  OVERRIDE_NOT_DISABLED: "HA override is not disabled",
  CONTEXT_MOVES_NOT_APPROVED: "The global context could not be entered",
  PRIVILEGE_NOT_15: "SSH account is not at privilege level 15",
  // FortiGate executor stop codes (FgtFailoverExecutionJobExecutor `Stop`): each label says only what its code proves. "Nothing was
  // sent" is used where the stop is before the first contact; "the switch command was not sent" where the stop is a pre-write
  // check or the pre-send fence; a stop after the switch, or one the executor cannot place, says to check both members.
  CLUSTER_NOT_ELIGIBLE: "This cluster cannot be failed over by a FortiGate run; nothing was sent",
  DEVICE_NOT_ELIGIBLE: "The device of this run is not eligible for a FortiGate failover; nothing was sent",
  COMMAND_GATE_UNAVAILABLE: "A command the run needs is not approved; the run stopped before the first contact and nothing was sent",
  PRIOR_ATTEMPT_NOT_REPLAYED: "An earlier attempt of this job is on record and is not repeated; this run sent nothing",
  MEMBERS_NOT_RESOLVED: "The two members could not be resolved at the pre-checks; the switch command was not sent",
  ANSWERED_BY_SECONDARY: "The unit answering on the cluster address is the secondary, not the primary; the switch command was not sent",
  CONTEXT_MOVE_FAILED_BEFORE_WRITE: "The global context could not be entered before the switch; the switch command was not sent",
  MUTATION_DISABLED_BEFORE_SEND: "Failover was switched off just before the switch command; the switch command was not sent",
  IDENTITY_MISMATCH: "A unit answering after the switch is not one of the two members seen at the pre-checks; check the role of both members before asking for another failover",
  INTERRUPTED: "The run was interrupted; check the role of both members before asking for another failover",
  // FortiGate two-member pair on per-unit addresses (Amendment A1): identity gates and per-member stops in words.
  PAIR_NOT_SERIAL_CORROBORATED: "The two members are not a serial-corroborated FortiGate pair",
  MEMBER_UNREACHABLE: "A member could not be read on its own address",
  MEMBER_IDENTITY_CHANGED: "A member address answered from another unit after the switch",
  SAME_UNIT_ON_BOTH_ADDRESSES: "Both member addresses answered from the same unit",
  PEER_NOT_CORROBORATED: "A member's own HA status does not list both members",
  ROLE_VIEWS_DISAGREE: "The two members name different primaries",
  PAIR_IDENTITY_MISMATCH: "The recorded pair identity names other units",
  PAIR_IDENTITY_NOT_RECORDED: "No recorded pair identity for this pair yet",
  // Run-level stop codes of a failover run (worker stops): what happened, and what the operator may do next.
  FAILOVER_TIMEOUT: "The former active member did not go down and hand over to its peer within the time allowed; check the role of both members before asking for another failover.",
  RETURN_TIMEOUT: "The former active member did not rejoin as Standby within the time allowed after the return command; check the role of both members, and use Resume return step if the run offers it.",
  UNEXPECTED_ROLES: "The members held roles the run did not expect after a step (possible preemption); check the role of both members before anything more is sent.",
  RETURN_PREEMPTION_POSSIBLE: "The cluster is not in Active Up recovery mode, so the return step was stopped before it was sent; check the recovery mode on both members.",
  OUTCOME_UNCERTAIN: "A command may have reached a device but its result could not be confirmed, and it is not sent again; check the role of both members on the devices, then release the incident.",
  WINDOW_EXPIRED: "The approval window ended before the run could continue, so the run was stopped before its next command; request a new approval if the failover is still wanted.",
  DISPATCH_OWNER_LOST: "The job running this failover lost its claim on the run and stopped; check the role of both members and any open incident before starting another failover.",
  POLL_BUDGET_EXHAUSTED: "The run used its whole allowance of device reads and stopped before the return command was sent; the former active member may still be down, so check both members and use Resume return step if the run offers it.",
  READINESS_WRITE_REFUSED: "A readiness run reached a command that changes a device and the gate refused it before it was sent; nothing was changed, and the run should be reported to the product owner.",
  // Stop codes of the Check Point, Palo Alto and FortiGate executors and of the admission check that runs before each write
  // (G2403-D37; FortiGate contract sections 6 and 8, CP contract section 1 step 7). Each sentence says what stopped, whether a
  // device write may have happened ONLY where the Java stop site proves it, otherwise that the steps of the run show it, and what
  // the operator can do. Where the CLI words the same code (FailoverCli REFUSALS) the screen sentence says the same thing.
  // Admission: checked before the first command and again before every write, so the command it guards was not sent.
  ADMISSION_UNAVAILABLE: "The check that a command may still be sent could not be completed, so the run stopped and its next command was not sent; the steps of the run show whether an earlier command was sent. Check the role of both members, then ask again.",
  FLEET_MUTATION_ACTIVE: "Another failover or resume is already in progress, so the run stopped and its next command was not sent; the steps of the run show whether an earlier command was sent. Ask again when the other run has finished.",
  UNRESOLVED_DISPATCH: "Another run has a device write whose outcome is not resolved, so the run stopped and its next command was not sent; the steps of the run show whether an earlier command was sent. Resolve and release that run's incident first.",
  CONFIG_SYNC_ACTIVE: "A configuration sync is open on this unit, so the run stopped and its next command was not sent; the steps of the run show whether an earlier command was sent. Ask again when the sync has finished.",
  FAILOVER_MUTATION_DISABLED: "Failover writes are switched off on this server, so the next command was not sent; the steps of the run show whether an earlier command was sent. A security_admin turns the switch on.",
  GENERIC_FAILOVER_EXECUTION_DISABLED: "Generic failover execution is switched off, so the command was not sent.",
  WRONG_UNIT: "The run no longer matches the unit it was requested for, so the next command was not sent; the steps of the run show whether an earlier command was sent. Request a new approval.",
  RUN_TERMINAL: "The run had already finished when its next command was due, so that command was not sent; the steps of the run show whether an earlier command was sent.",
  REQUEST_CHANGED: "The approval request changed after it was approved, so the next command was not sent; the steps of the run show whether an earlier command was sent. Request a new approval.",
  REQUEST_BINDING_REQUIRED: "The run is not bound to an approved request, so the next command was not sent; the steps of the run show whether an earlier command was sent. Request a new approval.",
  MEMBER_SET_CHANGED: "The cluster members are not the members the request named, so the next command was not sent; the steps of the run show whether an earlier command was sent. Request a new approval.",
  OUTSIDE_WINDOW: "The approval window was not open when the next command was due, so that command was not sent; the steps of the run show whether an earlier command was sent. Request a new approval if the failover is still wanted.",
  OWNERSHIP_LOST: "The job running this failover no longer owns the run, so the next command was not sent; the steps of the run show whether an earlier command was sent. Check the role of both members and any open incident before starting another failover.",
  DISPATCH_AUTHORITY_EXPIRED: "The authority of the person who started the run had expired when the next command was due, so that command was not sent; the steps of the run show whether an earlier command was sent. Start it again with a current authority.",
  POLICY_CHANGED: "The approval policy changed after the approval, so the next command was not sent; the steps of the run show whether an earlier command was sent. Request a new approval.",
  APPROVAL_REVOKED: "The approval was revoked, so the next command was not sent; the steps of the run show whether an earlier command was sent.",
  SECOND_APPROVAL_REQUIRED: "A second administrator has not approved this request, so the next command was not sent; the steps of the run show whether an earlier command was sent.",
  BUSINESS_HOURS_ACK_REQUIRED: "Business hours began and the start was not acknowledged, so the first command was not sent; start it again and confirm the business-hours acknowledgement.",
  RUN_STILL_OWNED: "A worker still owns the run; its incident cannot be released yet.",
  INCIDENT_RUN_STILL_OWNED: "A worker still owns the run; its incident cannot be released yet.",
  // Executor stops shared by the three vendors. "Nothing was sent" only where the stop site is before any command of the run.
  PRECHECK_UNAVAILABLE: "The pre-checks could not be completed because of an unexpected error before any switch command was written; no failover command was sent. Run the pre-checks again.",
  PRE_CONTACT_RECORD_FAILED: "The run could not record a read before sending it, so that read was not sent and the run stopped; the steps of the run show whether an earlier command was sent.",
  PRE_CONTACT_UNCERTAIN: "The run could not mark that a read was about to be sent, so whether that read reached the device is not known; it was not repeated and the run stopped. Check the role of both members.",
  ATTEMPT_RECORD_FAILED: "A read finished but its result could not be recorded, so the run stopped; the steps of the run show whether an earlier command was sent. Check the role of both members.",
  ENDPOINT_MISSING: "A member has no management endpoint recorded, so the run stopped before contacting it; nothing was sent to that member. Record the endpoint and run the pre-checks again.",
  IDENTITY_NOT_VERIFIED: "A member did not answer with its recorded identity, or no identity is recorded for it, so the run stopped; the steps of the run show whether an earlier command was sent. Read the member's identity again before asking for another failover.",
  COMMAND_GATE_MISMATCH: "A command the run was about to send resolves to another approved command than the run expects, so that command was not sent and the run stopped; the steps of the run show whether an earlier command was sent.",
  COMMAND_NOT_APPROVED: "A command the run was about to send is not on the approved list, so that command was not sent and the run stopped; the steps of the run show whether an earlier command was sent.",
  AUTH_UNAVAILABLE: "The management API did not issue a key for a member, so the run stopped at the start, before any failover command; nothing was sent. Check the credential of the device and run the pre-checks again.",
  OUTPUT_UNAVAILABLE: "A read returned empty or oversized output, so the run stopped without using it; the steps of the run show whether an earlier command was sent.",
  VSID_INVALID: "The virtual system id is not valid, so the command for it was not sent and the run stopped.",
  OBSERVERS_NOT_DISTINCT: "Both members answered as the same device, so the run stopped before sending any command of this step. Check the management addresses of both members.",
  MEMBERSHIP_CHANGED: "The members of this cluster, or their recorded identities, changed since the run, so the return command was not sent.",
  RESUME_STATE_UNKNOWN: "The cluster state was not recognised before the return step, so nothing was sent.",
  RESUME_PEER_NOT_ACTIVE: "The peer was not Active on both members before the return step, so nothing was sent.",
  RESUME_MEMBER_NOT_DOWN: "The former active member is no longer down, so the return command was not sent. Verify it out of band, then release the incident.",
  RESUME_BASELINE_UNAVAILABLE: "The pre-check baseline of the run is incomplete, so the return step was not sent.",
  RESUME_WRITE_NOT_BOUND: "The return command is not bound to the member of this resume, so it was not sent.",
};

/**
 * The words of a start, approve or release refusal (the code a failover route answers with). The sentences are those of the
 * command line (`FailoverCli` REFUSALS) so the two surfaces say the same thing; the two that name a command-line flag name the
 * screen's control instead. An unknown code has no entry: the caller prints it as sent.
 */
const REFUSAL_WORDS: Readonly<Record<string, string>> = {
  BUSINESS_HOURS_ACK_REQUIRED: "This is inside business hours (08:00-20:00 GMT+3) and needs your acknowledgement; nothing was sent. Tick the business-hours acknowledgement to confirm.",
  OPEN_INCIDENT: "An open failover incident blocks this; a security_admin must release it first.",
  WRONG_ROLE: "Your role may not do this.",
  SELF_APPROVAL: "The person who asked cannot approve their own request; a second administrator must.",
  RUN_ALREADY_ACTIVE: "Another failover or resume is already running for this unit or fleet.",
  REQUEST_NOT_FOUND: "No such approval request.",
  REQUEST_CHANGED: "The approval request changed after you looked at it; read it again and use the new revision.",
  REQUEST_BINDING_REQUIRED: "The start must name the approved request, its revision and its execution token.",
  REQUEST_ID_REQUIRED: "The approval request needs a request id.",
  WARNING_CONFIRMATION_REQUIRED: "The failover warning must be confirmed; tick the confirmation and repeat.",
  REASON_REQUIRED: "A reason is required.",
  RELEASE_REASON_REQUIRED: "A reason is required to release an incident.",
  INVALID_WINDOW: "The approval window must last 30 to 120 minutes.",
  INVALID_REQUEST: "The server did not accept the request body.",
  UNIT_NOT_FOUND: "No such failover unit.",
  CLUSTER_NOT_FOUND: "No such cluster.",
  CLUSTER_NOT_ELIGIBLE: "This cluster is not eligible for failover.",
  CLUSTER_STATE_NOT_READY: "The cluster state is not ready for failover.",
  UNSUPPORTED_HA_MODE: "This HA mode is not supported.",
  VSX_CONTEXT_INCOMPLETE: "The VSX context of this unit is incomplete.",
  INVENTORY_REQUIRED: "Inventory evidence is required first.",
  ENDPOINT_MISSING: "A member has no management endpoint recorded.",
  ENDPOINT_INVALID: "A member's management endpoint is not valid.",
  TRUSTED_HOST_KEY_REQUIRED: "A member's host key is not trusted.",
  TRUST_NOT_EVALUABLE: "The trust of a member's host key could not be evaluated.",
  RUN_NOT_FOUND: "No such run.",
  INCIDENT_NOT_FOUND: "No such incident.",
  INCIDENT_NOT_OPEN: "That incident is not open.",
  INCIDENT_RELEASED: "That incident is already released.",
  INCIDENT_MISMATCH: "The incident id does not match the run's current incident.",
  INCIDENT_RUN_NOT_TERMINAL: "The run has not finished; its incident cannot be released yet.",
  INCIDENT_RUN_STILL_OWNED: "A worker still owns the run; its incident cannot be released yet.",
  RUN_STILL_OWNED: "A worker still owns the run; its incident cannot be released yet.",
  INCIDENT_RELEASE_FENCE: "The release was refused by the incident fence.",
  INCIDENT_RELEASE_INVALID: "The release request is not valid.",
  INCIDENT_RELEASE_REASON_NOT_RECORDED: "The release reason could not be recorded; nothing was released.",
  RESUME_RUN_NOT_ELIGIBLE: "This run cannot resume the return step (it must be a stopped Check Point failover run).",
  RESUME_NOT_FOUND: "No such resume request.",
  RESUME_NOT_PENDING: "That resume is not waiting for approval.",
  RESUME_REQUEST_EXPIRED: "The resume request expired; ask again.",
  RESUME_ALREADY_USED: "That resume was already used.",
  RESUME_TERMINAL: "That resume has finished.",
  RESUME_DOWN_NOT_CONFIRMED: "The member's DOWN state was not confirmed, so the return step cannot resume.",
  RESUME_RETURN_ALREADY_ATTEMPTED: "The return step was already attempted for this run; it is never sent twice.",
  RESUME_WRITE_NOT_BOUND: "The return step is not bound to a member; nothing was sent.",
  CONFIG_SYNC_NOT_SUPPORTED: "Configuration sync is offered for Palo Alto HA pairs only.",
  CONFIG_SYNC_NOT_FAILED: "The latest readiness did not record Configuration sync as FAIL; nothing was sent.",
  READINESS_REQUIRED: "Run the readiness check first; nothing was sent.",
  READINESS_NOT_FRESH: "The latest readiness is older than 60 minutes; run the readiness check again first.",
  ROLES_CHANGED: "The source is not the active member or the target is not the passive one; nothing was sent.",
  MEMBER_SET_CHANGED: "The cluster members are not the source and target named; nothing was sent.",
  CONFIG_SYNC_ALREADY_ACTIVE: "A configuration sync is already in progress for this unit.",
  CONFIG_SYNC_NOT_FOUND: "No such configuration sync.",
  VENDOR_NOT_AVAILABLE: "Failover execution is not offered for this vendor; only readiness checks are supported.",
  FAILOVER_VENDOR_NOT_AVAILABLE: "Failover execution is not offered for this vendor now; only readiness checks are supported.",
  FGT_FAILOVER_EXECUTION_OFF: "FortiGate failover execution is switched off; a security_admin turns it on with a reason.",
  FGT_SCHEDULE_NOT_OFFERED: "A FortiGate failover starts immediately; it cannot be scheduled.",
  SETTING_UNAVAILABLE: "The setting could not be read or changed; nothing was changed.",
  SETTING_NOT_SUPPORTED: "This setting exists for FortiGate only.",
  FAILOVER_MUTATION_DISABLED: "Failover writes are switched off on this server; nothing was sent.",
  WRONG_INITIATOR: "Only the person who asked for this failover may start it; nothing was sent.",
  NONCE_MISMATCH: "The execution token does not match the approved request; read the request again and use its current token. Nothing was sent.",
  WRONG_POLICY: "This request is not under the two-person policy, so it takes no second approval.",
  POLICY_CHANGED: "The approval policy changed after the approval; request a new approval. Nothing was sent.",
  OUTSIDE_WINDOW: "The approval window is not open now; request a new approval if the failover is still wanted. Nothing was sent.",
  FLEET_MUTATION_ACTIVE: "Another failover or resume is already in progress; ask again when it has finished. Nothing was sent.",
  UNRESOLVED_DISPATCH: "Another run has a device write whose outcome is not resolved; resolve and release that run's incident first. Nothing was sent.",
  CONFIG_SYNC_ACTIVE: "A configuration sync is open on this unit; ask again when it has finished. Nothing was sent.",
};

/**
 * A refused failover request's code in words (start, approve, release, setting): the command-line sentence first, then a stop
 * word the screen already has for the code; null for a code with neither, so the caller prints it as sent and never guesses.
 */
export function failoverRefusalLabel(code: string | null | undefined): string | null {
  const value = (code ?? "").trim();
  if (!value) return null;
  const words = REFUSAL_WORDS[value] ?? REASON_LABELS[value];
  return words && words !== value ? words : null;
}

/** `READ_SIZE_BELOW_OFFSET` as plain words, `read size below offset`; only for codes a prefix already names. */
function codeWords(code: string): string {
  return code.trim().replace(/_/g, " ").toLowerCase();
}

/**
 * A readiness or refusal reason code in words; a sentence the server already wrote, or an unknown code, passes through.
 * A `partial:<CODE>` outcome of a log collection (one source failed, the others were stored) reads `Partial — <code words>`;
 * the raw code stays on hover through `<Presented>`.
 */
const UNAVAILABLE_READ_WORDS: Readonly<Record<string, string>> = {
  COMMAND_NOT_FOUND: "was not found in the device login shell",
  NO_SUCH_FILE: "reported no such file in the device login shell",
  PERMISSION_DENIED: "was refused with permission denied for the SSH account",
  TIMED_OUT: "did not answer in time",
  CHANNEL_FAILED: "failed on the SSH channel",
};

/** A read the worker recorded as unavailable, in words: which command and how it failed (`EXIT_1` is an exit status). */
function unavailableReadLabel(reason: string, command: string): string {
  const exit = /^EXIT_(\d+)$/.exec(reason);
  const how = exit ? `ended with exit status ${exit[1]} and no usable output` : UNAVAILABLE_READ_WORDS[reason] ?? codeWords(reason);
  return `Command not available on device: "${command}" ${how}`;
}

/**
 * A failover run the start-window check refused after its job waited for a worker (`WINDOW_EXPIRED_QUEUED:<minutes>`, the
 * worker's measured wait between the request and the check, before any contact): the wait and that nothing was changed.
 */
function windowExpiredQueuedLabel(minutes: number): string {
  return `Did not start: waited ${minutes} min for a worker behind routine collections; nothing was changed on the device. `
    + "The approval window ended first; request a new approval if the failover is still wanted.";
}

/**
 * The words of an F5 login that ended on a question before the password was sent (job reason
 * `LOGIN_QUESTION_NOT_ANSWERED_<word>`); null for every other code. The same words as the server's `reason_words`.
 */
export function loginQuestionWords(code: string): string | null {
  const word = /^LOGIN_QUESTION_NOT_ANSWERED_(PROMPTS_[0-9]{1,3}|ECHO|CHANGE_QUESTION|CHANGE_TEXT|SECOND_QUESTION)$/.exec(code)?.[1];
  if (!word) return null;
  const why = word === "ECHO" ? "visible answer" : word.startsWith("CHANGE_") ? "password change" : "more than one question";
  return `the unit asked a question that is not answered; no password was sent (${why})`;
}

/**
 * Why a Palo Alto job got no API key (`KEYGEN_<class>`, the worker's keygen classification): not reachable or login
 * refused; null for every other code. The order matters: a named transport cause wins over the bare TIMEOUT.
 */
export function panKeygenWords(code: string | null | undefined): string | null {
  const value = /^KEYGEN_([A-Z0-9_]+)$/.exec((code ?? "").trim())?.[1];
  if (!value) return null;
  if (value === "LOGIN_REFUSED") return "Login refused: the firewall did not accept the account";
  if (value === "CREDENTIAL_UNRESOLVABLE") return "Not sent: the stored credential could not be read";
  if (value.includes("TLS_")) return "Secure connection to the firewall failed";
  if (value.includes("CONNECT_TIMEOUT")) return "Not reachable: the connection timed out";
  if (value.includes("CONNECT_REFUSED")) return "Not reachable: the connection was refused";
  if (value.includes("NO_ROUTE")) return "Not reachable: no route to the firewall";
  if (value.includes("DNS_UNRESOLVED")) return "Not reachable: the firewall's name could not be resolved";
  if (value.includes("CONNECTION_RESET")) return "Not reachable: the connection was reset";
  if (value.includes("TIMEOUT")) return "No answer in time from the firewall";
  if (value.startsWith("TRANSPORT") || value === "IO_ERROR") return "Not reachable: the connection failed";
  if (value === "DEVICE_BUSY" || /^HTTP_(429|5)/.test(value)) return "No API key: the firewall was busy or answered with a server error";
  if (value === "NO_KEY" || value === "EMPTY_KEY" || value === "MALFORMED_RESPONSE") {
    return "No API key: the firewall's answer could not be read";
  }
  return `No API key: ${codeWords(value)}`;
}

export function readinessReasonLabel(code: string | null | undefined): string {
  const value = (code ?? "").trim();
  if (!value) return "UNKNOWN";
  const question = loginQuestionWords(value) ?? panKeygenWords(value) ?? ruleChangeReasonWords(value);
  if (question) return question;
  // A job reason may carry the code behind its own prefix (`connect_failed: <code>`).
  // The confirm job also appends its duration: ` (after <n>ms)`.
  const closed = /: (CONNECTION_CLOSED_(?:BEFORE_LOGIN|BEFORE_PASSWORD|AFTER_PASSWORD))(?: \(after [0-9]+ms\))?$/.exec(value);
  if (closed) return REASON_LABELS[closed[1]];
  const unavailable = /^COMMAND_UNAVAILABLE:([A-Z0-9_]+):(.+)$/.exec(value);
  if (unavailable) return unavailableReadLabel(unavailable[1], unavailable[2]);
  const partial = /^partial:([A-Z0-9_]+)$/.exec(value);
  if (partial) return `Partial \u2014 ${codeWords(partial[1])}`;
  const queued = /^WINDOW_EXPIRED_QUEUED:(\d+)$/.exec(value);
  if (queued) return windowExpiredQueuedLabel(Number(queued[1]));
  return REASON_LABELS[value] ?? value;
}

/**
 * The stop words of a failover run: the return step (CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md), shared by the run's Reason line
 * and the resume panel, and the check reasons of the FortiGate and Check Point executors (`failoverStopWords.ts`).
 */
export const RETURN_STOP_WORDS: Readonly<Record<string, string>> = {
  RETURN_PREEMPTION_POSSIBLE: "Stopped before the write: the cluster is not in Active Up mode. Nothing was sent.",
  RETURN_TIMEOUT: "The former active did not rejoin as Standby within 60 s.",
  UNEXPECTED_ROLES: "Unexpected roles after the return command (possible preemption).",
  OUTCOME_UNCERTAIN: "The return command's outcome is uncertain. It is not resent.",
  ...FAILOVER_CHECK_STOP_WORDS,
};

/**
 * A stopped run's reason code in words: the stop words first, then the readiness words. A closed code with no words at all (a
 * future executor code) reads "Stopped with an unlisted code (CODE)", so the operator has a sentence and the code to quote;
 * free text the server wrote passes through.
 */
export function runStopLabel(code: string | null | undefined): string {
  const value = (code ?? "").trim();
  const words = RETURN_STOP_WORDS[value] ?? readinessReasonLabel(value);
  return words === value && isClosedStopCode(value) ? unlistedStopWords(value) : words;
}

/**
 * The terminal reasons that are really the outcome word of a completed job: a readiness check records READY / NOT_READY /
 * UNKNOWN there (the worker writes it as the terminal reason, not the outcome column), a log collection records that it
 * collected. Anything else on a completed job (`COMPLETED`, `completed in 8038ms`) says nothing and stays hidden.
 */
const COMPLETED_REASON_OUTCOMES: Readonly<Record<string, string>> = {
  TAKEN_BACK: "Taken back",
  READY: "Ready", NOT_READY: "Not ready", UNKNOWN: "UNKNOWN", PASS: "Pass", FAIL: "Fail",
  SYSTEM_LOG_COLLECTED: "Collected", SYSTEM_LOG_UNSUPPORTED_PLATFORM: "Platform not supported", OUTPUT_RECORDED: "Output recorded",
};

/** The counts an object-list read records as its reason; a host key warning may follow them. */
const OBJECT_LISTS_REASON = /^OBJECT_LISTS_(?:READ|PARTIAL) typesRead=(\d+) typesUnread=(\d+)/;
/** Whether a completed job's reason says that not every object type was read. */
export function objectListsPartial(reason: string | null | undefined): boolean {
  const counts = OBJECT_LISTS_REASON.exec((reason ?? "").trim());
  return !!counts && Number(counts[2]) > 0;
}

/** The outcome word a completed job's terminal reason carries, or null when the reason only repeats the state. */
export function completedReasonOutcome(reason: string | null | undefined): string | null {
  const value = (reason ?? "").trim();
  if (!value) return null;
  const counts = OBJECT_LISTS_REASON.exec(value);
  if (counts) {
    const read = `${counts[1]} object types read`;
    return Number(counts[2]) > 0 ? `Partial · ${read}, ${counts[2]} not read` : read;
  }
  return COMPLETED_REASON_OUTCOMES[value.toUpperCase()] ?? null;
}

// -------------------------------------------------------------------------------------------------------------------
// Actors
// -------------------------------------------------------------------------------------------------------------------

/**
 * An actor token in words. A service actor (`system:cp-failover-worker`, `system:scheduler`) reads `service · neXus
 * <name>`; a masked session actor (the `SN-` pseudonym the masked view gives every user) reads `Masked actor` with the
 * stable token kept beside it, so two rows by the same actor still compare. A plain user name passes through; nothing
 * here can unmask anybody -- the raw value is only what the server already sent.
 */
export function actorLabel(actor: string | null | undefined): PresentedValue {
  const value = (actor ?? "").trim();
  if (!value) return { label: "UNKNOWN", raw: null, known: false };
  const service = /^system:([a-z0-9-]+)$/i.exec(value);
  if (service) return { label: `service \u00b7 ${PRODUCT_NAME} ${service[1].replace(/-/g, " ")}`, raw: value, known: true };
  if (/^SN-[0-9A-F]{10}$/.test(value)) return { label: "Masked actor", raw: value, known: true };
  return { label: value, raw: null, known: false };
}

// -------------------------------------------------------------------------------------------------------------------
// Status words
// -------------------------------------------------------------------------------------------------------------------

/**
 * Tokens that keep their upper case: `UNKNOWN` is written UNKNOWN (fail-closed law), HA roles are identity and stay as
 * the device reported them (`ACTIVE`, `STANDBY`, `PRIMARY`, `PASSIVE`, `MASTER`, `BACKUP`), `DIFF` is a finding marker.
 */
const KEEP_UPPER: ReadonlySet<string> = new Set(["UNKNOWN", "ACTIVE", "STANDBY", "PRIMARY", "PASSIVE", "MASTER", "BACKUP", "DIFF", "N/A", "OK"]);

/** Whole-token spellings a plain sentence-case rule would get wrong. */
const STATUS_WORDS: Readonly<Record<string, string>> = {
  NOT_EVALUATED: "Not evaluated", NOT_READY: "Not ready", NOT_APPLICABLE: "Not applicable", NOT_ASSESSED: "Not assessed",
  NOT_EVIDENCED: "Not evidenced", NOT_COLLECTED: "Not collected", NOT_CONFIRMED: "Not confirmed", NOT_READ: "Not read yet",
  NOT_ENROLLED: "Not enrolled", NOT_SUPPORTED: "Not supported", PENDING_CONFIRMATION: "Pending confirmation",
  IN_PROGRESS: "In progress", OUTCOME_UNKNOWN: "Outcome UNKNOWN", INSUFFICIENT_EVIDENCE: "Insufficient evidence",
  COLLECTION_FAILED: "Collection failed", NON_COMPLIANT: "Non-compliant", COMPLIANT: "Compliant",
  OUT_OF_DATE: "Out of date", NOT_INSTALLED: "Not installed",
  NOT_STARTED_DEVICE_BUSY: "Not started: the device was busy",
  CURRENT: "Current", COMPLETE: "Complete", INCOMPLETE: "Incomplete", STALE: "Stale",
  DEVICE_LOCAL: "Device clock", CHANGED_ONLY: "Changed objects only", FULL: "Full read",
  WAITING_COLLECTION: "Waiting for collection", OBSERVED_PARTIAL: "Observed partial",
  OBSERVED_COMPLETE: "Observed complete", STALE_SNAPSHOT: "Stale snapshot",
  DISABLE_OBSERVED: "Disable observed", REMOVAL_OBSERVED: "Removal observed",
  REORDER_OBSERVED: "Reorder observed", MERGE_OBSERVED: "Merge observed",
  CREATED_OBSERVED: "Created observed", NOT_OBSERVED_YET: "Not observed yet", AMBIGUOUS: "Ambiguous",
  KEPT_VALID: "Kept (valid)", KEPT_INVALIDATED: "Kept (invalidated)", DRIFTED: "Drifted",
  OBSERVATION_RECORDED: "Observation recorded", REPORT_GENERATED: "Report generated",
  CERTIFIED: "Certified", NEVER_REVIEWED: "Never reviewed",
  REMOVAL_REQUESTED: "Removal requested", MODIFICATION_REQUESTED: "Modification requested",
  CHANGED_REVIEW_PENDING: "Changed (review pending)", CHANGE_OVERDUE: "Change overdue",
};

/**
 * The sentence-case rule for an upper-case status token (design language 2026-10-19, label map): `COMPLETED` becomes
 * `Completed`, `ENROLLED` becomes `Enrolled`, `NOT EVALUATED` and `NOT_EVALUATED` become `Not evaluated`. `UNKNOWN`
 * stays UNKNOWN and an HA role stays upper case; a value that is not an upper-case token (a sentence the server wrote,
 * a hostname) passes through unchanged; an absent value is UNKNOWN.
 */
export function statusWord(raw: string | null | undefined): string {
  const value = (raw ?? "").trim();
  if (!value) return "UNKNOWN";
  if (KEEP_UPPER.has(value)) return value;
  if (!/^[A-Z]+(?:[ _][A-Z]+)*$/.test(value)) return value; // not an upper-case status token (a sentence, a hostname, a code with digits)
  const token = value.replace(/\s+/g, "_");
  const known = STATUS_WORDS[token] ?? STATE_WORDS[token] ?? OUTCOME_WORDS[token];
  if (known) return known;
  const words = token.toLowerCase().split("_").filter(Boolean);
  if (words.length === 0) return value;
  return words[0].charAt(0).toUpperCase() + words[0].slice(1) + (words.length > 1 ? ` ${words.slice(1).join(" ")}` : "");
}

/** Cluster mode as the inventory and failover reads record it, in plain words; the raw value belongs on hover. */
const CLUSTER_MODE_WORDS: Readonly<Record<string, string>> = {
  HA: "High availability", HIGH_AVAILABILITY: "High availability", LOAD_SHARING: "Load sharing", VSLS: "Virtual system load sharing",
  ACTIVE_PASSIVE: "Active/passive", ACTIVE_ACTIVE: "Active/active", A_P: "Active/passive", A_A: "Active/active", VRRP: "VRRP",
};

/**
 * A cluster mode in plain words (`HA` becomes "High availability", `active-passive` becomes "Active/passive"). A mode
 * this map does not know passes through as it came (the server may already have written a sentence); an absent mode is
 * UNKNOWN, never a guess.
 */
export function clusterModeWord(raw: string | null | undefined): string {
  const value = (raw ?? "").trim();
  if (!value) return "UNKNOWN";
  if (value === "UNKNOWN") return value;
  if (!/^[A-Za-z]+(?:[_-][A-Za-z]+)*$/.test(value)) return value; // already a sentence (spaces)
  return CLUSTER_MODE_WORDS[value.toUpperCase().replace(/-/g, "_")] ?? value;
}

const STATE_WORDS: Readonly<Record<string, string>> = {
  COMPLETED: "Completed", SUCCEEDED: "Completed", FAILED: "Failed", CANCELLED: "Cancelled", REJECTED: "Rejected",
  REQUESTED: "Queued", CLAIMED: "Claimed", EXECUTING: "Running", OUTCOME_UNKNOWN: "Outcome UNKNOWN", RECONCILED: "Reconciled",
  SUBMITTED: "Submitted",
};

/** A job state in one word (`COMPLETED` becomes "Completed"); an unknown state is returned as it came. */
export function jobStateWord(state: string | null | undefined): string {
  const value = (state ?? "").trim();
  if (!value) return "UNKNOWN";
  return STATE_WORDS[value.toUpperCase()] ?? value;
}

/** Job outcome words as the worker records them (readiness, log collection): the word the operator reads. */
const OUTCOME_WORDS: Readonly<Record<string, string>> = {
  READY: "Ready", NOT_READY: "Not ready", PASS: "Pass", FAIL: "Fail", PARTIAL: "Partial", SUCCESS: "Completed",
  SUCCEEDED: "Completed", COMPLETED: "Completed", FAILURE: "Failed", FAILED: "Failed", UNKNOWN: "UNKNOWN", NOT_EVALUATED: "Not evaluated",
};

/**
 * The outcome a job record carries, in one word (`NOT_READY` becomes "Not ready"); an unknown outcome is returned as it
 * came, an absent one is null -- the caller decides what an empty cell says, this never invents a word.
 */
export function jobOutcomeWord(outcome: string | null | undefined): string | null {
  const value = (outcome ?? "").trim();
  if (!value) return null;
  return OUTCOME_WORDS[value.toUpperCase()] ?? value;
}

/** True when the outcome merely repeats the terminal state (SUCCESS on COMPLETED, FAILURE on FAILED) and says nothing new. */
export function outcomeEchoesState(outcome: string | null | undefined, state: string | null | undefined): boolean {
  const word = jobOutcomeWord(outcome);
  return word !== null && word === jobStateWord(state);
}

const ZONED_DAY = new Intl.DateTimeFormat("sv-SE", { timeZone: DISPLAY_TZ, year: "numeric", month: "2-digit", day: "2-digit" });
const ZONED_CLOCK = new Intl.DateTimeFormat("sv-SE", { timeZone: DISPLAY_TZ, hour: "2-digit", minute: "2-digit", hour12: false });

/** `06:01` in display time. */
export function formatClock(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : ZONED_CLOCK.format(d);
}

/**
 * One outcome line, `Completed · 8.0 s · 06:01`. The clock time is replaced by the full stamp when the run is not from
 * today, so an old run is never mistaken for a recent one. Parts that are not recorded are left out, never shown as 0.
 */
export function outcomeLine(run: {
  readonly state: string | null | undefined; readonly durationMs?: number | null; readonly at?: string | null;
}, now: Date = new Date()): string {
  const parts = [jobStateWord(run.state)];
  if (run.durationMs !== null && run.durationMs !== undefined && !Number.isNaN(run.durationMs)) parts.push(formatDuration(run.durationMs));
  if (run.at) {
    const when = new Date(run.at);
    if (!Number.isNaN(when.getTime())) {
      parts.push(ZONED_DAY.format(when) === ZONED_DAY.format(now) ? (formatClock(run.at) ?? "") : formatStamp(run.at));
    }
  }
  return parts.filter(Boolean).join(" · ");
}

/** A refused API request as text: the server's `code`, else its `error`, with the HTTP status: `CODE (HTTP 403)`; the code alone without a status; "Request failed (HTTP 500)" without a code. */
export function requestFailure(failure: { status?: number; body?: { code?: string; error?: string }; message?: string } | null | undefined): string {
  const code = failure?.body?.code ?? failure?.body?.error;
  const status = typeof failure?.status === "number" && failure.status > 0 ? `HTTP ${failure.status}` : null;
  if (code) return status ? `${code} (${status})` : code;
  if (status) return `Request failed (${status})`;
  return failure instanceof Error && failure.message ? failure.message : "Request failed";
}

/**
 * A device-log gap kind in the words an operator reads (UI review 2026-10-18, F-8): "Sequence gap suspected", and
 * "First collection: older content not fetched" for the normal first run rather than the jargon "initial baseline".
 * Moved here from `DeviceLogsPanel.tsx` (presenter lane); an unknown kind is humanised, never dropped.
 */
export function gapKindLabel(kind: string): string {
  switch (kind) {
    case "SEQ_GAP_SUSPECTED": return "Sequence gap suspected";
    case "INITIAL_BASELINE": return "First collection: older content not fetched";
    case "ROTATED_AWAY": return "Rotated away on the device";
    case "TRUNCATED": return "File truncated on the device";
    case "ANCHOR_MISMATCH": return "Saved position no longer matched";
    case "BACKLOG": return "Backlog on the device";
    case "COLLECTION_FAILED": return "Collection failed";
    case "PAGE_STALL": return "Paging stalled";
    case "RETENTION_SHORTENED_BY_CAP": return "Retention shortened by the storage cap";
    default: return kind.replace(/_/g, " ").toLowerCase().replace(/^./, (c) => c.toUpperCase());
  }
}

// -------------------------------------------------------------------------------------------------------------------
// Failure causes
// -------------------------------------------------------------------------------------------------------------------

/** Product and vendor names the worker writes in lower case inside a failure cause. */
const CAUSE_NAMES: ReadonlyArray<readonly [RegExp, string]> = [
  [/\bpalo alto\b/gi, "Palo Alto"], [/\bcheck point\b/gi, "Check Point"], [/\bfortigate\b/gi, "FortiGate"],
  [/\bfortimanager\b/gi, "FortiManager"], [/\bcisco asa\b/gi, "Cisco ASA"], [/\bpanorama\b/gi, "Panorama"],
];

const CAUSE_CODES: Readonly<Record<string, string>> = {
  connect_failed: "Connection failed", auth_failed: "Sign-in failed", timeout: "Timed out", parse_failed: "Output not understood",
};

/**
 * A failed job's cause in words. `connect_failed: palo alto key generation failed (10)` becomes `Connection failed:
 * Palo Alto key generation failed (10)`. A cause without a known code is returned as it came, with only the product
 * names capitalised; an absent cause is UNKNOWN.
 */
export function failureCauseLabel(reason: string | null | undefined): string {
  const value = (reason ?? "").trim();
  if (!value) return "UNKNOWN";
  const keygen = panKeygenWords(value);
  if (keygen) return keygen;
  const named = (text: string) => CAUSE_NAMES.reduce((acc, [re, name]) => acc.replace(re, name), text);
  const m = /^([a-z][a-z0-9_]*)\s*:\s*(.+)$/.exec(value);
  if (m) {
    const head = CAUSE_CODES[m[1]] ?? (m[1].charAt(0).toUpperCase() + m[1].slice(1).replace(/_/g, " "));
    const rest = named(m[2]);
    return `${head}: ${rest.charAt(0).toUpperCase()}${rest.slice(1)}`;
  }
  if (/^[a-z][a-z0-9_]*$/.test(value)) return CAUSE_CODES[value] ?? (value.charAt(0).toUpperCase() + value.slice(1).replace(/_/g, " "));
  return named(value);
}

// -------------------------------------------------------------------------------------------------------------------
// System-log sources, collection refusals, finding severities, and backup deviation categories
// -------------------------------------------------------------------------------------------------------------------

const SYSTEM_LOG_SOURCE_LABELS: Readonly<Record<string, string>> = {
  cp_messages: "messages", cp_fwd_elg: "fwd.elg", cp_cpd_elg: "cpd.elg", cp_cpwd_elg: "cpwd.elg", cp_fwk_elg: "fwk.elg",
  cp_mq_mng_elg: "mq_mng.elg", cp_spike_log: "spike log", cp_spike_csv: "spike csv", pan_system: "system", pan_config: "config",
  cp_sar_daily: "sar (daily)", cp_hcp_report: "HCP report", cp_spike_data: "Spike data", cp_crash_listing: "Crash listing",
};

export function systemLogSourceLabel(key: string): string {
  return SYSTEM_LOG_SOURCE_LABELS[key] ?? key;
}

export interface SystemLogCollectMessage {
  readonly tone: "ok" | "warn" | "bad";
  readonly text: string;
}

export function explainSystemLogRefusalCode(code: string, nextWindowStart?: string | null): string {
  switch (code) {
    case "OUTSIDE_JOB_WINDOW": {
      const next = nextWindowStart ? formatStamp(nextWindowStart.replace(/\[.*\]$/, "")) : null;
      return next && next !== "UNKNOWN"
        ? `Refused: outside the job window (next window at ${next})`
        : "Refused: outside the job window";
    }
    case "SYSTEM_LOG_VENDOR_UNSUPPORTED":
      return "Refused: unsupported vendor (system logs are collected from Check Point and Palo Alto gateways only)";
    case "SYSTEM_LOG_DISABLED_ON_MANAGEMENT":
      return "Refused: system-log collection is disabled on management servers";
    case "DEVICE_NOT_FOUND":
      return "Refused: device not found";
    case "BUSINESS_HOURS_CONFIRM_REQUIRED":
      return "Not started: business hours were not confirmed";
    default:
      return `Refused: ${code}`;
  }
}

export function describeSystemLogCollectOutcome(
  outcome: { readonly admitted?: number; readonly deduplicated?: number; readonly refusal_codes?: readonly string[]; readonly next_window_start?: string | null },
): SystemLogCollectMessage {
  if ((outcome.admitted ?? 0) > 0) {
    return { tone: "ok", text: "System-log collection queued as a new job. It starts as soon as a worker is free and reads only data newer than the last stored position." };
  }
  if ((outcome.deduplicated ?? 0) > 0) {
    return { tone: "warn", text: "No new job was created: the request matched a job that already exists. See the job state below." };
  }
  const codes = Array.isArray(outcome.refusal_codes) ? outcome.refusal_codes.filter((c): c is string => typeof c === "string") : [];
  if (codes.length > 0) {
    return { tone: "bad", text: codes.map((c) => explainSystemLogRefusalCode(c, outcome.next_window_start)).join(" · ") };
  }
  return { tone: "bad", text: "System-log collection refused." };
}

export function describeSystemLogCollectError(err: unknown): SystemLogCollectMessage {
  const e = err as { readonly status?: number; readonly body?: Record<string, unknown> } | null;
  const body = (e?.body ?? {}) as Record<string, unknown>;
  const nextWindow = typeof body.next_window_start === "string" ? body.next_window_start : null;
  const refusalCodes = Array.isArray(body.refusal_codes)
    ? body.refusal_codes.filter((c): c is string => typeof c === "string")
    : [];
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : "";
  const codes = refusalCodes.length > 0 ? refusalCodes : code ? [code] : [];
  if (codes.length > 0) {
    return { tone: "bad", text: codes.map((c) => explainSystemLogRefusalCode(c, nextWindow)).join(" · ") };
  }
  const reason = typeof body.reason === "string" ? body.reason : "";
  const status = typeof e?.status === "number" ? e.status : 0;
  const fallback = code || `request failed${status ? ` (status ${status})` : ""}`;
  return { tone: "bad", text: reason ? `Refused: ${reason}` : fallback };
}

export function logFindingSeverityTone(severity: "CRITICAL" | "ATTENTION" | "INFO" | "UNKNOWN"): Tone {
  switch (severity) {
    case "CRITICAL": return "bad";
    case "ATTENTION": return "warn";
    case "INFO": return "neutral";
    case "UNKNOWN": return "unknown";
  }
}

const BACKUP_CATEGORY_WORDS: Readonly<Record<string, string>> = {
  interfaces: "Interfaces",
  routing: "Routing",
  access_rules: "Access rules",
  nat: "NAT",
  admin_access: "Admin access",
  high_availability: "Cluster / HA",
};

export function backupCategoryWord(category: string): string {
  return BACKUP_CATEGORY_WORDS[category] ?? category;
}

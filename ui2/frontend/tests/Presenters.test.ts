import { describe, expect, it } from "vitest";
import {
  actorLabel, artefactClassLabel, completedReasonOutcome, formatClock, jobStateWord, jobTypeLabel, outcomeLine, presentRaw,
  failureCauseLabel, failoverRefusalLabel, readinessReasonLabel, runStopLabel, statusWord, clusterModeWord, vendorLabel,
} from "../src/ui-kit/presenters";
import { resultWords } from "../src/product-modules/operations/JobLogsPanel";
import { displayInputToIso, formatStamp, isoToDisplayInput } from "../src/ui-kit/time";

describe("vendor labels", () => {
  it.each([
    ["check_point", "Check Point"], ["palo_alto", "Palo Alto"], ["fortinet", "Fortinet"], ["cisco_asa", "Cisco ASA"],
    ["bluecoat", "Blue Coat"], ["infoblox", "Infoblox"], ["radware", "Radware"], ["pulse_secure", "Pulse Secure"],
  ])("names %s", (id, label) => expect(vendorLabel(id)).toBe(label));

  it("returns an id it does not know as it came, and writes UNKNOWN for an absent one", () => {
    expect(vendorLabel("some_new_vendor")).toBe("some_new_vendor");
    expect(vendorLabel(null)).toBe("UNKNOWN");
    expect(vendorLabel("  ")).toBe("UNKNOWN");
  });
});

describe("job type labels", () => {
  it.each([
    ["pan_failover_readiness", "Palo Alto readiness check"], ["asa_cluster_failover", "Cisco ASA readiness check"], ["fgt_failover_readiness", "FortiGate readiness check"], ["cp_failover_readiness", "Check Point readiness check"],
    ["cp_system_log_collect", "Check Point log collection"], ["pan_system_log_collect", "Palo Alto log collection"],
    ["cp_spike_layout_review", "Check Point Spike Detective layout review"],
    ["cp_inventory_collect", "Check Point inventory read"], ["fgt_configuration_collect", "FortiGate configuration read"],
    ["cp_gateway_backup", "Check Point backup"], ["cp_mds_export", "Check Point MDS export"], ["credential_canary", "Backup credential check"], ["cp_gaia_snapshot", "Check Point Gaia snapshot"],
    ["asa_config_backup", "Cisco ASA backup"], ["rdw_discovery_enumerate", "Radware discovery"], ["bcmc_discovery_enumerate", "Blue Coat discovery"],
    ["device_confirm_palo_alto", "Palo Alto identity check"], ["device_confirm_https", "Identity check"],
    ["packet_analysis_run", "Packet analysis"], ["data_sanitize_run", "Data sanitizer run"],
  ])("labels %s", (id, label) => expect(jobTypeLabel(id)).toBe(label));

  it("uses the vendor hint for the vendor-neutral ids", () => {
    expect(jobTypeLabel("device_confirm_https", "cisco_asa")).toBe("Cisco ASA identity check");
    expect(jobTypeLabel("https_diagnostic", "fortinet")).toBe("Fortinet diagnostic read");
  });

  it("returns a capability id it does not know unchanged", () => {
    expect(jobTypeLabel("brand_new_capability")).toBe("brand_new_capability");
    expect(jobTypeLabel("")).toBe("UNKNOWN");
  });
});

describe("Palo Alto jobs without an API key", () => {
  it.each([
    ["KEYGEN_TIMEOUT_CONNECT_TIMEOUT", "Not reachable: the connection timed out"],
    ["KEYGEN_TRANSPORT_ERROR_CONNECT_REFUSED", "Not reachable: the connection was refused"],
    ["KEYGEN_NO_ROUTE", "Not reachable: no route to the firewall"],
    ["KEYGEN_LOGIN_REFUSED", "Login refused: the firewall did not accept the account"],
    ["KEYGEN_NO_KEY", "No API key: the firewall's answer could not be read"],
    ["KEYGEN_MALFORMED_RESPONSE", "No API key: the firewall's answer could not be read"],
  ])("says %s in words on the Jobs page and in summaries", (code, words) => {
    expect(readinessReasonLabel(code)).toBe(words);
    expect(failureCauseLabel(code)).toBe(words);
    expect(resultWords({ state: "FAILED", outcome: null, terminal_reason: code } as never).reason).toBe(code);
  });
});

describe("readiness reasons", () => {
  it.each([
    ["CHECK_NOT_READY", "Pre-check failed"], ["INSUFFICIENT_EVIDENCE", "Insufficient evidence"],
    ["COMMAND_UNAVAILABLE", "Command not available on device (login environment)"],
    ["TRUSTED_CONNECTION_REQUIRED", "Trusted connection required"], ["UNSUPPORTED_MODE", "Cluster mode not supported"],
    ["OPEN_INCIDENT", "Open failover incident"],
    ["INITIATOR_NOT_AUTHORIZED_AT_START", "Stopped before contact: the requesting administrator no longer holds the role or is disabled"],
    ["APPROVER_NOT_AUTHORIZED_AT_START", "Stopped before contact: the approving administrator no longer holds the role or is disabled"],
    ["APPROVER_IS_INITIATOR_AT_START", "Stopped before contact: the approver and the requester are the same person"],
    ["DIRECTORY_AUTHORITY_STALE_AT_START", "Stopped before contact: directory group membership was not refreshed in time"],
    ["DIRECTORY_UNREACHABLE_AT_START", "Not started: the directory could not be reached to refresh group membership — retry"],
    ["VSX_VIRTUAL_SYSTEM_NOT_MOVED", "Stopped: a virtual system did not move with the chassis"],
    ["VSX_VIRTUAL_SYSTEM_NOT_RETURNED", "Stopped: a virtual system did not settle after the return"],
    ["VSX_CHASSIS_MODE_CHANGED", "The chassis mode changed since the approval: request a new one"],
    ["ALL_VIRTUAL_SYSTEMS_FAILED_OVER", "All virtual systems failed over"],
  ])("says %s in words", (code, words) => expect(readinessReasonLabel(code)).toBe(words));

  it.each([
    "ANSWERED_BY_SECONDARY", "CLUSTER_NOT_ELIGIBLE", "COMMAND_GATE_UNAVAILABLE", "CONTEXT_MOVE_FAILED_BEFORE_WRITE", "DEVICE_NOT_ELIGIBLE",
    "IDENTITY_MISMATCH", "INTERRUPTED", "MEMBERS_NOT_RESOLVED", "MUTATION_DISABLED_BEFORE_SEND", "PRIOR_ATTEMPT_NOT_REPLAYED",
  ])("the FortiGate executor stop code %s has words that are not the code, a hostname or an address", code => {
    const words = readinessReasonLabel(code);
    expect(words.length).toBeGreaterThan(10);
    expect(words).not.toBe(code);
    expect(words).not.toMatch(/[A-Z]{3,}_[A-Z]{3,}/);
    expect(words).not.toMatch(/\d+\.\d+\.\d+|\b[\w-]+\.(com|net|org|local|lan)\b|[0-9a-f]{2}(:[0-9a-f]{2}){3}/i);
  });

  it.each(["COMMAND_GATE_UNAVAILABLE", "CLUSTER_NOT_ELIGIBLE", "DEVICE_NOT_ELIGIBLE", "PRIOR_ATTEMPT_NOT_REPLAYED"])("%s says nothing was sent", code =>
    expect(readinessReasonLabel(code)).toMatch(/nothing/i));

  it.each(["CONTEXT_MOVE_FAILED_BEFORE_WRITE", "MUTATION_DISABLED_BEFORE_SEND", "MEMBERS_NOT_RESOLVED", "ANSWERED_BY_SECONDARY"])("%s says the switch command was not sent", code =>
    expect(readinessReasonLabel(code)).toContain("the switch command was not sent"));

  it.each(["INTERRUPTED", "IDENTITY_MISMATCH"])("%s claims nothing about the device and says to check both members", code => {
    expect(readinessReasonLabel(code)).toContain("check the role of both members before asking for another failover");
    expect(readinessReasonLabel(code)).not.toMatch(/not sent|nothing was sent/i);
  });

  it.each([
    "FAILOVER_TIMEOUT", "RETURN_TIMEOUT", "UNEXPECTED_ROLES", "RETURN_PREEMPTION_POSSIBLE", "OUTCOME_UNCERTAIN",
    "WINDOW_EXPIRED", "DISPATCH_OWNER_LOST", "POLL_BUDGET_EXHAUSTED", "READINESS_WRITE_REFUSED",
  ])("the run-level stop code %s reads as one sentence that says what the operator may do", code => {
    const words = readinessReasonLabel(code);
    expect(words).not.toBe(code);
    expect(words).toMatch(/^[A-Z][^.]*[.]$/);
    expect(words).not.toMatch(/\b(safe|safely|ok)\b/i);
    expect(words).not.toMatch(/[A-Z]{3,}_[A-Z]{3,}/);
  });

  it("says why a failover run that waited for a worker did not start, never as OK", () => {
    const words = readinessReasonLabel("WINDOW_EXPIRED_QUEUED:4");
    expect(words).toMatch(/^Did not start: waited 4 min for a worker behind routine collections; nothing was changed on the device\./);
    expect(words).not.toMatch(/\b(safe|safely|ok)\b/i);
    expect(words).not.toMatch(/[A-Z]{3,}_[A-Z]{3,}/);
    // A malformed wait is not invented: it passes through as sent, and the bare code keeps its own sentence.
    expect(readinessReasonLabel("WINDOW_EXPIRED_QUEUED:")).toBe("WINDOW_EXPIRED_QUEUED:");
    expect(readinessReasonLabel("WINDOW_EXPIRED")).toMatch(/^The approval window ended/);
  });

  it("passes a sentence the server wrote, or an unknown code, through unchanged", () => {
    expect(readinessReasonLabel("the readiness job was cancelled before the run started")).toBe("the readiness job was cancelled before the run started");
    expect(readinessReasonLabel("SOME_FUTURE_CODE")).toBe("SOME_FUTURE_CODE");
    expect(readinessReasonLabel("COMMAND_UNAVAILABLE:COMMAND_NOT_FOUND:cphaprob stat"))
      .toBe('Command not available on device: "cphaprob stat" was not found in the device login shell');
    expect(readinessReasonLabel("COMMAND_UNAVAILABLE:EXIT_1:cphaprob stat"))
      .toBe('Command not available on device: "cphaprob stat" ended with exit status 1 and no usable output');
    expect(readinessReasonLabel(undefined)).toBe("UNKNOWN");
  });
});

describe("status words", () => {
  it("names job states and keeps UNKNOWN as UNKNOWN", () => {
    expect(jobStateWord("COMPLETED")).toBe("Completed");
    expect(jobStateWord("REQUESTED")).toBe("Queued");
    expect(jobStateWord("EXECUTING")).toBe("Running");
    expect(jobStateWord("OUTCOME_UNKNOWN")).toBe("Outcome UNKNOWN");
    expect(jobStateWord("SOMETHING_NEW")).toBe("SOMETHING_NEW");
    expect(jobStateWord(null)).toBe("UNKNOWN");
  });

  it("writes one outcome line: state, duration, clock time of today", () => {
    const now = new Date("2026-10-18T09:00:00Z");
    expect(outcomeLine({ state: "COMPLETED", durationMs: 8038, at: "2026-10-18T03:01:00Z" }, now)).toBe("Completed · 8.0 s · 06:01");
  });

  it("writes the full stamp for a run that is not from today, and leaves out what is not recorded", () => {
    const now = new Date("2026-10-18T09:00:00Z");
    expect(outcomeLine({ state: "FAILED", durationMs: 52_100, at: "2026-10-17T03:01:00Z" }, now)).toBe("Failed · 52.1 s · 2026-10-17 06:01 GMT+3");
    expect(outcomeLine({ state: "COMPLETED" }, now)).toBe("Completed");
    expect(outcomeLine({ state: "COMPLETED", durationMs: null, at: null }, now)).toBe("Completed");
  });

  it("formats a clock time in display time", () => {
    expect(formatClock("2026-10-18T03:01:00Z")).toBe("06:01");
    expect(formatClock(null)).toBeNull();
  });
});

describe("raw value stays reachable", () => {
  it("returns the raw value beside a known label and none beside the raw fallback", () => {
    expect(presentRaw("pan_failover_readiness", (v) => jobTypeLabel(v))).toEqual({ label: "Palo Alto readiness check", raw: "pan_failover_readiness", known: true });
    expect(presentRaw("brand_new_capability", (v) => jobTypeLabel(v))).toEqual({ label: "brand_new_capability", raw: null, known: false });
    expect(presentRaw(undefined, vendorLabel)).toEqual({ label: "UNKNOWN", raw: null, known: false });
  });

  it("labels stored artefact classes and returns an unknown class as it came", () => {
    expect(artefactClassLabel("system_log")).toBe("System log");
    expect(artefactClassLabel("future_class")).toBe("future_class");
  });
});

describe("the one display stamp", () => {
  it("writes 2026-10-18 06:49 GMT+3 and UNKNOWN for an absent value", () => {
    expect(formatStamp("2026-10-18T03:49:30Z")).toBe("2026-10-18 06:49 GMT+3");
    expect(formatStamp(null)).toBe("UNKNOWN");
    expect(formatStamp("not a date")).toBe("not a date");
  });

  it("converts a picker value typed in display time to the UTC instant and back", () => {
    expect(displayInputToIso("2026-10-18T06:49")).toBe("2026-10-18T03:49:00.000Z");
    expect(isoToDisplayInput("2026-10-18T03:49:00.000Z")).toBe("2026-10-18T06:49");
    expect(displayInputToIso("")).toBeUndefined();
    expect(isoToDisplayInput(null)).toBe("");
  });
});

describe("RESULT words and actors (post-release review 2026-10-18, 2.4 / R8)", () => {
  it("reads a partial log-collection code as words with the raw code kept", () => {
    expect(readinessReasonLabel("partial:READ_SIZE_BELOW_OFFSET")).toBe("Partial \u2014 read size below offset");
    expect(presentRaw("partial:READ_SIZE_BELOW_OFFSET", readinessReasonLabel).raw).toBe("partial:READ_SIZE_BELOW_OFFSET");
  });
  it("takes the outcome word of a completed job from the terminal reason the worker wrote there", () => {
    expect(completedReasonOutcome("READY")).toBe("Ready");
    expect(completedReasonOutcome("NOT_READY")).toBe("Not ready");
    expect(completedReasonOutcome("UNKNOWN")).toBe("UNKNOWN");
    expect(completedReasonOutcome("SYSTEM_LOG_COLLECTED")).toBe("Collected");
    expect(completedReasonOutcome("COMPLETED")).toBeNull();
    expect(completedReasonOutcome("completed in 8038ms")).toBeNull();
    expect(resultWords({ state: "COMPLETED", outcome: null, terminal_reason: "NOT_READY" })).toEqual({ outcome: "Not ready", reason: null });
    expect(resultWords({ state: "COMPLETED", outcome: null, terminal_reason: "SYSTEM_LOG_COLLECTED" })).toEqual({ outcome: "Collected", reason: null });
    // a recorded outcome wins over the reason; a reason that only repeats the state stays hidden
    expect(resultWords({ state: "COMPLETED", outcome: "PARTIAL", terminal_reason: "SYSTEM_LOG_COLLECTED" })).toEqual({ outcome: "Partial", reason: null });
    expect(resultWords({ state: "COMPLETED", outcome: "SUCCESS", terminal_reason: "COMPLETED" })).toEqual({ outcome: null, reason: null });
    expect(resultWords({ state: "FAILED", outcome: null, terminal_reason: "partial:READ_SIZE_BELOW_OFFSET" })).toEqual({ outcome: null, reason: "partial:READ_SIZE_BELOW_OFFSET" });
  });
  it("names a service actor, keeps a masked session token beside its label and never rewrites a user", () => {
    expect(actorLabel("system:cp-failover-worker")).toEqual({ label: "service \u00b7 Overwatch cp failover worker", raw: "system:cp-failover-worker", known: true });
    expect(actorLabel("SN-2D0959634B")).toEqual({ label: "Masked actor", raw: "SN-2D0959634B", known: true });
    expect(actorLabel("ACTOR-01")).toEqual({ label: "ACTOR-01", raw: null, known: false });
    expect(actorLabel("")).toEqual({ label: "UNKNOWN", raw: null, known: false });
  });
});

describe("packet analysis states and cluster modes in words", () => {
  it.each([
    ["ANALYZED", "Analyzed"], ["ANALYZING", "Analyzing"], ["FAILED", "Failed"], ["QUEUED", "Queued"], ["NO_MATCH", "No match"],
    ["NOT_EVALUABLE", "Not evaluable"], ["STALE_POLICY", "Stale policy"], ["CLOCK CORRECTED", "Clock corrected"], ["UNKNOWN", "UNKNOWN"],
  ])("%s reads %s", (raw, word) => expect(statusWord(raw)).toBe(word));
  it.each([
    ["HA", "High availability"], ["LOAD_SHARING", "Load sharing"], ["VSLS", "Virtual system load sharing"], ["active-passive", "Active/passive"],
    ["High Availability", "High Availability"], ["something-new", "something-new"], [null, "UNKNOWN"], ["UNKNOWN", "UNKNOWN"],
  ])("cluster mode %s reads %s", (raw, word) => expect(clusterModeWord(raw)).toBe(word));
});

describe("requestFailure", () => {
  it("prefers code, then error, adds the HTTP status, and never hides the status", async () => {
    const { requestFailure } = await import("../src/ui-kit/presenters");
    expect(requestFailure({ status: 403, body: { error: "ACTION_REFUSED" } })).toBe("ACTION_REFUSED (HTTP 403)");
    expect(requestFailure({ status: 409, body: { code: "RUN_STILL_OWNED", error: "x" } })).toBe("RUN_STILL_OWNED (HTTP 409)");
    expect(requestFailure({ body: { code: "RUN_STILL_OWNED" } })).toBe("RUN_STILL_OWNED");
    expect(requestFailure({ status: 0, body: { error: "NETWORK" } })).toBe("NETWORK");
    expect(requestFailure({ status: 502, body: {} })).toBe("Request failed (HTTP 502)");
    expect(requestFailure(undefined)).toBe("Request failed");
  });
});

describe("failureCauseLabel and the label-map additions (UI review 2026-12-07, lane B)", () => {
  it("words a failure cause and capitalises product names", async () => {
    const { failureCauseLabel, statusWord, jobTypeLabel } = await import("../src/ui-kit/presenters");
    expect(failureCauseLabel("connect_failed: palo alto key generation failed")).toBe("Connection failed: Palo Alto key generation failed");
    expect(failureCauseLabel("timeout")).toBe("Timed out");
    expect(failureCauseLabel("")).toBe("UNKNOWN");
    expect(statusWord("OUT_OF_DATE")).toBe("Out of date");
    expect(statusWord("NOT_STARTED_DEVICE_BUSY")).toBe("Not started: the device was busy");
    expect(statusWord("DEVICE_LOCAL")).toBe("Device clock");
    expect(statusWord("UNKNOWN")).toBe("UNKNOWN");
    expect(jobTypeLabel("discovery_run")).toBe("Discovery run");
  });
});

/**
 * Every code the Check Point, Palo Alto and FortiGate executors (and the admission check they call before a write) can leave as
 * a run's message. The list is copied by hand from their stop sites, not read from Java, so a code added there without a label
 * here fails this test instead of falling back to the bare code. FortiGate check reasons (`Stop(r.reason())`) are not listed.
 */
const EXECUTOR_STOP_CODES = [
  "WINDOW_EXPIRED", "CLUSTER_NOT_ELIGIBLE", "DEVICE_NOT_ELIGIBLE", "PRIOR_ATTEMPT_NOT_REPLAYED", "OBSERVERS_NOT_DISTINCT", "FAILOVER_TIMEOUT",
  "POLL_BUDGET_EXHAUSTED", "RETURN_TIMEOUT", "MUTATION_DISABLED_BEFORE_SEND", "INTERRUPTED", "OUTCOME_UNCERTAIN", "PRECHECK_UNAVAILABLE",
  "MEMBERSHIP_CHANGED", "RESUME_STATE_UNKNOWN", "RESUME_PEER_NOT_ACTIVE", "RESUME_MEMBER_NOT_DOWN", "RETURN_PREEMPTION_POSSIBLE",
  "RESUME_BASELINE_UNAVAILABLE", "RESUME_WRITE_NOT_BOUND", "DISPATCH_OWNER_LOST", "ENDPOINT_MISSING", "IDENTITY_NOT_VERIFIED",
  "TRUSTED_CONNECTION_REQUIRED", "IDENTITY_NOT_RECORDED", "READINESS_WRITE_REFUSED", "COMMAND_GATE_UNAVAILABLE", "COMMAND_NOT_APPROVED",
  "COMMAND_GATE_MISMATCH", "VSX_CHASSIS_COMMANDS_NOT_APPROVED", "VSX_CHASSIS_MODE_UNKNOWN", "VSID_INVALID", "PRE_CONTACT_RECORD_FAILED",
  "PRE_CONTACT_UNCERTAIN", "COMMAND_UNAVAILABLE", "OUTPUT_UNAVAILABLE", "ATTEMPT_RECORD_FAILED", "UNEXPECTED_ROLES", "CHECK_NOT_READY",
  "AUTH_UNAVAILABLE", "FAILOVER_MUTATION_DISABLED", "FGT_FAILOVER_EXECUTION_OFF", "ADMISSION_UNAVAILABLE",
  "CONTEXT_MOVES_NOT_APPROVED", "CONTEXT_MOVE_FAILED_BEFORE_WRITE", "PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE", "PRIMARY_CHANGED_BEFORE_WRITE",
  "WRITE_REFUSED_BY_DEVICE", "UNEXPECTED_PROMPT_NOT_ANSWERED", "SENT_NOT_CONFIRMED", "MEMBERS_NOT_RESOLVED", "ANSWERING_UNIT_NOT_IDENTIFIED",
  "ANSWERED_BY_SECONDARY", "OVERRIDE_NOT_DISABLED", "POSTCHECK_FAILED", "IDENTITY_MISMATCH", "MEMBER_UNREACHABLE", "MEMBER_IDENTITY_CHANGED",
  // The admission decisions (JooqCpFailoverRepository mutationAdmission / admissionDecision) a worker records as the stop code.
  "OPEN_INCIDENT", "UNRESOLVED_DISPATCH", "FLEET_MUTATION_ACTIVE", "CONFIG_SYNC_ACTIVE", "WRONG_UNIT", "RUN_TERMINAL", "REQUEST_CHANGED",
  "REQUEST_BINDING_REQUIRED", "MEMBER_SET_CHANGED", "OUTSIDE_WINDOW", "OWNERSHIP_LOST", "DISPATCH_AUTHORITY_EXPIRED", "POLICY_CHANGED",
  "APPROVAL_REVOKED", "SECOND_APPROVAL_REQUIRED", "BUSINESS_HOURS_ACK_REQUIRED", "VS_RUN_ACTIVE", "CHASSIS_RUN_ACTIVE",
  "INITIATOR_NOT_AUTHORIZED_AT_START", "APPROVER_NOT_AUTHORIZED_AT_START", "APPROVER_IS_INITIATOR_AT_START", "DIRECTORY_AUTHORITY_STALE_AT_START",
] as const;

describe("stop codes of a failover run read in words (G2403-D37)", () => {
  it.each(EXECUTOR_STOP_CODES)("%s has words, and its words are not the bare code", code => {
    const words = readinessReasonLabel(code);
    expect(words).not.toBe(code);
    expect(words.length).toBeGreaterThan(10);
    expect(runStopLabel(code)).not.toBe(code);
    expect(words).not.toMatch(/^[A-Z][A-Z0-9_]+$/);
  });

  it.each([
    ["ADMISSION_UNAVAILABLE", "next command was not sent"],
    ["FLEET_MUTATION_ACTIVE", "Another failover or resume is already in progress"],
    ["UNRESOLVED_DISPATCH", "outcome is not resolved"],
    ["PRECHECK_UNAVAILABLE", "no failover command was sent"],
    ["PRE_CONTACT_RECORD_FAILED", "could not record a read"],
    ["PRE_CONTACT_UNCERTAIN", "whether that read reached the device is not known"],
    ["ATTEMPT_RECORD_FAILED", "result could not be recorded"],
    ["ENDPOINT_MISSING", "no management endpoint"],
    ["IDENTITY_NOT_VERIFIED", "recorded identity"],
    ["COMMAND_GATE_MISMATCH", "another approved command"],
    ["AUTH_UNAVAILABLE", "did not issue a key"],
  ])("%s says what stopped", (code, fragment) => {
    expect(readinessReasonLabel(code)).toContain(fragment);
  });

  it("never words a stop whose site cannot prove it as 'nothing was sent'", () => {
    // These stop sites can recur after an earlier command of the same run (reads after the switch, later admission checks).
    for (const code of ["ADMISSION_UNAVAILABLE", "FLEET_MUTATION_ACTIVE", "UNRESOLVED_DISPATCH", "PRE_CONTACT_RECORD_FAILED", "PRE_CONTACT_UNCERTAIN",
      "ATTEMPT_RECORD_FAILED", "IDENTITY_NOT_VERIFIED", "COMMAND_GATE_MISMATCH", "COMMAND_NOT_APPROVED"]) {
      expect(readinessReasonLabel(code).toLowerCase()).not.toContain("nothing was sent");
    }
  });

  it("an unknown closed stop code reads as an unlisted code with the code in it; free text and UNKNOWN are shown as they came", () => {
    // Other screens keep the raw fallback of readinessReasonLabel; only the run's stop label adds the sentence.
    expect(readinessReasonLabel("SOME_NEW_STOP_CODE")).toBe("SOME_NEW_STOP_CODE");
    expect(runStopLabel("SOME_NEW_STOP_CODE")).toBe("Stopped with an unlisted code (SOME_NEW_STOP_CODE)");
    expect(runStopLabel("  SOME_NEW_STOP_CODE ")).toBe("Stopped with an unlisted code (SOME_NEW_STOP_CODE)");
    expect(runStopLabel("The run stopped because the device said so.")).toBe("The run stopped because the device said so.");
    expect(runStopLabel("UNKNOWN")).toBe("UNKNOWN");
    expect(runStopLabel(null)).toBe("UNKNOWN");
  });
});

// The codes the executors can raise as a check stop today, copied from the Java sources and pinned there by
// `FailoverStopCodePinTest` (a new code fails that test until it is worded here): FgtFailoverChecks reasons of the blocking
// checks and the non-blocking ones the readiness views print, and the `checkFailed` codes of CpFailoverJobExecutor.
const FORTIGATE_CHECK_REASONS = [
  "HA_OFF", "HA_STATUS_NOT_RECOGNISED", "HA_MODE_NOT_RECOGNISED", "VCLUSTER_NOT_REPORTED", "MEMBER_LINES_INCONSISTENT", "NOT_TWO_MEMBERS",
  "ROLES_NOT_PRIMARY_SECONDARY", "RECORDED_SERIAL_MISSING", "ANSWERING_UNIT_NOT_IN_CLUSTER", "HA_HEALTH_NOT_REPORTED", "HA_HEALTH_NOT_OK",
  "HEARTBEAT_NOT_UP", "HBDEV_LINES_MISSING", "MONITORED_INTERFACE_DOWN", "MONITORED_COUNT_DIFFERS", "MONDEV_LINES_MISSING",
  "NO_MONITORED_INTERFACE", "DEVICE_BLOCK_FOR_UNKNOWN_MEMBER", "SYNC_NOT_DONE", "CONFIGURATION_STATUS_MISSING", "CHECKSUM_NOT_READ",
  "CHECKSUM_NOT_RECOGNISED", "CHECKSUM_DIFFERS", "SESSION_PICKUP_OFF", "SESSION_PICKUP_NOT_REPORTED", "SESSION_PICKUP_NOT_RECOGNISED",
  "HA_CONFIG_NOT_RECOGNISED", "SECONDARY_VERSION_NOT_OBSERVED", "OVERRIDE_ENABLED", "OVERRIDE_NOT_REPORTED", "OVERRIDE_NOT_RECOGNISED",
  "FAILOVER_FLAG_LATCHED", "FAILOVER_FLAG_NOT_RECOGNISED", "SWITCH_READS_NOT_AVAILABLE", "HISTORY_NOT_REPORTED", "DEVICE_CLOCK_NOT_READ",
  "TIME_IN_THE_FUTURE", "MEMBERS_NOT_RESOLVED", "ANSWERED_BY_SECONDARY", "IDENTITY_MISMATCH",
] as const;
const CHECK_POINT_STOP_CODES = [
  "CLUSTER_STATE_NOT_READY", "CLUSTER_RECOVERY_MODE_NOT_ACTIVE_UP", "CLUSTER_IP_TABLE_MISMATCH", "INTERFACE_NOT_READY", "STATE_SYNC_NOT_READY",
  "POLICY_NOT_MATCHED", "PNOTES_NOT_READY", "ROUTING_NOT_READY", "BOND_NOT_READY", "TRAFFIC_BELOW_TOLERANCE", "TRAFFIC_SCOPE_CHANGED",
] as const;
const REFUSAL_CODES = [
  "WRONG_INITIATOR", "NONCE_MISMATCH", "WRONG_POLICY", "POLICY_CHANGED", "OUTSIDE_WINDOW", "FLEET_MUTATION_ACTIVE", "UNRESOLVED_DISPATCH",
  "CONFIG_SYNC_ACTIVE", "WARNING_CONFIRMATION_REQUIRED", "MEMBER_SET_CHANGED",
] as const;

describe("every check stop code of the FortiGate and Check Point executors reads in a sentence", () => {
  it.each([...FORTIGATE_CHECK_REASONS, ...CHECK_POINT_STOP_CODES])("%s", code => {
    const words = runStopLabel(code);
    expect(words).not.toBe(code);
    expect(words.length).toBeGreaterThan(20);
    expect(words).not.toMatch(/^[A-Z][A-Z0-9_]+$/);
    expect(words).not.toMatch(/^Stopped with an unlisted code/);
  });
  it.each(FORTIGATE_CHECK_REASONS.filter(c => /NOT_REPORTED|NOT_RECOGNISED|NOT_READ|_MISSING|NOT_OBSERVED|NOT_AVAILABLE/.test(c)))(
    "%s says the check could not decide, never healthy and never a fault of the device", code => {
      const words = runStopLabel(code);
      expect(words).toContain("UNKNOWN");
      expect(words).not.toMatch(/\b(healthy|is fine|passed)\b/i);
    });
  it("an unlisted code reads as one, with the code to quote", () => {
    expect(runStopLabel("FUTURE_EXECUTOR_CODE")).toBe("Stopped with an unlisted code (FUTURE_EXECUTOR_CODE)");
  });
});

describe("the refusal codes of a failover start read in words", () => {
  it.each(REFUSAL_CODES)("%s", code => {
    const words = failoverRefusalLabel(code);
    expect(words).not.toBeNull();
    expect(words).not.toBe(code);
    expect(words!.length).toBeGreaterThan(20);
  });
  it("names the person who asked and the execution token", () => {
    expect(failoverRefusalLabel("WRONG_INITIATOR")).toContain("Only the person who asked");
    expect(failoverRefusalLabel("NONCE_MISMATCH")).toContain("execution token does not match");
  });
});

describe("failoverRefusalLabel", () => {
  it.each([
    ["SELF_APPROVAL", "The person who asked cannot approve their own request; a second administrator must."],
    ["REQUEST_CHANGED", "The approval request changed after you looked at it; read it again and use the new revision."],
    ["FAILOVER_MUTATION_DISABLED", "Failover writes are switched off on this server; nothing was sent."],
    ["SETTING_UNAVAILABLE", "The setting could not be read or changed; nothing was changed."],
    ["SETTING_NOT_SUPPORTED", "This setting exists for FortiGate only."],
    ["INCIDENT_RUN_STILL_OWNED", "A worker still owns the run; its incident cannot be released yet."],
  ])("%s reads in the sentence the command line uses", (code, words) => {
    expect(failoverRefusalLabel(code)).toBe(words);
  });
  it("falls back to a stop word the screen has, and is null for an unknown, empty or missing code", () => {
    expect(failoverRefusalLabel("MEMBERSHIP_CHANGED")).toBe(readinessReasonLabel("MEMBERSHIP_CHANGED"));
    expect(failoverRefusalLabel("SOME_NEW_REFUSAL")).toBeNull();
    expect(failoverRefusalLabel("")).toBeNull();
    expect(failoverRefusalLabel(undefined)).toBeNull();
  });
});

describe("object-list reads", () => {
  it("is named, says how many types were read and is never shown as whole with an unread type", () => {
    expect(jobTypeLabel("cp_policy_object_lists")).toBe("Object lists");
    expect(completedReasonOutcome("OBJECT_LISTS_READ typesRead=22 typesUnread=0")).toBe("22 object types read");
    expect(completedReasonOutcome("OBJECT_LISTS_PARTIAL typesRead=20 typesUnread=2; host_key_mismatch_warned: x"))
      .toBe("Partial · 20 object types read, 2 not read");
    expect(resultWords({ state: "COMPLETED", outcome: null, terminal_reason: "OBJECT_LISTS_PARTIAL typesRead=20 typesUnread=2" }))
      .toEqual({ outcome: "Partial · 20 object types read, 2 not read", reason: null });
  });
});

describe("the end of a rule change job's engine job", () => {
  it("says a known code in the rule change job's words, and shows an unknown code", () => {
    expect(readinessReasonLabel("STOPPED:MANAGER_WARNED")).toContain("answered a change with a warning");
    expect(readinessReasonLabel("STOPPED:PLAN_CHANGED")).toContain("no longer as the plan saw them");
    expect(readinessReasonLabel("STOPPED:SOME_NEW_CODE")).toBe("SOME_NEW_CODE");
  });

  it("leaves an old row as it came", () => expect(readinessReasonLabel("STOPPED")).toBe("STOPPED"));

  it("shows a full take back as the outcome of a completed job, and nothing for another completed end", () => {
    expect(resultWords({ state: "COMPLETED", outcome: "COMPLETED", terminal_reason: "TAKEN_BACK" }))
      .toEqual({ outcome: "Taken back", reason: null });
    expect(resultWords({ state: "COMPLETED", outcome: "COMPLETED", terminal_reason: "DONE:PUBLISHED" }))
      .toEqual({ outcome: null, reason: null });
  });
});

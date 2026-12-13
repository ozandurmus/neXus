/**
 * The words of the check reason codes a failover run can stop with (PO rule "words, not codes"): the FortiGate pre-check
 * reasons (`FgtFailoverChecks`, stopped as `Stop(r.reason(), ...)`) and the Check Point check stop codes (`checkFailed(...)`
 * of `CpFailoverJobExecutor`). One sentence each: what the check found and what the operator does next. The meaning is read
 * from the check's own definition in the repository; a code that says the check could not decide (not reported, not
 * recognised, not read) is worded as UNKNOWN and never as healthy or as a fault of the device. Whether anything was sent to a
 * device is not claimed here: the run view prints that from the run's own `mutationPossible`.
 *
 * Merged into `RETURN_STOP_WORDS` (presenters.ts), the one map `runStopLabel` reads. The Java side pins the exact set of codes
 * (`FailoverStopCodePinTest`): a new code fails that test until it is worded here and in `Presenters.test.ts`.
 */
export const FAILOVER_CHECK_STOP_WORDS: Readonly<Record<string, string>> = {
  // FortiGate check 1 (HA mode and roles).
  HA_OFF: "The pre-check found HA switched off on the FortiGate (standalone), so there is no pair to fail over; configure HA on the device, then run the pre-checks again.",
  HA_STATUS_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the HA status the primary reported was not recognised. Run the pre-checks again; if it repeats, report it.",
  HA_MODE_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the HA mode the primary reported is not recognised as active-passive, the only mode failover is offered for. Check the HA mode on the device.",
  VCLUSTER_NOT_REPORTED: "The check could not decide (UNKNOWN): the HA status did not say whether virtual clustering is in use. Run the pre-checks again; if it repeats, report it.",
  MEMBER_LINES_INCONSISTENT: "The check could not decide (UNKNOWN): the member lines of the HA status are missing or contradict each other. Run the pre-checks again; if it repeats, report it.",
  NOT_TWO_MEMBERS: "The HA status the primary reported lists fewer than two members, so there is no peer to fail over to; check that both units are in the cluster.",
  ROLES_NOT_PRIMARY_SECONDARY: "The HA status does not show one primary and one secondary; check the role of both members on the device.",
  RECORDED_SERIAL_MISSING: "The check could not decide (UNKNOWN): no identity is recorded for this unit, so the unit that answered could not be compared with it. Read the device identity again, then run the pre-checks.",
  ANSWERING_UNIT_NOT_IN_CLUSTER: "The check could not decide (UNKNOWN): the unit that answered is not one of the members the HA status lists. Check that the enrolled address reaches the cluster, then run the pre-checks again.",
  HA_HEALTH_NOT_REPORTED: "The check could not decide (UNKNOWN): the HA status did not report the health of the cluster. Run the pre-checks again; if it repeats, report it.",
  HA_HEALTH_NOT_OK: "The primary reports the health of the HA cluster as not OK; check the HA state on the device, then run the pre-checks again.",
  // FortiGate checks 2 and 3 (heartbeat and monitored interfaces).
  HEARTBEAT_NOT_UP: "A heartbeat interface is down in the HA status the primary reported; restore it on the device, then run the pre-checks again.",
  HBDEV_LINES_MISSING: "The check could not decide (UNKNOWN): the HA status lists no heartbeat interface lines for a member. Run the pre-checks again; if it repeats, report it.",
  MONITORED_INTERFACE_DOWN: "A monitored interface is down in the HA status the primary reported; restore it on the device, then run the pre-checks again.",
  MONITORED_COUNT_DIFFERS: "The members do not report the same number of monitored interfaces that are up; check the monitored interfaces on both members, then run the pre-checks again.",
  MONDEV_LINES_MISSING: "The check could not decide (UNKNOWN): the HA status lists no monitored interface lines for a member. Run the pre-checks again; if it repeats, report it.",
  NO_MONITORED_INTERFACE: "The check could not decide (UNKNOWN): the HA status lists no monitored interface on either member, so interface monitoring could not be checked.",
  DEVICE_BLOCK_FOR_UNKNOWN_MEMBER: "The check could not decide (UNKNOWN): the HA status describes interfaces of a unit that is not one of its members. Run the pre-checks again; if it repeats, report it.",
  // FortiGate check 4 (configuration sync).
  SYNC_NOT_DONE: "At least one member is not in sync with its peer in the HA status the primary reported; wait for the sync or fix it on the device, then run the pre-checks again.",
  CONFIGURATION_STATUS_MISSING: "The check could not decide (UNKNOWN): the HA status did not report the configuration status of a member. Run the pre-checks again; if it repeats, report it.",
  CHECKSUM_NOT_READ: "The check could not decide (UNKNOWN): the configuration checksums of the members were not read. Run the pre-checks again.",
  CHECKSUM_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the configuration checksums of the members were not recognised. Run the pre-checks again; if it repeats, report it.",
  CHECKSUM_DIFFERS: "The configuration checksums of the two members differ, so their configurations are not the same; bring them in sync on the device, then run the pre-checks again.",
  // FortiGate check 5 (session pick-up), check 7 (versions) and check 8 (switch preconditions).
  SESSION_PICKUP_OFF: "Session pick-up is switched off in the HA configuration, which the check requires; change it on the device, then run the pre-checks again.",
  SESSION_PICKUP_NOT_REPORTED: "The check could not decide (UNKNOWN): the HA configuration did not report session pick-up. Run the pre-checks again; if it repeats, report it.",
  SESSION_PICKUP_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the session pick-up setting of the HA configuration was not recognised. Run the pre-checks again; if it repeats, report it.",
  HA_CONFIG_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the HA configuration read from the device was not recognised. Run the pre-checks again; if it repeats, report it.",
  SECONDARY_VERSION_NOT_OBSERVED: "The check could not decide (UNKNOWN): the secondary's version is not read and could not be derived from the configuration sync. Run the pre-checks again once the pair is in sync.",
  OVERRIDE_ENABLED: "HA override is enabled in the HA configuration, which the switch preconditions do not allow; disable it on the device, then run the pre-checks again.",
  OVERRIDE_NOT_REPORTED: "The check could not decide (UNKNOWN): the HA configuration did not report the override setting. Run the pre-checks again; if it repeats, report it.",
  OVERRIDE_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the override setting of the HA configuration was not recognised. Run the pre-checks again; if it repeats, report it.",
  FAILOVER_FLAG_LATCHED: "The device reports its failover flag as set, which the switch preconditions do not allow; check the HA state on the device, then run the pre-checks again once it is clear.",
  FAILOVER_FLAG_NOT_RECOGNISED: "The check could not decide (UNKNOWN): the failover flag the device reported was not recognised. Run the pre-checks again; if it repeats, report it.",
  SWITCH_READS_NOT_AVAILABLE: "The check could not decide (UNKNOWN): the failover flag was not read from the device. Run the pre-checks again; if it repeats, report it.",
  // FortiGate checks 9 (last failover) and 6, which never decide a run; worded for the readiness views that print them.
  HISTORY_NOT_REPORTED: "The check could not decide (UNKNOWN): the HA status did not report when the last failover happened.",
  DEVICE_CLOCK_NOT_READ: "The check could not decide (UNKNOWN): the clock of the device was not read, so the age of the last failover is not known.",
  TIME_IN_THE_FUTURE: "The check could not decide (UNKNOWN): the last failover is dated after the device's own clock, so its age is not known.",
  // Check Point checks (CP contract sections 2, 3 and 14); each stops the run at that check, the check number is in the step list.
  CLUSTER_RECOVERY_MODE_NOT_ACTIVE_UP: "The pre-check could not confirm that the cluster is in Active Up recovery mode on both members, so the run stopped before any failover command; check the recovery mode on both members.",
  CLUSTER_IP_TABLE_MISMATCH: "The two members do not report the same cluster IP table, or a table could not be read, so the run stopped at that check; compare the cluster IP tables of both members, then run the pre-checks again.",
  INTERFACE_NOT_READY: "A cluster interface of a member is not up, or the interface list could not be read, so the run stopped at that check; check the cluster interfaces on both members, then run the pre-checks again.",
  STATE_SYNC_NOT_READY: "State synchronization between the members is not confirmed as ready, so the run stopped at that check; check the synchronization on both members, then run the pre-checks again.",
  POLICY_NOT_MATCHED: "The installed policy of the two members could not be confirmed as matching, so the run stopped at that check; check the installed policy on both members, then run the pre-checks again.",
  PNOTES_NOT_READY: "A critical device (pnote) of a member is in a problem state, or the list could not be read, so the run stopped at that check; check the critical devices on both members, then run the pre-checks again.",
  ROUTING_NOT_READY: "The routing check of the members did not pass (the new active member is expected to have the same routes as before), so the run stopped at that check; check the routing on both members.",
  BOND_NOT_READY: "A bond interface of a member is not up, or the bond list could not be read, so the run stopped at that check; check the bond interfaces on both members, then run the pre-checks again.",
  TRAFFIC_BELOW_TOLERANCE: "After the switch the new active member carries less traffic than the run requires, or the rate could not be confirmed, so the run stopped at that check; check the traffic on both members before asking for another failover.",
  TRAFFIC_SCOPE_CHANGED: "The cluster interfaces measured for traffic changed between the two readings, so the traffic comparison could not be decided (UNKNOWN); check the cluster interfaces on both members, then run the pre-checks again.",
};

/** A closed machine code: upper-case words joined by underscores, nothing else. */
const CLOSED_CODE = /^[A-Z][A-Z0-9_]*$/;

/** The sentence a stop code with no words reads as: a sentence for the operator and the code to quote. */
export function unlistedStopWords(code: string): string {
  return `${UNLISTED_STOP_PREFIX}${code})`;
}
export const UNLISTED_STOP_PREFIX = "Stopped with an unlisted code (";

/** True for a closed code that is not UNKNOWN: the shape a future executor code has; free text is not one. */
export function isClosedStopCode(value: string): boolean {
  return value !== "UNKNOWN" && CLOSED_CODE.test(value);
}

/**
 * The words of an incident's stored `reason` (failover incident card): the two values the server writes today. A run-stop
 * incident carries MUTATION_STOPPED, an estate-wide unresolved send carries UNRESOLVED_DISPATCH. Both name what the operator
 * does: verify the roles on the device, then a security_admin releases the incident (PO decision 2026-10-20 section 1).
 */
export const FAILOVER_INCIDENT_REASON_WORDS: Readonly<Record<string, string>> = {
  MUTATION_STOPPED: "A run stopped after a device write may have been sent and was not confirmed. Verify the roles on the device, then release the incident.",
  UNRESOLVED_DISPATCH: "A device write was dispatched and its outcome was never observed. Verify the roles on the device, then release the incident.",
};

/** The words for an incident reason; a code with no words is printed as it came, marked as unlisted (never hidden, never guessed). */
export function incidentReasonWords(code: string): string {
  return Object.prototype.hasOwnProperty.call(FAILOVER_INCIDENT_REASON_WORDS, code)
    ? FAILOVER_INCIDENT_REASON_WORDS[code] : `${code} (unlisted code)`;
}

package com.securityexpert.nexus.ui2.worker.failover;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Pins the exact set of check reason and stop codes the FortiGate and Check Point failover executors can raise, so a new code
 * fails here instead of reaching the operator as a bare machine code. The words live on the screen, in the other language:
 * {@code ui2/frontend/src/ui-kit/failoverStopWords.ts} (check reasons) and {@code presenters.ts} (the other stop codes), and the
 * table in {@code ui2/frontend/tests/Presenters.test.ts} asserts them. When this test fails: add the code's sentence there
 * first (one sentence: what the check found and what the operator does next), the new code to that table, and then to the
 * set below.
 */
class FailoverStopCodePinTest {
    private static final Path DIR = Path.of("src/main/java/com/securityexpert/nexus/ui2/worker/failover");

    /** Every reason of FgtFailoverChecks that can end a run or is printed by the readiness views: each has words. */
    private static final Set<String> FORTIGATE_CHECK_REASONS = Set.of(
        "ANSWERED_BY_SECONDARY", "ANSWERING_UNIT_NOT_IN_CLUSTER", "CHECKSUM_DIFFERS", "CHECKSUM_NOT_READ", "CHECKSUM_NOT_RECOGNISED",
        "CONFIGURATION_STATUS_MISSING", "DEVICE_BLOCK_FOR_UNKNOWN_MEMBER", "DEVICE_CLOCK_NOT_READ", "FAILOVER_FLAG_LATCHED",
        "FAILOVER_FLAG_NOT_RECOGNISED", "HA_CONFIG_NOT_RECOGNISED", "HA_HEALTH_NOT_OK", "HA_HEALTH_NOT_REPORTED",
        "HA_MODE_NOT_RECOGNISED", "HA_OFF", "HA_STATUS_NOT_RECOGNISED", "HBDEV_LINES_MISSING", "HEARTBEAT_NOT_UP",
        "HISTORY_NOT_REPORTED", "IDENTITY_MISMATCH", "MEMBERS_NOT_RESOLVED", "MEMBER_LINES_INCONSISTENT", "MONDEV_LINES_MISSING",
        "MONITORED_COUNT_DIFFERS", "MONITORED_INTERFACE_DOWN", "NOT_TWO_MEMBERS", "NO_MONITORED_INTERFACE", "OVERRIDE_ENABLED",
        "OVERRIDE_NOT_RECOGNISED", "OVERRIDE_NOT_REPORTED", "RECORDED_SERIAL_MISSING", "ROLES_NOT_PRIMARY_SECONDARY",
        "SECONDARY_VERSION_NOT_OBSERVED", "SESSION_PICKUP_NOT_RECOGNISED", "SESSION_PICKUP_NOT_REPORTED", "SESSION_PICKUP_OFF",
        "SWITCH_READS_NOT_AVAILABLE", "SYNC_NOT_DONE", "TIME_IN_THE_FUTURE", "VCLUSTER_NOT_REPORTED");

    /** The other upper-case tokens of that file: PASS reasons, the basis and evidence values. None is a stop code. */
    private static final Set<String> NOT_A_STOP = Set.of(
        "BOTH_MEMBERS", "HA_OK", "HEARTBEAT_UP", "MONITORED_UP", "NOT_EVALUATED", "NOT_READ", "NOT_READY", "NOT_REPORTED",
        "OLDER_THAN_6H", "PARITY_DERIVED_FROM_HA_SYNC", "PRIMARY_REPORT", "SESSION_PICKUP_ON", "SWITCH_PRECONDITIONS_OK",
        "SYNC_DONE", "UNMEASURED_INFORMATION", "UNSUPPORTED_MODE", "WITHIN_6H");

    private static final Set<String> CHECK_POINT_CHECK_STOPS = Set.of(
        "BOND_NOT_READY", "CLUSTER_IP_TABLE_MISMATCH", "CLUSTER_RECOVERY_MODE_NOT_ACTIVE_UP", "CLUSTER_STATE_NOT_READY",
        "INTERFACE_NOT_READY", "PNOTES_NOT_READY", "POLICY_NOT_MATCHED", "ROUTING_NOT_READY", "STATE_SYNC_NOT_READY",
        "TRAFFIC_BELOW_TOLERANCE", "TRAFFIC_SCOPE_CHANGED");

    private static final Set<String> FORTIGATE_EXECUTOR_STOPS = Set.of(
        "ANSWERED_BY_SECONDARY", "ANSWERING_UNIT_NOT_IDENTIFIED", "CLUSTER_NOT_ELIGIBLE", "COMMAND_GATE_UNAVAILABLE",
        "CONTEXT_MOVES_NOT_APPROVED", "CONTEXT_MOVE_FAILED_BEFORE_WRITE", "DEVICE_NOT_ELIGIBLE", "DISPATCH_OWNER_LOST",
        "IDENTITY_MISMATCH", "INTERRUPTED", "MEMBERS_NOT_RESOLVED", "MEMBER_IDENTITY_CHANGED", "MEMBER_UNREACHABLE",
        "MUTATION_DISABLED_BEFORE_SEND", "OUTCOME_UNCERTAIN", "OVERRIDE_NOT_DISABLED", "POSTCHECK_FAILED",
        "PRIMARY_CHANGED_BEFORE_WRITE", "PRIMARY_NOT_IDENTIFIED_BEFORE_WRITE", "PRIOR_ATTEMPT_NOT_REPLAYED", "SENT_NOT_CONFIRMED",
        "UNEXPECTED_PROMPT_NOT_ANSWERED", "UNEXPECTED_ROLES", "WINDOW_EXPIRED", "WRITE_REFUSED_BY_DEVICE");

    private static final String FIX = " - a failover stop code was added or removed: add its plain words to "
        + "ui2/frontend/src/ui-kit/failoverStopWords.ts (or presenters.ts) and to ui2/frontend/tests/Presenters.test.ts, then update this set";

    @Test
    @DisplayName("the FortiGate check reasons are exactly the pinned, worded set")
    void fortigateCheckReasons() throws IOException {
        Set<String> found = tokens("FgtFailoverChecks.java", "\"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\"");
        Set<String> expected = new TreeSet<>(FORTIGATE_CHECK_REASONS);
        expected.addAll(NOT_A_STOP);
        assertEquals(expected, found, "FgtFailoverChecks reasons" + FIX);
    }

    @Test
    @DisplayName("the Check Point check stop codes are exactly the pinned, worded set")
    void checkPointCheckStops() throws IOException {
        Set<String> found = tokens("CpFailoverJobExecutor.java", "checkFailed\\(\"([A-Z0-9_]+)\"");
        found.addAll(tokens("CpFailoverJobExecutor.java", "RECOVERY_MODE_REFUSAL\\s*=\\s*\"([A-Z0-9_]+)\""));
        assertEquals(CHECK_POINT_CHECK_STOPS, found, "CpFailoverJobExecutor checkFailed codes" + FIX);
    }

    @Test
    @DisplayName("the FortiGate executor's stop codes are exactly the pinned, worded set")
    void fortigateExecutorStops() throws IOException {
        assertEquals(FORTIGATE_EXECUTOR_STOPS, tokens("FgtFailoverExecutionJobExecutor.java", "new Stop\\(\"([A-Z0-9_]+)\""),
            "FgtFailoverExecutionJobExecutor Stop codes" + FIX);
    }

    private static Set<String> tokens(String file, String regex) throws IOException {
        Set<String> out = new TreeSet<>();
        Matcher m = Pattern.compile(regex).matcher(Files.readString(DIR.resolve(file)));
        while (m.find()) out.add(m.group(1));
        return out;
    }
}

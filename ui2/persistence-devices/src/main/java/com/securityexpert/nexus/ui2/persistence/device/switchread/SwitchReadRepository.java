package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The stored facts of the regular switch read (V442; docs/design/SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md sections 3.4
 * and 6.1). Interfaces and routes are in the inventory tables ({@code device_inventory_run}); this port holds the run, the outcome of
 * each command row and what the inventory tables cannot hold: VRFs, features, VDCs, HSRP groups and the route source facts. A class
 * that was not read in a run keeps its earlier data: the latest value of a class is that of the newest run whose row is {@code OK}.
 * No raw answer, host name or peer address is stored.
 *
 * <p>The regular read of a Cisco IOS XR or IOS router (PO 2026-12-26) is stored the same way, by class: {@code N1} version,
 * {@code N2} identity, {@code N4} routing tables, {@code N5} interfaces, {@code N6} the default table's routes, {@code N7}
 * HSRP and VRRP groups and {@code N8} the routes of the other tables.</p>
 */
public interface SwitchReadRepository {

    String STATE_COMPLETE = "COMPLETE";
    String STATE_PARTIAL = "PARTIAL";
    String STATE_FAILED = "FAILED";

    String ROW_OK = "OK";
    String ROW_NOT_READ = "NOT_READ";
    String ROW_NOT_SENT = "NOT_SENT";
    /** The class does not exist on this switch, so its command was not sent (V450: HSRP disabled). A read class: no entry. */
    String ROW_NOT_APPLICABLE = "NOT_APPLICABLE";

    /**
     * @param reason      closed code, only for a row that is not {@code OK}
     * @param itemCount   only for {@code OK}: what was read (N10 features listed, N3 VDCs, N4 VRFs, N5 interfaces, N6 prefixes,
     *                    N7 HSRP groups, N1 and N2 one each)
     * @param skippedCount entries the answer held that could not be read and are not stored: UNKNOWN, not absent
     */
    record RowOutcome(String rowId, String outcome, Optional<String> reason, Optional<Integer> itemCount, int skippedCount,
            Instant readAt) {
        public RowOutcome {
            Objects.requireNonNull(rowId, "rowId");
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(readAt, "readAt");
            reason = reason == null ? Optional.empty() : reason;
            itemCount = itemCount == null ? Optional.empty() : itemCount;
        }
    }

    /** {@code state} is {@code up}, {@code down} or {@code unknown}. */
    record Vrf(String name, String state) {}

    record Feature(String feature, String state) {}

    record Vdc(Optional<String> vdcId, String state) {}

    /**
     * One gateway redundancy group, own state only. {@code protocol} is {@code hsrp} or {@code vrrp}; {@code preempt} is null
     * where the read does not show it (the router briefs), which is not "no".
     */
    record HsrpGroup(String interfaceName, int group, boolean ipv6, Optional<Integer> priority, Boolean preempt, String state,
            Optional<String> virtualAddress, String protocol) {
        public static final String HSRP = "hsrp";
        public static final String VRRP = "vrrp";

        /** A switch HSRP group. */
        public HsrpGroup(String interfaceName, int group, boolean ipv6, Optional<Integer> priority, Boolean preempt,
                String state, Optional<String> virtualAddress) {
            this(interfaceName, group, ipv6, priority, preempt, state, virtualAddress, HSRP);
        }
    }

    /** Beside one {@code device_route} row: the vendor's source word as a closed class, preference and the next hop's VRF. */
    record RouteDetail(String routeId, Optional<String> source, Optional<Long> preference, Optional<String> nextHopVrf,
            Optional<Boolean> attached) {}

    record Run(String runId, String deviceId, String jobId, Optional<String> inventoryRunId, Instant startedAt, Instant finishedAt,
            String state, List<RowOutcome> rows, List<Vrf> vrfs, List<Feature> features, List<Vdc> vdcs,
            List<HsrpGroup> hsrpGroups, List<RouteDetail> routeDetails) {
        public Run {
            Objects.requireNonNull(runId, "runId");
            Objects.requireNonNull(deviceId, "deviceId");
            Objects.requireNonNull(jobId, "jobId");
            inventoryRunId = inventoryRunId == null ? Optional.empty() : inventoryRunId;
            Objects.requireNonNull(startedAt, "startedAt");
            Objects.requireNonNull(finishedAt, "finishedAt");
            Objects.requireNonNull(state, "state");
            rows = List.copyOf(rows);
            vrfs = List.copyOf(vrfs);
            features = List.copyOf(features);
            vdcs = List.copyOf(vdcs);
            hsrpGroups = List.copyOf(hsrpGroups);
            routeDetails = List.copyOf(routeDetails);
        }
    }

    /** The newest run of a device: how it ended, row by row. */
    record LastRun(Instant finishedAt, String state, List<RowOutcome> rows) {}

    /**
     * @param lastReadAt the finish time of the newest run that read at least one class
     * @param classes    the newest {@code OK} or {@code NOT_APPLICABLE} row of each class, with its own age
     */
    record Summary(Optional<LastRun> lastRun, Optional<Instant> lastReadAt, List<RowOutcome> classes) {
        public static final Summary NEVER = new Summary(Optional.empty(), Optional.empty(), List.of());
    }

    /**
     * The newest {@code OK} or {@code NOT_APPLICABLE} row of one class of a device, and the run that holds that class's facts.
     *
     * @param notApplicable the class did not exist on the switch then: the run holds no fact of it
     */
    record ClassRead(String runId, Optional<String> inventoryRunId, Instant readAt, int skippedCount, boolean notApplicable) {
        public ClassRead(String runId, Optional<String> inventoryRunId, Instant readAt, int skippedCount) {
            this(runId, inventoryRunId, readAt, skippedCount, false);
        }
    }

    void save(Run run, String actorFingerprint, String actionId);

    /** For each device, the newest {@code OK} or {@code NOT_APPLICABLE} read of every class named in {@code rowIds} that has one, by row id. */
    default Map<String, Map<String, ClassRead>> latestClassReads(List<String> deviceIds, List<String> rowIds) {
        return Map.of();
    }

    /** The finish time of the newest run that read every class; empty when none did. */
    default Optional<Instant> latestCompleteReadAt(String deviceId) {
        return Optional.empty();
    }

    /** The HSRP groups one run stored. */
    default List<HsrpGroup> hsrpGroups(String runId) {
        return List.of();
    }

    /** The feature states one run stored. */
    default List<Feature> features(String runId) {
        return List.of();
    }

    /** Route id to the vendor's source class, for the routes of one inventory run; routes without one are absent. */
    default Map<String, String> routeSources(String inventoryRunId) {
        return Map.of();
    }

    /** One entry per device that has at least one run. */
    Map<String, Summary> summaries(List<String> deviceIds);
}

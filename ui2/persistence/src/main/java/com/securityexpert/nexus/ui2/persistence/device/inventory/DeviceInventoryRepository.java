package com.securityexpert.nexus.ui2.persistence.device.inventory;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * {@code device_inventory_run}/{@code device_interface}/{@code
 * device_interface_address}/{@code device_route} persistence (migration
 * V13, 14C D-4). The shared read contract NXS-LOCAL-0159 and NXS-LOCAL-0160
 * both build to names this interface's shape and its three methods
 * exactly; changing either without a RELAY_QUESTION breaks 0160's build.
 */
public interface DeviceInventoryRepository {

    /**
     * Writes {@code run} and every child row (per-context interfaces,
     * their addresses, and routes) in one transaction. Never called with a
     * partially-assembled run -- the caller (worker.inventory's executor)
     * only calls this once the full per-context read/parse pass for the
     * job has succeeded. {@code actorFingerprint}/{@code actionId} carry
     * the audit context every mutation against an audited table requires
     * (AGENTS.md F3; this movement's tables are audited exactly like
     * {@code job_step_attempt}/{@code gate_registry}) -- not part of the
     * shared read contract, which only fixes the record shapes and the two
     * read methods below.
     */
    void recordRun(InventoryRun run, String actorFingerprint, String actionId);

    /** The newest run for one device, fully reassembled with its contexts, or empty if none was ever recorded. */
    Optional<InventoryRun> findLatestRun(String deviceId);

    /** One run by its id, fully reassembled, or empty. */
    default Optional<InventoryRun> findRun(String runId) {
        return Optional.empty();
    }

    /** True when the device has at least one recorded run; reads no child rows. */
    default boolean hasRun(String deviceId) {
        return findLatestRun(deviceId).isPresent();
    }

    /** The newest run's HA facts only (empty when the device has no run), without interfaces, addresses or routes. */
    default List<InventoryHaFact> findLatestHaFacts(String deviceId) {
        return findLatestRun(deviceId).stream().flatMap(run -> run.haFacts().stream()).toList();
    }

    /** Stored context identifiers only, without loading addresses, routes or raw topology. */
    default List<String> findLatestContextIds(String deviceId) {
        return findLatestRun(deviceId).stream().flatMap(run -> run.contexts().stream())
                .map(InventoryContext::context).distinct().sorted().toList();
    }

    /** Latest stored context identifiers for all devices, without expanding inventory children. */
    default java.util.Map<String, List<String>> findLatestContextIdsByDevice() {
        throw new UnsupportedOperationException("batched inventory contexts");
    }

    /**
     * The newest run of every enrolled Check Point device that reports a cluster virtual IPv4 address in it, read in one
     * statement. Empty by default: a reader without it knows no cluster's members.
     */
    default List<ClusterMemberRun> findClusterMemberRuns() {
        return List.of();
    }

    /** The newest run per device, for every device id in {@code deviceIds} that has at least one recorded run. */
    List<InventoryRun> findLatestRuns(List<String> deviceIds);

    /**
     * The newest run per device as its header: collection time and reported virtual systems. Its contexts, HA facts and
     * other child rows may be left out, so a caller must not read them. The default reassembles every run; the jOOQ
     * implementation reads the run table only.
     */
    default List<InventoryRun> findLatestRunHeaders(List<String> deviceIds) {
        return findLatestRuns(deviceIds);
    }

    /** Identity of a device's newest run: enough to tell that inventory changed, without any child row. */
    record RunStamp(String deviceId, String runId, Instant collectedAt) {
    }

    /**
     * The newest run's identity per device (devices without a run are absent). The default reassembles every run;
     * the jOOQ implementation reads the run table only.
     */
    default List<RunStamp> findLatestRunStamps(List<String> deviceIds) {
        return findLatestRuns(deviceIds).stream()
                .map(run -> new RunStamp(run.deviceId(), run.runId(), run.collectedAt())).toList();
    }
}

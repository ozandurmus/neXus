package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** Synthetic {@link PathPolicyCatalog}: snapshots by id, binding rows, serials; counts reads for the cache tests. */
public final class InMemoryPathPolicyCatalog implements PathPolicyCatalog {

    public final Map<String, PolicySnapshot> snapshots = new LinkedHashMap<>();
    public final Map<String, List<PolicyCollectionRepository.TargetBinding>> bindings = new HashMap<>();
    public final Map<String, String> serials = new HashMap<>();
    public final List<String> reads = new ArrayList<>();
    /** The stored expiring horizon this catalog reports (the 14-day default until a test sets one); reading it is not counted in {@link #reads}. */
    public java.time.Duration expiringHorizon = com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON;

    /** When a completed collection last confirmed a policy unchanged, by policy id; none until a test sets one. */
    public final Map<String, java.time.Instant> confirmed = new HashMap<>();

    @Override
    public Optional<java.time.Instant> confirmedUnchanged(String policyId) {
        return Optional.ofNullable(confirmed.get(policyId));
    }

    public InMemoryPathPolicyCatalog add(PolicySnapshot snapshot) {
        snapshots.put(snapshot.metadata().id(), snapshot);
        return this;
    }

    @Override
    public List<PolicySnapshot.Metadata> catalog() {
        reads.add("catalog");
        return snapshots.values().stream().map(PolicySnapshot::metadata).toList();
    }

    @Override
    public Optional<PolicySnapshot> find(String policyId) {
        reads.add("find:" + policyId);
        return Optional.ofNullable(snapshots.get(policyId));
    }

    @Override
    public List<PolicyCollectionRepository.TargetBinding> bindings(String policyId) {
        reads.add("bindings:" + policyId);
        return bindings.getOrDefault(policyId, List.of());
    }

    @Override
    public java.time.Duration expiringHorizon() {
        return expiringHorizon;
    }

    /** The stored inventory of the virtual system tie; a catalog holds none until a test sets it. Each read is counted. */
    public VirtualSystemTie.Estate estate;

    @Override
    public Optional<VirtualSystemTie.Estate> virtualSystems() {
        if (estate == null) return Optional.empty();
        reads.add("virtualSystems");
        return Optional.of(estate);
    }

    /** The stored gateway lists by {@code source/domain}; each read is counted. */
    public final Map<String, GatewayList> gatewayLists = new HashMap<>();

    @Override
    public Optional<GatewayList> gatewayList(String sourceId, String containerId) {
        reads.add("gatewayList:" + sourceId + "/" + containerId);
        return Optional.ofNullable(gatewayLists.get(sourceId + "/" + containerId));
    }

    @Override
    public Optional<String> panSerial(String deviceId) {
        reads.add("serial:" + deviceId);
        return Optional.ofNullable(serials.get(deviceId));
    }
}

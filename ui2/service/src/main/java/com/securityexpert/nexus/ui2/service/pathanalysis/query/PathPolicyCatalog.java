package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import java.util.Map;

/**
 * Stage A5a: the stored policy evidence a path query binds hops to, read only. The production implementation is
 * {@link StoredPathPolicyCatalog}; tests use synthetic snapshots. Nothing here writes.
 */
public interface PathPolicyCatalog {

    /** Metadata of every stored (and local fallback) policy snapshot, targets included. */
    List<PolicySnapshot.Metadata> catalog();

    /** One snapshot through the policy parse cache (never a second parse of an unchanged row). */
    Optional<PolicySnapshot> find(String policyId);

    /** The {@code policy_target_binding} rows of one Check Point package. */
    List<PolicyCollectionRepository.TargetBinding> bindings(String policyId);

    /**
     * The objects a rule's time or schedule references are read from, as the Policy lookup reads them (Check Point time stubs
     * joined with the domain inventory); {@code null} = the snapshot's own objects. It decides only whether a rule is left
     * out as proven expired.
     */
    default Map<String, PolicyObject> scheduleObjects(PolicySnapshot snapshot) {
        return null;
    }

    /**
     * The cluster members' address bounds for one query at {@code now}, so the inventory is read once per query; none when a
     * catalog has no inventory.
     */
    default ClusterMemberBounds clusterBounds(java.time.Instant now) {
        return ClusterMemberBounds.none();
    }

    /** How far ahead a schedule end counts as "expiring" for one query (the stored setting); the default 14 days when a catalog does not know it. */
    default java.time.Duration expiringHorizon() {
        return com.securityexpert.nexus.ui2.policy.PolicySchedule.DEFAULT_EXPIRING_HORIZON;
    }

    /**
     * The Check Point virtual systems of the stored inventory, read when a query meets one (run headers only). Empty: this
     * catalog holds no inventory, so no policy is tied by name.
     */
    default Optional<VirtualSystemTie.Estate> virtualSystems() {
        return Optional.empty();
    }

    /** The recorded serial of an enrolled Palo Alto firewall, only when it is unique both ways; empty = UNKNOWN. */
    Optional<String> panSerial(String deviceId);

    /** Whether the policy's manager no longer delivers it (a caveat on the hop, never a verdict). */
    default boolean notDelivered(String policyId) {
        return false;
    }
}

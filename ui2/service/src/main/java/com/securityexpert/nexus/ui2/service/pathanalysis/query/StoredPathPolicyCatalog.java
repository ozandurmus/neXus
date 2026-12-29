package com.securityexpert.nexus.ui2.service.pathanalysis.query;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.ClusterMemberBounds;
import com.securityexpert.nexus.ui2.service.policy.PolicyFirewallNames;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;

/**
 * {@link PathPolicyCatalog} over the stored policy plane: snapshots through {@link PolicyQueryService} (its versioned
 * parse cache and single-flight load, so a path query never re-parses an unchanged snapshot), bindings from V185
 * {@code policy_target_binding}, serials from {@link PolicyFirewallNames} (the exact serial relation the Policy screen
 * uses: a serial shared by two devices proves neither), virtual system names from the Check Point gateways' latest
 * inventory run headers, the installed policy of a firewall from the stored {@code gateways-and-servers} list.
 */
public final class StoredPathPolicyCatalog implements PathPolicyCatalog {

    private final PolicyQueryService policies;
    private final PolicyCollectionRepository collections;
    private final PolicyFirewallNames firewalls;

    private final DeviceRepository devices;
    private final DeviceInventoryRepository inventory;

    public StoredPathPolicyCatalog(PolicyQueryService policies, PolicyCollectionRepository collections,
            PolicyFirewallNames firewalls, DeviceRepository devices, DeviceInventoryRepository inventory) {
        this.devices = Objects.requireNonNull(devices, "devices");
        this.inventory = Objects.requireNonNull(inventory, "inventory");
        this.policies = Objects.requireNonNull(policies, "policies");
        this.collections = Objects.requireNonNull(collections, "collections");
        this.firewalls = Objects.requireNonNull(firewalls, "firewalls");
    }

    @Override
    public List<PolicySnapshot.Metadata> catalog() {
        return policies.catalog();
    }

    @Override
    public Optional<PolicySnapshot> find(String policyId) {
        return policies.find(policyId);
    }

    @Override
    public boolean notDelivered(String policyId) {
        return policies.notDelivered(policyId);
    }

    @Override
    public Optional<java.time.Instant> confirmedUnchanged(String policyId) {
        return policies.confirmedUnchanged(policyId);
    }

    @Override
    public Optional<GatewayList> gatewayList(String sourceId, String containerId) {
        return policies.gatewayInventory(sourceId, containerId)
                .map(list -> new GatewayList(list, policies.inventoryLinks(sourceId, containerId)));
    }

    @Override
    public List<PolicyCollectionRepository.TargetBinding> bindings(String policyId) {
        return collections.targetBindings(policyId);
    }

    @Override
    public ClusterMemberBounds clusterBounds(java.time.Instant now) {
        return policies.clusterBounds(now);
    }

    @Override
    public Map<String, PolicySnapshot.PolicyObject> scheduleObjects(PolicySnapshot snapshot) {
        return policies.scheduleObjects(snapshot);
    }

    @Override
    public java.time.Duration expiringHorizon() {
        return policies.expiringHorizon();
    }

    @Override
    public Optional<VirtualSystemTie.Estate> virtualSystems() {
        List<DeviceSummaryRecord> listed = devices.listAll();
        Map<String, InventoryRun> runs = inventory
                .findLatestRunHeaders(listed.stream().map(DeviceSummaryRecord::deviceId).toList()).stream()
                .collect(Collectors.toMap(InventoryRun::deviceId, Function.identity(), (first, second) -> first));
        return Optional.of(new VirtualSystemTie.Estate(
                new VirtualSystemLookup(listed, id -> Optional.ofNullable(runs.get(id))), runs::get));
    }

    @Override
    public Optional<String> panSerial(String deviceId) {
        return firewalls.serialOfDevice(deviceId);
    }
}

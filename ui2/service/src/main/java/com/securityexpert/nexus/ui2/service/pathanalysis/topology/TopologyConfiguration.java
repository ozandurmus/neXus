package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.Executors;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.topology.JooqLoadBalancerTopologyReads;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;

/** Path analysis stage A3 composition: the V186 repository and the in-memory topology service. */
@Configuration
public class TopologyConfiguration {

    @Bean
    public TopologyRepository topologyRepository(TransactionBoundary transactionBoundary) {
        return new JooqTopologyRepository(transactionBoundary);
    }

    @Bean
    public ManagementVsSource managementVsSource(TransactionBoundary transactionBoundary,
            com.fasterxml.jackson.databind.ObjectMapper mapper) {
        return new PolicyManagementVsSource(transactionBoundary, mapper);
    }

    /**
     * Switches as routing nodes (switch-nodes amendment 2026-12-24, DRAFT). Off until the Product Owner accepts it on a
     * measured result; off means no switch row is read and the topology is unchanged.
     */
    @Bean
    public SwitchTopologySource switchTopologySource(
            @Value("${ui2.topology.switch-nodes.enabled:false}") boolean enabled, DeviceRepository deviceRepository,
            DeviceDeclaredNameRepository declaredNames, DeviceInventoryRepository deviceInventoryRepository,
            TransactionBoundary transactionBoundary) {
        return enabled
                ? new StoredSwitchTopologySource(deviceRepository, declaredNames, deviceInventoryRepository,
                        new JooqSwitchReadRepository(transactionBoundary))
                : SwitchTopologySource.NONE;
    }

    /**
     * ACI fabric VRFs as routing nodes (ACI-nodes amendment 2026-12-24, DRAFT). Off until the Product Owner accepts it
     * on a measured result; off means no APIC row is read and the topology is unchanged.
     *
     * <p>{@code fabric-contracts} (ACI-contracts amendment 2026-12-25 §6) asks the contracts at every routed entry into a
     * fabric VRF and shows the answer on that step only. Off: the contracts are never asked and results are unchanged.</p>
     */
    @Bean
    public FabricTopologySource fabricTopologySource(
            @Value("${ui2.topology.fabric-nodes.enabled:false}") boolean enabled,
            @Value("${ui2.topology.fabric-contracts.enabled:false}") boolean contracts, DeviceRepository deviceRepository,
            DeviceDeclaredNameRepository declaredNames, TransactionBoundary transactionBoundary) {
        return enabled
                ? new StoredFabricTopologySource(deviceRepository, declaredNames,
                        new JooqTopologySourceRepository(transactionBoundary), contracts)
                : FabricTopologySource.NONE;
    }

    /**
     * BIG-IP and NetScaler units as nodes (load balancer path hop contract section 1, DRAFT). Off until the Product Owner
     * accepts it on a measured result; off means no load balancer row is read and the topology is unchanged.
     */
    @Bean
    public LoadBalancerTopologySource loadBalancerTopologySource(
            @Value("${ui2.topology.load-balancer-nodes.enabled:false}") boolean enabled, DeviceRepository deviceRepository,
            DeviceDeclaredNameRepository declaredNames, TransactionBoundary transactionBoundary) {
        return enabled
                ? new StoredLoadBalancerTopologySource(deviceRepository, declaredNames,
                        new JooqLoadBalancerTopologyReads(transactionBoundary))
                : LoadBalancerTopologySource.NONE;
    }

    /**
     * {@code passive-site-name-parts} (PO record 2026-12-28): a unit whose every member's name has one of these as a
     * whole part stands at the passive site and is left out beside another holder of an address. Empty switches it off.
     */
    @Bean
    public TopologyService topologyService(DeviceRepository deviceRepository,
            DeviceInventoryRepository deviceInventoryRepository, TopologyRepository topologyRepository,
            ManagementVsSource managementVsSource,
            org.springframework.beans.factory.ObjectProvider<InterfaceNameSource> interfaceNameSource,
            SwitchTopologySource switchTopologySource, FabricTopologySource fabricTopologySource,
            LoadBalancerTopologySource loadBalancerTopologySource,
            @Value("${ui2.topology.passive-site-name-parts:odm}") String passiveSiteNameParts) {
        return new TopologyService(deviceRepository, deviceInventoryRepository, topologyRepository, Clock.systemUTC(),
                managementVsSource, interfaceNameSource.getIfAvailable(() -> InterfaceNameSource.NONE),
                switchTopologySource, fabricTopologySource, PassiveSite.nameParts(passiveSiteNameParts),
                loadBalancerTopologySource);
    }

    /**
     * System-actor rebuild at startup and after an inventory change (see {@link TopologyAutoRebuild}). Independent of
     * {@code ui2.scheduling.enabled}: it uses no scheduler. {@code ui2.topology.auto-rebuild.enabled=false} turns it off.
     */
    @Bean
    @ConditionalOnProperty(name = "ui2.topology.auto-rebuild.enabled", havingValue = "true", matchIfMissing = true)
    public TopologyAutoRebuild topologyAutoRebuild(TopologyService topologyService,
            @Value("${ui2.topology.auto-rebuild.check-interval:PT1M}") Duration checkInterval,
            @Value("${ui2.topology.auto-rebuild.min-gap:PT5M}") Duration minGap) {
        // Created here, not as a bean, so Spring does not manage (and shut down) it; the thread is a daemon.
        return new TopologyAutoRebuild(topologyService, Clock.systemUTC(), Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "topology-auto-rebuild");
            thread.setDaemon(true);
            return thread;
        }), checkInterval, minGap);
    }
}

package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.ConnectedNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.JooqConnectedNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.JooqLabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.label.LabelService;
import com.securityexpert.nexus.ui2.service.label.LabelTargets;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Wiring of the firewall and policy labels (PO decision 2026-12-23): stored devices and policies only. */
@Configuration
public class LabelConfiguration {
    private static final Logger LOG = LoggerFactory.getLogger(LabelConfiguration.class);

    @Bean
    public LabelRepository labelRepository(TransactionBoundary transactionBoundary) {
        return new JooqLabelRepository(transactionBoundary);
    }

    @Bean
    public ConnectedNetworkRepository connectedNetworkRepository(TransactionBoundary transactionBoundary) {
        return new JooqConnectedNetworkRepository(transactionBoundary);
    }

    @Bean
    public LabelTargets labelTargets(ObjectProvider<DeviceRepository> devices,
            ObjectProvider<DeviceDeclaredNameRepository> declaredNames, ObjectProvider<PolicyQueryService> policies) {
        return new LabelTargets() {
            @Override
            public List<DeviceTarget> devices() {
                DeviceRepository repository = devices.getIfAvailable();
                if (repository == null) return List.of();
                var declared = declaredNames.getIfAvailable(() -> DeviceDeclaredNameRepository.NONE).findAll();
                return repository.listAll().stream().map(d -> new DeviceTarget(d.deviceId(), d.observedHostname().orElse(null),
                        declared.containsKey(d.deviceId()) ? declared.get(d.deviceId()).name() : null,
                        d.clusterMemberRef().orElse(null), d.vendorHint(), d.role(), d.managementIp().orElse(null))).toList();
            }

            @Override
            public PolicyTargets policies() {
                PolicyQueryService query = policies.getIfAvailable();
                if (query == null) return new PolicyTargets(List.of(), false);
                try {
                    return new PolicyTargets(targetsOf(query.catalog()), true);
                } catch (RuntimeException unreadable) {
                    // A local firewall's policy could not be read: list what is stored and say the list is partial.
                    LOG.warn("label_policy_list_partial error_class={}", unreadable.getClass().getSimpleName());
                    return new PolicyTargets(targetsOf(query.storedCatalog()), false);
                }
            }
        };
    }

    private static List<LabelTargets.PolicyTarget> targetsOf(List<PolicySnapshot.Metadata> catalog) {
        List<LabelTargets.PolicyTarget> out = new ArrayList<>();
        for (PolicySnapshot.Metadata m : catalog) {
            out.add(new LabelTargets.PolicyTarget(m.id(), m.sourceId(), m.name(), m.containerName(), m.vendor(),
                    m.targets().stream().map(PolicySnapshot.Target::deviceId).distinct().toList()));
        }
        return out;
    }

    @Bean
    public LabelService labelService(LabelRepository repository, LabelTargets targets,
            ObjectProvider<TopologyNamePseudonymizer> names, ObjectProvider<SubnetPreservingIpMasker> ips,
            ConnectedNetworkRepository connected, ObjectProvider<IpamNetworkRepository> networks) {
        return new LabelService(repository, targets, names.getIfAvailable(), ips.getIfAvailable(), connected, () -> {
            IpamNetworkRepository ipam = networks.getIfAvailable();
            return ipam == null ? List.of() : ipam.mapping();
        }, Clock.systemUTC());
    }
}

package com.securityexpert.nexus.ui2.service.boot;

import java.util.List;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqAccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqPathComparisonStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqTufinConnectionLog;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqTufinRuleQueryStore;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchReadRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.topology.JooqTopologySourceRepository;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort;
import com.securityexpert.nexus.ui2.service.accesspath.AccessPathService;
import com.securityexpert.nexus.ui2.service.accesspath.NextHopKnowledge;
import com.securityexpert.nexus.ui2.service.accesspath.PathComparisonService;
import com.securityexpert.nexus.ui2.service.accesspath.PathMiddleService;
import com.securityexpert.nexus.ui2.service.accesspath.StoredMiddleReadSource;
import com.securityexpert.nexus.ui2.service.accesspath.TufinConnectionService;
import com.securityexpert.nexus.ui2.service.accesspath.TufinLogins;
import com.securityexpert.nexus.ui2.service.accesspath.TufinRuleQueryService;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathFirewallRules;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.PathQueryService;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.MapMiddleSource;
import com.securityexpert.nexus.ui2.service.pathanalysis.topology.TopologyService;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Wiring of the access path report (PO_DECISION_RECORD_2026_12_23): its runs are asked by the worker, never by the service. */
@Configuration
public class AccessPathConfiguration {

    @Bean
    public AccessPathStore accessPathStore(TransactionBoundary transactionBoundary) {
        return new JooqAccessPathStore(transactionBoundary);
    }

    @Bean
    public AccessPathService accessPathService(AccessPathStore store, ObjectProvider<TopologyNamePseudonymizer> names,
            ObjectProvider<SubnetPreservingIpMasker> ips) {
        return new AccessPathService(store, names.getIfAvailable(), ips.getIfAvailable());
    }

    /** The path check: stored Tufin answers beside the paths Overwatch finds now; it asks neither Tufin nor a device. */
    @Bean
    public PathComparisonService pathComparisonService(AccessPathStore store, TransactionBoundary transactionBoundary,
            PathQueryService paths, TopologyService topology, PathFirewallRules pathFirewallRules, DeviceRepository devices,
            DeviceInventoryRepository inventory,
            ObjectProvider<TopologyNamePseudonymizer> names, ObjectProvider<SubnetPreservingIpMasker> ips) {
        return new PathComparisonService(store, new JooqPathComparisonStore(transactionBoundary),
                request -> paths.query(request, false), topology::current, pathFirewallRules,
                deviceId -> devices.findSummary(deviceId).flatMap(DeviceSummaryRecord::observedHostname),
                new NextHopKnowledge(devices, inventory)::holders,
                names.getIfAvailable(), ips.getIfAvailable());
    }

    /** The devices between the firewalls on the Network map: stored path records and device reads, for the drawing. */
    @Bean
    public MapMiddleSource mapMiddleSource(AccessPathStore store, PathFirewallRules pathFirewallRules,
            ObjectProvider<IpamNetworkRepository> ipam, ObjectProvider<TopologyNamePseudonymizer> names,
            ObjectProvider<SubnetPreservingIpMasker> ips, DeviceRepository devices,
            DeviceDeclaredNameRepository declaredNames, DeviceInventoryRepository inventory,
            TransactionBoundary transactionBoundary) {
        return new PathMiddleService(store, pathFirewallRules::identifiersForRun, ipam.getIfAvailable(),
                names.getIfAvailable(), ips.getIfAvailable(),
                new StoredMiddleReadSource(devices, declaredNames, inventory,
                        new JooqSwitchReadRepository(transactionBoundary),
                        new JooqTopologySourceRepository(transactionBoundary)));
    }

    /** The ready-made rule queries (V427): queued here, asked by the worker. */
    @Bean
    public TufinRuleQueryService tufinRuleQueryService(TransactionBoundary transactionBoundary, AccessPathStore store,
            ObjectProvider<TopologyNamePseudonymizer> names, ObjectProvider<SubnetPreservingIpMasker> ips) {
        return new TufinRuleQueryService(new JooqTufinRuleQueryStore(transactionBoundary), store, names.getIfAvailable(),
                ips.getIfAvailable());
    }

    /** The settings card: the one place the service itself asks Tufin, and only for the connection test. */
    @Bean
    public TufinConnectionService tufinConnectionService(AccessPathStore store, TransactionBoundary transactionBoundary,
            CredentialStorePort credentials, CredentialRepository records, CredentialStoreCipher cipher) {
        var trust = new HttpsCertificateTrustRepository(transactionBoundary);
        return new TufinConnectionService(store, new JooqTufinConnectionLog(transactionBoundary),
                new TufinConnectionService.Certificates() {
                    @Override
                    public List<HttpsCertificateTrustRepository.Entry> entries(String host, int port) {
                        return trust.entries(host, port);
                    }

                    @Override
                    public HttpsCertificateTrustRepository.Acceptance observe(String host, int port,
                            HttpsCertificateTrustRepository.Certificate certificate, String actor) {
                        return trust.observeForAcceptance(host, port, certificate, actor);
                    }

                    @Override
                    public boolean accept(String host, int port, String pendingId, String actor) {
                        return trust.accept(host, port, pendingId, actor);
                    }
                }, new TufinLogins(credentials, records, cipher), TufinConnectionService.pinnedProbe());
    }
}

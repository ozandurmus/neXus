package com.securityexpert.nexus.ui2.service.boot;

import java.util.List;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqAccessPathStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.service.accesspath.AccessPathService;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Wiring of the access path report (PO_DECISION_RECORD_2026_12_23): stored rows only, the service asks no server. */
@Configuration
public class AccessPathConfiguration {

    @Bean
    public AccessPathStore accessPathStore(TransactionBoundary transactionBoundary) {
        return new JooqAccessPathStore(transactionBoundary);
    }

    @Bean
    public AccessPathService accessPathService(AccessPathStore store, TransactionBoundary transactionBoundary,
            ObjectProvider<CredentialReferenceRepository> credentials, ObjectProvider<TopologyNamePseudonymizer> names,
            ObjectProvider<SubnetPreservingIpMasker> ips) {
        var trust = new HttpsCertificateTrustRepository(transactionBoundary);
        return new AccessPathService(store, new AccessPathService.Certificates() {
            @Override
            public List<HttpsCertificateTrustRepository.Entry> entries(String host, int port) {
                return trust.entries(host, port);
            }

            @Override
            public boolean accept(String host, int port, String pendingId, String actor) {
                return trust.accept(host, port, pendingId, actor);
            }
        }, reference -> {
            CredentialReferenceRepository repository = credentials.getIfAvailable();
            return repository != null && repository.exists(reference);
        }, names.getIfAvailable(), ips.getIfAvailable());
    }
}

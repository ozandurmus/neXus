package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.function.Function;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.JooqIpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.service.ipam.IpamNetworkService;
import com.securityexpert.nexus.ui2.service.security.LocalIdentityResolver;

/** Wiring of the IPAM network list (PO 2026-12-23): the stored rows only, no IPAM or device call. */
@Configuration
public class IpamConfiguration {

    @Bean
    public IpamNetworkRepository ipamNetworkRepository(TransactionBoundary transactionBoundary) {
        return new JooqIpamNetworkRepository(transactionBoundary);
    }

    @Bean
    public IpamNetworkService ipamNetworkService(IpamNetworkRepository networks, LabelRepository labels,
            ObjectProvider<LocalIdentityResolver> identities) {
        Function<String, String> actorName = fingerprint -> {
            LocalIdentityResolver resolver = identities.getIfAvailable();
            return resolver == null ? fingerprint
                    : resolver.resolve(fingerprint).map(record -> record.localIdentityName()).orElse(fingerprint);
        };
        return new IpamNetworkService(networks, labels, actorName, Clock.systemUTC());
    }
}

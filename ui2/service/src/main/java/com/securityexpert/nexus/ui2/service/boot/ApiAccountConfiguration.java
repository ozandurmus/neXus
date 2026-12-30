package com.securityexpert.nexus.ui2.service.boot;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository;
import com.securityexpert.nexus.ui2.persistence.identity.JooqApiAccountRepository;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiAccountService;
import com.securityexpert.nexus.ui2.service.security.LocalIdentityResolver;

/** Wiring of the read-only API accounts (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md, lane 1: administration only). */
@Configuration
public class ApiAccountConfiguration {

    @Bean
    public ApiAccountRepository apiAccountRepository(TransactionBoundary transactionBoundary) {
        return new JooqApiAccountRepository(transactionBoundary);
    }

    @Bean
    public ApiAccountService apiAccountService(ApiAccountRepository repository,
            ObjectProvider<LocalIdentityResolver> identities) {
        return new ApiAccountService(repository, actor -> {
            LocalIdentityResolver resolver = identities.getIfAvailable();
            return resolver == null ? actor : resolver.resolve(actor).map(one -> one.localIdentityName()).orElse(actor);
        });
    }
}

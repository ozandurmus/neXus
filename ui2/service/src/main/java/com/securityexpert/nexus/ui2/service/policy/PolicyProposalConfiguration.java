package com.securityexpert.nexus.ui2.service.policy;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.JooqPolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;

/** Wires the durable Policy Insights proposal ledger (V344) over the shared transaction boundary. */
@Configuration
public class PolicyProposalConfiguration {
    @Bean
    public PolicyProposalRepository policyProposalRepository(TransactionBoundary transactions) {
        return new JooqPolicyProposalRepository(transactions);
    }
}

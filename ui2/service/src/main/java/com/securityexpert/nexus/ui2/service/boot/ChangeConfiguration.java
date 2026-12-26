package com.securityexpert.nexus.ui2.service.boot;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.service.change.RuleChangeJobService;
import com.securityexpert.nexus.ui2.service.change.RuleListService;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Wiring of the change module's rule list resolver and job records; it holds no transport and no credential. */
@Configuration
public class ChangeConfiguration {

    @Bean
    public RuleListService ruleListService(TransactionBoundary transactionBoundary,
            ObjectProvider<TopologyNamePseudonymizer> names) {
        return new RuleListService(new PolicyRuleIndexRepository(transactionBoundary), delivery(transactionBoundary),
                names.getIfAvailable());
    }

    /** The stored policy of a job's check is the one the policy screens read; without that service no policy is readable. */
    @Bean
    public RuleChangeJobService ruleChangeJobService(TransactionBoundary transactionBoundary,
            ObjectProvider<PolicyQueryService> policies, ObjectProvider<TopologyNamePseudonymizer> names) {
        return new RuleChangeJobService(new RuleChangeJobRepository(transactionBoundary),
                new PolicyRuleIndexRepository(transactionBoundary), delivery(transactionBoundary), id -> {
                    var query = policies.getIfAvailable();
                    return query == null ? Optional.empty() : query.find(id);
                }, names.getIfAvailable());
    }

    private static Supplier<Map<String, String>> delivery(TransactionBoundary transactionBoundary) {
        var snapshots = new PolicySnapshotRepository(transactionBoundary);
        return () -> {
            var statuses = new HashMap<String, String>();
            snapshots.delivery().forEach((id, delivery) -> statuses.put(id, delivery.status()));
            return statuses;
        };
    }
}

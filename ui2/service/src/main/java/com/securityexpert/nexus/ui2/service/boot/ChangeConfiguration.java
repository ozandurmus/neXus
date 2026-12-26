package com.securityexpert.nexus.ui2.service.boot;

import java.util.HashMap;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.service.change.RuleListService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Wiring of the change module's read-only part (rule list resolver); it holds no transport and no credential. */
@Configuration
public class ChangeConfiguration {

    @Bean
    public RuleListService ruleListService(TransactionBoundary transactionBoundary,
            ObjectProvider<TopologyNamePseudonymizer> names) {
        var snapshots = new PolicySnapshotRepository(transactionBoundary);
        return new RuleListService(new PolicyRuleIndexRepository(transactionBoundary), () -> {
            var statuses = new HashMap<String, String>();
            snapshots.delivery().forEach((id, delivery) -> statuses.put(id, delivery.status()));
            return statuses;
        }, names.getIfAvailable());
    }
}

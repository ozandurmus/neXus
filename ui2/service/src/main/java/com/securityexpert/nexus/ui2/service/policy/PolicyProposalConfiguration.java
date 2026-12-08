package com.securityexpert.nexus.ui2.service.policy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.JooqPolicyProposalRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;

/** Wires the durable Policy Insights proposal ledger (V344) and passive post-collection observer (R-7). */
@Configuration
public class PolicyProposalConfiguration {
    private static final Logger LOG = LoggerFactory.getLogger(PolicyProposalConfiguration.class);

    @Bean
    public PolicyProposalRepository policyProposalRepository(TransactionBoundary transactions) {
        return new JooqPolicyProposalRepository(transactions);
    }

    @Bean
    public ProposalObservationPollTrigger policyProposalObservationPollTrigger(
            PolicyProposalService proposals,
            @Value("${ui2.policy-proposals.observation-enabled:true}") boolean enabled) {
        return new ProposalObservationPollTrigger(proposals, enabled);
    }

    /**
     * Passive post-collection observation loop (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.6.2, lane R-7):
     * runs in {@code ui2-service} (where {@code policy_change_proposal} grants live), checks only policies that hold
     * {@code APPROVED} proposals against newly completed stored snapshots, and contacts zero devices.
     */
    public static final class ProposalObservationPollTrigger {
        private final PolicyProposalService proposals;
        private final boolean enabled;

        ProposalObservationPollTrigger(PolicyProposalService proposals, boolean enabled) {
            this.proposals = proposals;
            this.enabled = enabled;
        }

        @Scheduled(
                fixedDelayString = "${ui2.policy-proposals.observation-poll-ms:30000}",
                initialDelayString = "${ui2.policy-proposals.observation-poll-initial-ms:15000}")
        public void pollCompletedCollections() {
            if (!enabled) return;
            try {
                proposals.observeCompletedCollections();
            } catch (RuntimeException failed) {
                LOG.warn("Passive proposal observation pass skipped ({})", failed.getClass().getSimpleName());
            }
        }
    }
}

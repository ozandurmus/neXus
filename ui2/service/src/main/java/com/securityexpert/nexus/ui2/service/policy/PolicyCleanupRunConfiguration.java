package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.JooqPolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCleanupRunRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** Wires the Policy Insights cleanup runs (V413) and their passive post-collection observer. */
@Configuration
public class PolicyCleanupRunConfiguration {
    private static final Logger LOG = LoggerFactory.getLogger(PolicyCleanupRunConfiguration.class);

    @Bean
    public PolicyCleanupRunRepository policyCleanupRunRepository(TransactionBoundary transactions) {
        return new JooqPolicyCleanupRunRepository(transactions);
    }

    @Bean
    public PolicyCleanupRunService policyCleanupRunService(PolicyCleanupRunRepository runs, PolicyProposalService proposals,
            PolicyProposalRepository ledger, PolicyQueryService policies, ObjectProvider<RouRuleLedgerView> traffic,
            PolicyScheduleSettingsService settings,
            // D8: no observed-narrower proposal before the usage ledger's real-environment validation (L10) is recorded.
            @Value("${ui2.policy-cleanup.usage-ledger-validated:false}") boolean ledgerValidated,
            // Narrowing from an uploaded log: on by default (Product Owner, 2026-12-25, Q31); false turns it off for an installation.
            @Value("${ui2.policy-cleanup.uploaded-log-narrowing:true}") boolean uploadedLog, OfflineAnalysisService analyses) {
        PolicyCleanupRunService service = new PolicyCleanupRunService(runs, proposals, ledger,
                evidence(policies, traffic, settings), settings::cleanup, Clock.systemUTC());
        service.allowNarrowing(ledgerValidated);
        service.uploadedLogNarrowing(uploadedLog, choices(analyses));
        return service;
    }

    private static PolicyCleanupUploadedLog.Store choices(OfflineAnalysisService analyses) {
        return new PolicyCleanupUploadedLog.Store() {
            @Override
            public String save(String policyId, String actor, String fileName, Map<String, Object> record) {
                return analyses.save(policyId, actor, fileName, record);
            }

            @Override
            public Optional<Map<String, Object>> find(String analysisId) {
                return analyses.findChoice(analysisId);
            }

            @Override
            public void delete(String analysisId, String actor) {
                analyses.delete(analysisId, actor);
            }
        };
    }

    private static PolicyCleanupRunService.Evidence evidence(PolicyQueryService policies, ObjectProvider<RouRuleLedgerView> traffic,
            PolicyScheduleSettingsService settings) {
        return new PolicyCleanupRunService.Evidence() {
            @Override
            public Optional<PolicySnapshot> find(String policyId) {
                return policies.find(policyId);
            }

            @Override
            public PolicyInsights.Report insights(PolicySnapshot snapshot, int days) {
                return policies.cleanupInsights(snapshot, days);
            }

            @Override
            public Map<String, String> logWords(String policyId, List<String> ruleIds) {
                Map<String, String> words = new HashMap<>();
                RouRuleLedgerView view = traffic.getIfAvailable();
                if (view == null || ruleIds.isEmpty()) return words;
                try {
                    for (RouRuleLedgerView.RuleLedger rule : view.rulesForPolicy(policyId, ruleIds)) {
                        words.put(rule.ruleId(), switch (rule.state()) {
                            case SEEN -> "SEEN_IN_LOGS";
                            case NOT_SEEN_IN_COVERED_PERIOD -> "NOT_SEEN_IN_LOGS";
                            default -> "LOGS_UNKNOWN";
                        });
                    }
                } catch (RuntimeException unreadable) {
                    LOG.warn("Traffic log evidence is not readable for a cleanup run ({})", unreadable.getClass().getSimpleName());
                }
                return words;
            }

            @Override
            public Map<String, PolicyCleanupGate.Traffic> traffic(String policyId, List<String> ruleIds) {
                Map<String, PolicyCleanupGate.Traffic> out = new HashMap<>();
                RouRuleLedgerView view = traffic.getIfAvailable();
                if (view == null || ruleIds.isEmpty()) return out;
                try {
                    for (RouRuleLedgerView.RuleLedger rule : view.rulesForPolicy(policyId, ruleIds)) {
                        if (rule.state() == RouRuleLedgerView.State.SEEN
                                || rule.state() == RouRuleLedgerView.State.NOT_SEEN_IN_COVERED_PERIOD) {
                            out.put(rule.ruleId(), new PolicyCleanupGate.Traffic(rule.lastSeen(), rule.latestCoverageDay()));
                        }
                    }
                } catch (RuntimeException unreadable) {
                    LOG.warn("Traffic log evidence is not readable for a cleanup run ({})", unreadable.getClass().getSimpleName());
                }
                return out;
            }

            @Override
            public int unusedDays() {
                return policies.unusedDays();
            }

            @Override
            public int expiringHorizonDays() {
                return (int) settings.expiringHorizon().toDays();
            }

            @Override
            public List<PolicyCleanupObjects.ScopeRef> objectScopes(PolicySnapshot snapshot) {
                return policies.cleanupObjectScopes(snapshot);
            }

            @Override
            public Optional<PolicyCleanupObjects.Scope> objectScope(String vendor, String sourceId, String containerId) {
                return policies.cleanupObjectScope(vendor, sourceId, containerId);
            }
        };
    }

    @Bean
    public CleanupObservationPollTrigger policyCleanupObservationPollTrigger(PolicyCleanupRunService runs,
            @Value("${ui2.policy-proposals.observation-enabled:true}") boolean enabled) {
        return new CleanupObservationPollTrigger(runs, enabled);
    }

    /** The same cadence as the proposal observer: stored snapshots only, no device contact. */
    public static final class CleanupObservationPollTrigger {
        private final PolicyCleanupRunService runs;
        private final boolean enabled;

        CleanupObservationPollTrigger(PolicyCleanupRunService runs, boolean enabled) {
            this.runs = runs;
            this.enabled = enabled;
        }

        @Scheduled(
                fixedDelayString = "${ui2.policy-proposals.observation-poll-ms:30000}",
                initialDelayString = "${ui2.policy-proposals.observation-poll-initial-ms:15000}")
        public void pollCompletedCollections() {
            if (!enabled) return;
            try {
                runs.observeAll();
            } catch (RuntimeException failed) {
                LOG.warn("Cleanup run observation pass skipped ({})", failed.getClass().getSimpleName());
            }
        }
    }
}

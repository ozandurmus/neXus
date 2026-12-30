package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.function.Supplier;
import java.util.logging.Logger;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerDecisionLog;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyPublishReadStarter;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyPublishTrialRunner;

/**
 * Wiring of the publish trial and of the read at publish (PO 2026-12-28). The judgement only records; the read starts only with
 * every event kill switch on, and each switch is seeded OFF.
 */
@Configuration(proxyBeanMethods = false)
public class PolicyPublishTrialConfiguration {

    @Bean
    public PolicyPublishTrialRepository policyPublishTrialRepository(TransactionBoundary transactions) {
        return new PolicyPublishTrialRepository(transactions);
    }

    @Bean
    public PolicyPublishReadStarter policyPublishReadStarter(PolicyEventTriggerRepository triggers,
            Supplier<SettingsSnapshot> eventTriggerSettingsSnapshot, Supplier<EventTriggerTiming> eventTriggerTimingSupplier,
            EventTriggerSettingsService settings, EventTriggerDecisionLog decisions, GateRegistryPort gates) {
        return new PolicyPublishReadStarter(triggers, eventTriggerSettingsSnapshot, eventTriggerTimingSupplier,
                settings::windowSettings, decisions, () -> {
                    try {
                        CpPolicyGates.requireAll(gates);
                        return true;
                    } catch (IllegalStateException notApproved) {
                        return false;
                    }
                });
    }

    @Bean
    public PublishTrialSweep policyPublishTrialSweep(PolicyPublishTrialRepository trials, PolicyPublishReadStarter reads,
            Supplier<EventTriggerTiming> eventTriggerTimingSupplier, ObjectProvider<Clock> clock) {
        return new PublishTrialSweep(new PolicyPublishTrialRunner(trials, eventTriggerTimingSupplier), reads,
                clock.getIfAvailable(Clock::systemUTC));
    }

    /** The scheduled pass; one runner acts at a time (the repository's advisory lock). */
    public static final class PublishTrialSweep {
        private static final Logger LOG = Logger.getLogger(PublishTrialSweep.class.getName());
        private final PolicyPublishTrialRunner runner;
        private final PolicyPublishReadStarter reads;
        private final Clock clock;

        PublishTrialSweep(PolicyPublishTrialRunner runner, PolicyPublishReadStarter reads, Clock clock) {
            this.runner = runner;
            this.reads = reads;
            this.clock = clock;
        }

        @Scheduled(fixedDelay = 30_000, initialDelay = 45_000)
        public void sweep() {
            try {
                runner.runOnce(clock.instant());
            } catch (RuntimeException e) {
                LOG.warning("[PUBLISH_TRIAL] pass failed: " + e.getClass().getSimpleName());
            }
            try {
                reads.runOnce(clock.instant());
            } catch (RuntimeException e) {
                LOG.warning("[PUBLISH_READ] pass failed: " + e.getClass().getSimpleName());
            }
        }
    }
}

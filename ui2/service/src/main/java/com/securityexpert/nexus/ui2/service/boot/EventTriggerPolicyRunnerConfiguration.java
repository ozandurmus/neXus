package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.function.Supplier;
import java.util.logging.Logger;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.jobs.policy.CpPolicyGates;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerDecisionLog;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerPolicyRunner;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService;

/**
 * Wiring of the due-scope runner that starts a policy read for a received policy change event. Every kill-switch row is seeded
 * OFF and nothing here changes one, so a default installation submits nothing.
 */
@Configuration(proxyBeanMethods = false)
public class EventTriggerPolicyRunnerConfiguration {

    @Bean
    public PolicyEventTriggerRepository policyEventTriggerRepository(TransactionBoundary transactions) {
        return new PolicyEventTriggerRepository(transactions);
    }

    @Bean
    public EventTriggerPolicyRunner eventTriggerPolicyRunner(PolicyEventTriggerRepository triggers,
            Supplier<SettingsSnapshot> eventTriggerSettingsSnapshot, Supplier<EventTriggerTiming> eventTriggerTimingSupplier,
            EventTriggerSettingsService settings, EventTriggerDecisionLog decisions, GateRegistryPort gates) {
        return new EventTriggerPolicyRunner(triggers, eventTriggerSettingsSnapshot, eventTriggerTimingSupplier,
                settings::windowSettings, decisions, EventTriggerPolicyRunner.VendorRead.checkPoint(() -> {
                    try {
                        CpPolicyGates.requireAll(gates);
                        return true;
                    } catch (IllegalStateException notApproved) {
                        return false;
                    }
                }));
    }

    @Bean
    public DueScopeSweep eventTriggerDueScopeSweep(EventTriggerPolicyRunner runner, ObjectProvider<Clock> clock) {
        return new DueScopeSweep(runner, clock.getIfAvailable(Clock::systemUTC));
    }

    /** The scheduled pass; one runner acts at a time (the repository's advisory lock), whatever the number of pods. */
    public static final class DueScopeSweep {
        private static final Logger LOG = Logger.getLogger(DueScopeSweep.class.getName());
        private final EventTriggerPolicyRunner runner;
        private final Clock clock;

        DueScopeSweep(EventTriggerPolicyRunner runner, Clock clock) {
            this.runner = runner;
            this.clock = clock;
        }

        @Scheduled(fixedDelay = 15_000, initialDelay = 30_000)
        public void sweep() {
            try {
                runner.runOnce(clock.instant());
            } catch (RuntimeException e) {
                LOG.warning("[EVENT_TRIGGER_RUNNER] pass failed: " + e.getClass().getSimpleName());
            }
        }
    }
}

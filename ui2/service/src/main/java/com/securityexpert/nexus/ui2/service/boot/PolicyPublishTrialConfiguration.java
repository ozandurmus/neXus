package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.logging.Logger;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyPublishTrialRunner;

/** Wiring of the silent publish trial (PO 2026-12-28). It only records; no switch, job or trigger scope is involved. */
@Configuration(proxyBeanMethods = false)
public class PolicyPublishTrialConfiguration {

    @Bean
    public PolicyPublishTrialRepository policyPublishTrialRepository(TransactionBoundary transactions) {
        return new PolicyPublishTrialRepository(transactions);
    }

    @Bean
    public PublishTrialSweep policyPublishTrialSweep(PolicyPublishTrialRepository trials, ObjectProvider<Clock> clock) {
        return new PublishTrialSweep(new PolicyPublishTrialRunner(trials), clock.getIfAvailable(Clock::systemUTC));
    }

    /** The scheduled pass; one runner acts at a time (the repository's advisory lock). */
    public static final class PublishTrialSweep {
        private static final Logger LOG = Logger.getLogger(PublishTrialSweep.class.getName());
        private final PolicyPublishTrialRunner runner;
        private final Clock clock;

        PublishTrialSweep(PolicyPublishTrialRunner runner, Clock clock) {
            this.runner = runner;
            this.clock = clock;
        }

        @Scheduled(fixedDelay = 30_000, initialDelay = 45_000)
        public void sweep() {
            try {
                runner.runOnce(clock.instant());
            } catch (RuntimeException e) {
                LOG.warning("[PUBLISH_TRIAL] pass failed: " + e.getClass().getSimpleName());
            }
        }
    }
}

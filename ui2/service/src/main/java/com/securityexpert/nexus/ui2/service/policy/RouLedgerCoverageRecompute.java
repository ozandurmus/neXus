package com.securityexpert.nexus.ui2.service.policy;

import java.time.LocalDate;
import java.util.Objects;

import org.springframework.stereotype.Component;

/**
 * The production wiring of the rule-day coverage recompute (amendment 6.4): the day intake ({@link RouLedgerDayIntake}, after an
 * ACCEPTED or SUPERSEDED upload) and the upload delete ({@link RouLedgerAdmin}) both take this bean, and it runs
 * {@link RouCoverageService#recomputeDay(String, String, LocalDate)}. It adds no rule of its own.
 */
@Component
public class RouLedgerCoverageRecompute implements RouLedgerDayIntake.CoverageRecompute {
    private final RouCoverageService coverage;

    public RouLedgerCoverageRecompute(RouCoverageService coverage) {
        this.coverage = Objects.requireNonNull(coverage, "coverage");
    }

    @Override
    public void recomputeDay(String actor, String scope, LocalDate day) {
        coverage.recomputeDay(actor, scope, day);
    }
}

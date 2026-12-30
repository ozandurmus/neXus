package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * The period from the last install of a policy until now, in whole seconds and at most {@link #MAX_DAYS} days; a longer
 * time since the install is cut to the last of them. A start the person entered counts only when the install is unknown.
 */
record RuleTrafficPeriod(Instant from, Instant to, String fromSource, boolean shortened) {

    static final int MAX_DAYS = 93;

    static RuleTrafficPeriod sinceInstall(RuleTrafficStart installs, String policyId, String entered, Clock clock) {
        Instant to = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Optional<Instant> installed = installs.lastInstall(policyId);
        Instant from = installed.orElseGet(() -> entered(entered)).truncatedTo(ChronoUnit.SECONDS);
        if (!from.isBefore(to)) {
            throw new PolicySplunkLogService.Refusal(400, "FROM_IN_FUTURE", "The start of the period is not in the past.");
        }
        Instant earliest = to.minus(Duration.ofDays(MAX_DAYS));
        boolean shortened = from.isBefore(earliest);
        return new RuleTrafficPeriod(shortened ? earliest : from, to, installed.isPresent() ? "LAST_INSTALL" : "ENTERED",
                shortened);
    }

    private static Instant entered(String from) {
        if (from == null || from.isBlank()) {
            throw new PolicySplunkLogService.Refusal(409, "INSTALL_TIME_UNKNOWN",
                    "When this policy was last installed is not known. Enter the start of the period.");
        }
        try {
            return Instant.parse(from);
        } catch (DateTimeParseException unreadable) {
            throw new PolicySplunkLogService.Refusal(400, "FROM_INVALID", "The start of the period is not a date and time.");
        }
    }
}

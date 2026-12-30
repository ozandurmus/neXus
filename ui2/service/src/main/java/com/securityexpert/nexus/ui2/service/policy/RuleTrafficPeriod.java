package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * The period from the last install of a policy until now, in whole seconds and at most {@link #MAX_DAYS} days; a longer
 * time since the install is cut to the last of them. A start the person entered counts when the install is unknown or
 * when it is later than the known install: of the two, the later one.
 */
record RuleTrafficPeriod(Instant from, Instant to, String fromSource, boolean shortened) {

    static final int MAX_DAYS = 93;

    static RuleTrafficPeriod sinceInstall(RuleTrafficStart installs, String policyId, String entered, Clock clock) {
        Instant to = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Optional<Instant> installed = installs.lastInstall(policyId);
        Optional<Instant> later = installed.map(known -> parsed(entered).filter(known::isBefore).orElse(null));
        Instant from = (installed.isPresent() ? later.orElse(installed.get()) : entered(entered))
                .truncatedTo(ChronoUnit.SECONDS);
        if (!from.isBefore(to)) {
            throw new PolicySplunkLogService.Refusal(400, "FROM_IN_FUTURE", "The start of the period is not in the past.");
        }
        Instant earliest = to.minus(Duration.ofDays(MAX_DAYS));
        boolean shortened = from.isBefore(earliest);
        return new RuleTrafficPeriod(shortened ? earliest : from, to,
                installed.isPresent() && later.isEmpty() ? "LAST_INSTALL" : "ENTERED", shortened);
    }

    /** Empty when nothing readable was entered; beside a known install that is ignored. */
    private static Optional<Instant> parsed(String from) {
        try {
            return from == null ? Optional.empty() : Optional.of(Instant.parse(from));
        } catch (DateTimeParseException unreadable) {
            return Optional.empty();
        }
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

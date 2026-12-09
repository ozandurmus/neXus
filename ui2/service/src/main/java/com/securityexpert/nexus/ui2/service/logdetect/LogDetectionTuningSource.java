package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning;

/**
 * The live tuning numbers of the log detection read side (V340: the fleet finding device threshold and the three alert budget
 * targets of design section 7.2; the fleet finding first-seen spread in days), read through the repository with a 60 second in-memory cache on the injected clock. A failing
 * read falls back to the contract defaults (3, 1, 5, 20, spread 1), flagged as {@code DEFAULT}, and is logged once per failure streak; the
 * fallback is cached for the same time, so a database outage does not turn into a read per request.
 */
final class LogDetectionTuningSource {
    private static final System.Logger LOG = System.getLogger(LogDetectionTuningSource.class.getName());
    static final Duration TTL = Duration.ofSeconds(60);
    static final String SOURCE_DEFAULT = "DEFAULT";
    static final String SOURCE_OPERATOR = "OPERATOR";

    /** The numbers in force and where they come from: {@code stored} is false when the read failed and the defaults stand in. */
    record Live(Tuning tuning, boolean stored) {
        String fleetSource() {
            return stored && tuning.fleetRuleIsOperatorSet() ? SOURCE_OPERATOR : SOURCE_DEFAULT;
        }

        String budgetSource() {
            return stored && tuning.budgetIsOperatorSet() ? SOURCE_OPERATOR : SOURCE_DEFAULT;
        }
    }

    private final LogDetectionRepository repository;
    private final Clock clock;
    private Live cached;
    private Instant cachedAt;
    private boolean failureLogged;

    LogDetectionTuningSource(LogDetectionRepository repository, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    synchronized Live current() {
        Instant now = clock.instant();
        if (cached != null && cachedAt != null && now.isBefore(cachedAt.plus(TTL)) && !now.isBefore(cachedAt)) {
            return cached;
        }
        Live fresh;
        try {
            fresh = new Live(Objects.requireNonNull(repository.settings().tuning(), "tuning"), true);
            failureLogged = false;
        } catch (RuntimeException e) {
            if (!failureLogged) {
                failureLogged = true;
                LOG.log(System.Logger.Level.WARNING, "Log detection tuning settings could not be read ({0}); the contract defaults apply.",
                        e.getClass().getSimpleName());
            }
            fresh = new Live(Tuning.DEFAULTS, false);
        }
        cached = fresh;
        cachedAt = now;
        return fresh;
    }

    /** Drops the cached numbers so the next read sees a write made through this process. */
    synchronized void invalidate() {
        cached = null;
        cachedAt = null;
    }
}

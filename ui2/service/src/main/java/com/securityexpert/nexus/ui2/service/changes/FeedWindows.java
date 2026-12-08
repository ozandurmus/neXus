package com.securityexpert.nexus.ui2.service.changes;

import java.time.Duration;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;

/**
 * The three durations the Changes feed reads per request, and where they come from: the range a request without
 * {@code from} spans, the longest range a request may span, and how far back failed configuration jobs are looked for.
 * {@code source} is {@code DEFAULT} (no operator has changed them, or the setting could not be read) or {@code SETTING}.
 * {@link #DEFAULT} holds today's constants (24 hours, 31 days, 7 days).
 */
public record FeedWindows(Duration defaultRange, Duration maxRange, Duration failureLookback, String source) {
    public static final FeedWindows DEFAULT = new FeedWindows(
            Duration.ofHours(ChangeFeedSettingsRepository.DEFAULT_DEFAULT_RANGE_HOURS),
            Duration.ofDays(ChangeFeedSettingsRepository.DEFAULT_MAX_RANGE_DAYS),
            Duration.ofDays(ChangeFeedSettingsRepository.DEFAULT_FAILURE_LOOKBACK_DAYS), StaleWindow.DEFAULT_SOURCE);

    public FeedWindows {
        Objects.requireNonNull(defaultRange, "defaultRange");
        Objects.requireNonNull(maxRange, "maxRange");
        Objects.requireNonNull(failureLookback, "failureLookback");
        Objects.requireNonNull(source, "source");
        if (defaultRange.isNegative() || defaultRange.isZero() || maxRange.isNegative() || maxRange.isZero()
                || failureLookback.isNegative() || failureLookback.isZero()) {
            throw new IllegalArgumentException("the feed windows must be positive");
        }
    }
}

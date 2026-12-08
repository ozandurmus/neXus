package com.securityexpert.nexus.ui2.service.changes;

import java.time.Duration;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedSettingsRepository;

/**
 * How long a device's newest successful configuration read may age before the Changes screen names it as possibly
 * hiding changes, and where that value comes from: {@code DEFAULT} (no operator has set it, or the setting could not be
 * read) or {@code SETTING} (an operator stored it).
 */
public record StaleWindow(Duration value, String source) {
    public static final String DEFAULT_SOURCE = "DEFAULT";
    public static final String SETTING_SOURCE = "SETTING";
    /** Today's behaviour: 48 hours (the daily configuration refresh runs at 00:00). */
    public static final StaleWindow DEFAULT = new StaleWindow(
            Duration.ofHours(ChangeFeedSettingsRepository.DEFAULT_STALE_AFTER_HOURS), DEFAULT_SOURCE);

    public StaleWindow {
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(source, "source");
        if (value.isNegative() || value.isZero()) throw new IllegalArgumentException("the stale window must be positive");
    }
}

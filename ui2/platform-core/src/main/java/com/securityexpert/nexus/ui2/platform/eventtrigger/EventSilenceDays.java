package com.securityexpert.nexus.ui2.platform.eventtrigger;

/**
 * The one place for the shipped day count of the informational {@code NO_CHANGE_EVENTS_N_DAYS} notice (PO decision record
 * 2026-11-26 Q4: N = 14). It is the default of every liveness helper and the value that applies while no operator has stored
 * another (setting {@code event_trigger_silence_setting}, PO rule 2026-12-02 01:00 "configurable, not constant"). The bounds are
 * those the setting accepts.
 */
public final class EventSilenceDays {

    /** The shipped value, used when no stored setting exists or it cannot be read. */
    public static final int SHIPPED_DAYS = 14;

    /** Smallest stored value. */
    public static final int MIN_DAYS = 1;

    /** Largest stored value. */
    public static final int MAX_DAYS = 90;

    /** A stored value above this answers with a plain warning (a longer value hides a silent source for longer); it never refuses. */
    public static final int WARN_ABOVE_DAYS = 30;

    private EventSilenceDays() {
    }
}

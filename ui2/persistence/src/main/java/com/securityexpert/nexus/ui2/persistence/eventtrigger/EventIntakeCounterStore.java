package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.List;

/**
 * Store of the direct syslog receiver's hourly counters ({@code event_intake_counter_hour}). The rows hold an opaque source id
 * (empty for "sender not enrolled"), a closed outcome word, an integer count and the UTC hour; no address, label or line.
 */
public interface EventIntakeCounterStore {

    /** The heartbeat word: one is added per flush pass, so a read tells "the receiver was up and counted zero" from "not recorded". */
    String FLUSH_TICK = "FLUSH_TICK";

    /** The source id of frames from senders that are not enrolled. */
    String UNENROLLED_SOURCE_ID = "";

    /** One count to add: {@code sourceId} is {@link #UNENROLLED_SOURCE_ID} for a sender that is not enrolled. */
    record Delta(String sourceId, String outcome, long count) {
    }

    /** One stored row. */
    record HourRow(Instant hourBucket, String sourceId, String outcome, long count) {
    }

    /**
     * Adds the deltas to the rows of {@code hourBucket} (a UTC hour) and one {@link #FLUSH_TICK} to that hour, all in one transaction:
     * either every count and the tick are stored or none is. Counts are added to the stored value, never replaced.
     *
     * @throws RuntimeException when the store cannot be written (nothing is stored)
     */
    void addHourCounts(Instant hourBucket, List<Delta> deltas);

    /** Every row with {@code fromInclusive <= hour_bucket < toExclusive}, oldest hour first. */
    List<HourRow> readRange(Instant fromInclusive, Instant toExclusive);

    /** Removes at most {@code limit} rows whose hour is before {@code cutoff}; returns the number removed. */
    int deleteOlderThan(Instant cutoff, int limit);
}

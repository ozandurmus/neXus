package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventIntakeCounterStore}. The table is derived (a counter of what the receiver saw, not a record of an
 * operator action), so writes are plain transactions and the audit coverage test lists it as not mutation-bearing.
 */
public final class JooqEventIntakeCounterRepository implements EventIntakeCounterStore {

    private static final String UPSERT = "insert into event_intake_counter_hour (hour_bucket, source_id, outcome, event_count) "
            + "values ({0}, {1}, {2}, {3}) "
            + "on conflict (hour_bucket, source_id, outcome) do update "
            + "set event_count = event_intake_counter_hour.event_count + excluded.event_count";

    private final TransactionBoundary transactions;

    public JooqEventIntakeCounterRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    @Override
    public void addHourCounts(Instant hourBucket, List<Delta> deltas) {
        Objects.requireNonNull(hourBucket, "hourBucket");
        Objects.requireNonNull(deltas, "deltas");
        OffsetDateTime hour = hourBucket.atOffset(ZoneOffset.UTC);
        transactions.inTransaction(dsl -> {
            for (Delta delta : deltas) {
                dsl.execute(UPSERT, hour, delta.sourceId(), delta.outcome(), delta.count());
            }
            dsl.execute(UPSERT, hour, UNENROLLED_SOURCE_ID, FLUSH_TICK, 1L);
            return null;
        });
    }

    @Override
    public List<HourRow> readRange(Instant fromInclusive, Instant toExclusive) {
        Objects.requireNonNull(fromInclusive, "fromInclusive");
        Objects.requireNonNull(toExclusive, "toExclusive");
        return transactions.inTransaction(dsl -> dsl.fetch(
                "select hour_bucket, source_id, outcome, event_count from event_intake_counter_hour "
                        + "where hour_bucket >= {0} and hour_bucket < {1} order by hour_bucket, source_id, outcome",
                fromInclusive.atOffset(ZoneOffset.UTC), toExclusive.atOffset(ZoneOffset.UTC))
                .map(row -> new HourRow(
                        row.get(0, OffsetDateTime.class).toInstant(),
                        row.get(1, String.class),
                        row.get(2, String.class),
                        row.get(3, Long.class))));
    }

    @Override
    public int deleteOlderThan(Instant cutoff, int limit) {
        Objects.requireNonNull(cutoff, "cutoff");
        if (limit < 1) {
            throw new IllegalArgumentException("limit");
        }
        return transactions.inTransaction(dsl -> dsl.execute(
                "delete from event_intake_counter_hour where ctid in ("
                        + "select ctid from event_intake_counter_hour where hour_bucket < {0} order by hour_bucket limit {1})",
                cutoff.atOffset(ZoneOffset.UTC), limit));
    }
}

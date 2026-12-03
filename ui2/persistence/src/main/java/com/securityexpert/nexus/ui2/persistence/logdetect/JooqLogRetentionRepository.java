package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link LogRetentionRepository} over V272 and V300. Plain, parameterised SQL. Each batch is one statement, or one
 * transaction of two statements, that moves counts and removes the rows it moved together, so a failure rolls the batch back
 * and the earlier batches stay consistent. Rows locked by an index pass ({@code for update skip locked}) are skipped, never
 * waited for, so the pass cannot hold the indexer up. Every removal (findings, action rows, daily roll-up rows and coverage
 * rows) runs through the audited boundary with the system actor; where a table carries an audit trigger (V272, the action
 * rows) the trigger records each removed row.
 */
public final class JooqLogRetentionRepository implements LogRetentionRepository {
    public static final String PRUNE_ACTION = "log_retention_prune";
    private static final int MAX_BATCH = 20_000;

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqLogRetentionRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    private static int bounded(int rows) {
        return Math.max(1, Math.min(rows, MAX_BATCH));
    }

    @Override
    public Rolled rollUpEventCounts(LocalDate beforeDay, int maxRows) {
        int limit = bounded(maxRows);
        return transactions.inTransaction(dsl -> {
            var row = dsl.fetchOne(
                    "with picked as (select event_id, device_id, source_key, marker_id, key_token, "
                            + "cast(bucket_start as date) as day, line_count, first_line_time, last_line_time "
                            + "from log_event_count where bucket_start < cast({0} as date) order by bucket_start, event_id "
                            + "limit {1} for update skip locked), "
                            + "agg as (select device_id, source_key, marker_id, key_token, day, sum(line_count) as lines, "
                            + "count(*) as source_rows, min(first_line_time) as first_time, max(last_line_time) as last_time "
                            + "from picked group by device_id, source_key, marker_id, key_token, day), "
                            + "ins as (insert into log_event_count_daily(device_id, source_key, marker_id, key_token, day, "
                            + "line_count, source_rows, first_line_time, last_line_time, rolled_at) "
                            + "select device_id, source_key, marker_id, key_token, day, lines, source_rows, first_time, last_time, now() "
                            + "from agg on conflict (device_id, source_key, marker_id, key_token, day) do update set "
                            + "line_count = log_event_count_daily.line_count + excluded.line_count, "
                            + "source_rows = log_event_count_daily.source_rows + excluded.source_rows, "
                            + "first_line_time = least(log_event_count_daily.first_line_time, excluded.first_line_time), "
                            + "last_line_time = greatest(log_event_count_daily.last_line_time, excluded.last_line_time), "
                            + "rolled_at = now() returning 1), "
                            + "del as (delete from log_event_count where event_id in (select event_id from picked) returning 1) "
                            + "select (select count(*) from del) as raw_rows, (select count(*) from ins) as daily_rows",
                    beforeDay.toString(), limit);
            return new Rolled(row.get("raw_rows", Integer.class), row.get("daily_rows", Integer.class));
        });
    }

    @Override
    public int deleteDailyBefore(String actorFingerprint, LocalDate beforeDay, int maxRows) {
        int limit = bounded(maxRows);
        return audited.inTransaction(actorFingerprint, PRUNE_ACTION, dsl -> dsl.execute(
                "delete from log_event_count_daily d using (select device_id, source_key, marker_id, key_token, day "
                        + "from log_event_count_daily where day < cast({0} as date) order by day limit {1} for update skip locked) p "
                        + "where d.device_id = p.device_id and d.source_key = p.source_key and d.marker_id = p.marker_id "
                        + "and d.key_token = p.key_token and d.day = p.day", beforeDay.toString(), limit));
    }

    @Override
    public FindingsRemoved deleteFindingsBefore(String actorFingerprint, LocalDate beforeDay, int maxFindings) {
        int limit = bounded(maxFindings);
        return audited.inTransaction(actorFingerprint, PRUNE_ACTION, dsl -> {
            var row = dsl.fetchOne(
                    "with picked as (select finding_id from log_finding where window_day < cast({0} as date) "
                            + "and review_state <> 'OPEN' order by window_day, finding_id limit {1} for update skip locked), "
                            + "acts as (delete from log_finding_action where finding_id in (select finding_id from picked) returning 1), "
                            + "gone as (delete from log_finding where finding_id in (select finding_id from picked) returning 1) "
                            + "select (select count(*) from gone) as findings, (select count(*) from acts) as actions",
                    beforeDay.toString(), limit);
            return new FindingsRemoved(row.get("findings", Integer.class), row.get("actions", Integer.class));
        });
    }

    @Override
    public int deleteOrphanActionsBefore(String actorFingerprint, Instant before, int maxRows) {
        int limit = bounded(maxRows);
        return audited.inTransaction(actorFingerprint, PRUNE_ACTION, dsl -> dsl.execute(
                "delete from log_finding_action where action_id in (select a.action_id from log_finding_action a "
                        + "where a.created_at < {0} and not exists (select 1 from log_finding f where f.finding_id = a.finding_id) "
                        + "order by a.created_at limit {1} for update skip locked)",
                OffsetDateTime.ofInstant(before, ZoneOffset.UTC), limit));
    }

    @Override
    public int deleteCoverageBefore(String actorFingerprint, LocalDate beforeDay, int maxRows) {
        int limit = bounded(maxRows);
        return audited.inTransaction(actorFingerprint, PRUNE_ACTION, dsl -> dsl.execute(
                "delete from log_coverage c using (select device_id, source_key, job_id from log_coverage "
                        + "where window_day < cast({0} as date) order by window_day limit {1} for update skip locked) p "
                        + "where c.device_id = p.device_id and c.source_key = p.source_key and c.job_id = p.job_id",
                beforeDay.toString(), limit));
    }

    @Override
    public void recordPass(String table, Instant at, long removed, long rolled, String outcome) {
        if (!TABLES.contains(table)) throw new IllegalArgumentException("not a managed table");
        transactions.inTransaction(dsl -> dsl.execute(
                "insert into log_retention_state(table_name, last_pass_at, rows_removed, rows_rolled, outcome) "
                        + "values ({0}, {1}, {2}, {3}, {4}) on conflict (table_name) do update set "
                        + "last_pass_at = excluded.last_pass_at, rows_removed = excluded.rows_removed, "
                        + "rows_rolled = excluded.rows_rolled, outcome = excluded.outcome",
                table, OffsetDateTime.ofInstant(at, ZoneOffset.UTC), removed, rolled, outcome));
    }

    @Override
    public List<TableState> states() {
        return transactions.inTransaction(dsl -> {
            Map<String, org.jooq.Record> recorded = new HashMap<>();
            dsl.fetch("select table_name, last_pass_at, rows_removed, rows_rolled, outcome from log_retention_state")
                    .forEach(r -> recorded.put(r.get("table_name", String.class), r));
            List<TableState> out = new ArrayList<>();
            for (String table : TABLES) {
                String oldest = switch (table) {
                    case "log_event_count" -> "min(cast(bucket_start as date))";
                    case "log_event_count_daily" -> "min(day)";
                    case "log_finding" -> "min(window_day)";
                    case "log_finding_action" -> "min(cast(created_at at time zone 'Europe/Istanbul' as date))";
                    default -> "min(window_day)";
                };
                var counted = dsl.fetchOne("select count(*) as n, cast(" + oldest + " as text) as oldest from " + table);
                String day = counted.get("oldest", String.class);
                var last = recorded.get(table);
                out.add(new TableState(table, counted.get("n", Long.class), day == null ? null : LocalDate.parse(day),
                        last == null ? null : last.get("last_pass_at", OffsetDateTime.class).toInstant(),
                        last == null ? null : last.get("rows_removed", Long.class),
                        last == null ? null : last.get("rows_rolled", Long.class),
                        last == null ? null : last.get("outcome", String.class)));
            }
            return out;
        });
    }
}

package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link PathComparisonStore}. Every write runs under an audit context (V440 trigger). */
public final class JooqPathComparisonStore implements PathComparisonStore {

    private static final String COMPARISON = "select c.comparison_id, c.run_id, r.query_id, c.created_at "
            + "from access_path_comparison c join access_path_run r on r.run_id = c.run_id ";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqPathComparisonStore(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    private static Instant instant(Record row, String column) {
        OffsetDateTime at = row.get(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }

    private static String text(Record row, String column) {
        return row.get(column, String.class);
    }

    private static int number(Record row, String column) {
        return row.get(column, Integer.class);
    }

    private static boolean flag(Record row, String column) {
        return Boolean.TRUE.equals(row.get(column, Boolean.class));
    }

    @Override
    public List<FinishedRun> finishedRuns(int limit) {
        return transactions.inTransaction(db -> db.fetch("select r.run_id, r.query_id, q.name, r.state, r.finished_at, "
                + "count(p.pair_no) as total, count(p.pair_no) filter (where p.state = 'DONE') as answered "
                + "from access_path_run r join access_path_query q on q.query_id = r.query_id "
                + "join access_path_pair p on p.run_id = r.run_id "
                + "where r.source = 'TUFIN' and r.state not in ('QUEUED', 'RUNNING') "
                + "group by r.run_id, q.name order by r.requested_at desc, r.run_id limit {0}", limit).stream()
                .map(r -> new FinishedRun(text(r, "run_id"), text(r, "query_id"), text(r, "name"), text(r, "state"),
                        instant(r, "finished_at"), number(r, "total"), number(r, "answered")))
                .toList());
    }

    @Override
    public String save(String actor, String runId, List<PairOutcome> pairs) {
        String id = UUID.randomUUID().toString();
        return audited.inTransaction(actor, "access_path_comparison", db -> {
            db.execute("insert into access_path_comparison(comparison_id, run_id, created_at, created_by) "
                    + "values ({0}, {1}, clock_timestamp(), {2})", id, runId, actor);
            for (PairOutcome p : pairs) {
                db.execute("insert into access_path_comparison_pair(comparison_id, pair_no, outcome, reason, path_level, "
                        + "path_reason, rule_level, rule_reason, verdict_level, overwatch_verdict, tufin_verdict, "
                        + "overwatch_decided, tufin_decided, stop_device_id, stop_context, stop_next_unread, answer_old, "
                        + "user_rules_left_out, stop_node_kind, start_candidates) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11}, {12}, "
                        + "{13}, {14}, {15}, {16}, {17}, {18}, {19})",
                        id, p.pairNo(), p.outcome(), p.reason(), p.pathLevel(), p.pathReason(), p.ruleLevel(), p.ruleReason(),
                        p.verdictLevel(), p.overwatchVerdict(), p.tufinVerdict(), p.overwatchDecided(), p.tufinDecided(),
                        p.stopDeviceId(), p.stopContext(), p.stopNextUnread(), p.answerOld(), p.userRulesLeftOut(),
                        p.stopNodeKind(), p.startCandidates());
            }
            db.execute("delete from access_path_comparison where comparison_id in (select c.comparison_id "
                    + "from access_path_comparison c join access_path_run r on r.run_id = c.run_id "
                    + "where r.query_id = (select query_id from access_path_run where run_id = {0}) "
                    + "order by c.created_at desc, c.comparison_id offset {1})", runId, KEPT_PER_QUERY);
            return id;
        });
    }

    private static Comparison toComparison(Record r) {
        return new Comparison(text(r, "comparison_id"), text(r, "run_id"), text(r, "query_id"), instant(r, "created_at"));
    }

    @Override
    public List<Comparison> comparisons(int limit) {
        return transactions.inTransaction(db -> db.fetch(COMPARISON
                + "order by c.created_at desc, c.comparison_id limit {0}", limit).stream()
                .map(JooqPathComparisonStore::toComparison).toList());
    }

    @Override
    public Optional<Comparison> comparison(String comparisonId) {
        return transactions.inTransaction(db -> db.fetch(COMPARISON + "where c.comparison_id = {0}", comparisonId).stream()
                .findFirst().map(JooqPathComparisonStore::toComparison));
    }

    @Override
    public Optional<Comparison> previous(String comparisonId) {
        return transactions.inTransaction(db -> db.fetch(COMPARISON
                + "where r.query_id = (select r2.query_id from access_path_comparison c2 join access_path_run r2 "
                + "on r2.run_id = c2.run_id where c2.comparison_id = {0}) and c.created_at < (select created_at "
                + "from access_path_comparison where comparison_id = {0}) order by c.created_at desc, c.comparison_id limit 1",
                comparisonId).stream().findFirst().map(JooqPathComparisonStore::toComparison));
    }

    @Override
    public List<StoredPair> pairs(String comparisonId) {
        return transactions.inTransaction(db -> db.fetch("select o.*, p.source_ip, p.destination_ip, "
                + "coalesce(p.service, r.service) as service from access_path_comparison_pair o "
                + "join access_path_comparison c on c.comparison_id = o.comparison_id "
                + "join access_path_run r on r.run_id = c.run_id "
                + "join access_path_pair p on p.run_id = c.run_id and p.pair_no = o.pair_no "
                + "where o.comparison_id = {0} order by o.pair_no", comparisonId).stream()
                .map(r -> new StoredPair(new PairOutcome(number(r, "pair_no"), text(r, "outcome"), text(r, "reason"),
                        text(r, "path_level"), text(r, "path_reason"), text(r, "rule_level"), text(r, "rule_reason"),
                        text(r, "verdict_level"), text(r, "overwatch_verdict"), text(r, "tufin_verdict"),
                        flag(r, "overwatch_decided"), flag(r, "tufin_decided"), text(r, "stop_device_id"),
                        text(r, "stop_context"), text(r, "stop_next_unread"), flag(r, "answer_old"),
                        flag(r, "user_rules_left_out"), text(r, "stop_node_kind"), text(r, "start_candidates")),
                        text(r, "source_ip"), text(r, "destination_ip"), text(r, "service")))
                .toList());
    }
}

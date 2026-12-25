package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link AccessPathStore}. Every write runs under an audit context (V422 triggers). */
public final class JooqAccessPathStore implements AccessPathStore {

    private static final String WORKER = "system:worker";
    private static final String RUN_COLUMNS = "r.run_id, r.query_id, r.source, r.state, r.failure_code, r.service, "
            + "r.requested_at, r.finished_at, r.cancel_requested, count(p.pair_no) as total, "
            + "count(p.pair_no) filter (where p.state <> 'PENDING') as done, count(p.pair_no) filter (where p.state = 'FAILED') as failed, "
            + "count(p.pair_no) filter (where p.verdict = 'BLOCKED') as blocked, "
            + "count(p.pair_no) filter (where p.verdict = 'OPEN_ROUTE') as open_route, "
            + "count(p.pair_no) filter (where p.verdict = 'NO_ROUTE') as no_route, "
            + "count(p.pair_no) filter (where p.verdict = 'UNKNOWN') as unknown, "
            + "coalesce(sum(p.excluded_user_rules), 0) as excluded, coalesce(sum(p.cisco_lists_ignored), 0) as ignored, "
            + "min(p.read_at) as first_read, max(p.read_at) as last_read";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqAccessPathStore(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    private static Instant instant(Record row, String column) {
        OffsetDateTime at = row.get(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }

    private static int number(Record row, String column) {
        Integer value = row.get(column, Integer.class);
        return value == null ? 0 : value;
    }

    private static String text(Record row, String column) {
        return row.get(column, String.class);
    }

    @Override
    public Optional<Settings> settings() {
        return transactions.inTransaction(db -> db.fetch("select host, port, enabled, credential_reference_id, updated_at "
                + "from access_path_tufin_setting where setting_id = 'tufin'").stream().findFirst()
                .map(r -> new Settings(text(r, "host"), number(r, "port"), Boolean.TRUE.equals(r.get("enabled", Boolean.class)),
                        text(r, "credential_reference_id"), instant(r, "updated_at"))));
    }

    @Override
    public void saveSettings(String actor, String host, int port, boolean enabled, String credentialReferenceId) {
        audited.inTransaction(actor, "access_path_settings", db -> db.execute(
                "insert into access_path_tufin_setting(setting_id, host, port, enabled, credential_reference_id, updated_by) "
                        + "values ('tufin', {0}, {1}, {2}, {3}, {4}) on conflict (setting_id) do update set host = excluded.host, "
                        + "port = excluded.port, enabled = excluded.enabled, credential_reference_id = excluded.credential_reference_id, "
                        + "updated_by = excluded.updated_by, updated_at = now()",
                host, port, enabled, credentialReferenceId, actor));
    }

    private static Query toQuery(Record r) {
        return new Query(text(r, "query_id"), text(r, "name"), List.of(r.get("sources", String[].class)),
                List.of(r.get("destinations", String[].class)), text(r, "service"), instant(r, "updated_at"),
                instant(r, "retired_at"), json(r, "accesses"), List.of(r.get("unreadable_lines", Integer[].class)),
                Boolean.TRUE.equals(r.get("saved", Boolean.class)));
    }

    @Override
    public List<Query> queries() {
        return transactions.inTransaction(db -> db.fetch("select * from access_path_query where retired_at is null "
                + "order by lower(name), query_id").stream().map(JooqAccessPathStore::toQuery).toList());
    }

    @Override
    public Optional<Query> query(String queryId) {
        return transactions.inTransaction(db -> db.fetch("select * from access_path_query where query_id = {0}", queryId)
                .stream().findFirst().map(JooqAccessPathStore::toQuery));
    }

    @Override
    public String create(String actor, String name, List<String> sources, List<String> destinations, String service,
            String accessesJson, List<Integer> unreadableLines) {
        String id = UUID.randomUUID().toString();
        audited.inTransaction(actor, "access_path_query_create", db -> db.execute(
                "insert into access_path_query(query_id, name, sources, destinations, service, updated_by, accesses, "
                        + "unreadable_lines) values ({0}, {1}, cast({2} as text[]), cast({3} as text[]), {4}, {5}, "
                        + "cast({6} as jsonb), cast({7} as integer[]))",
                id, name, sources.toArray(String[]::new), destinations.toArray(String[]::new), service, actor, accessesJson,
                unreadableLines.toArray(Integer[]::new)));
        return id;
    }

    @Override
    public boolean update(String actor, String queryId, String name, List<String> sources, List<String> destinations,
            String service, String accessesJson, List<Integer> unreadableLines) {
        return audited.inTransaction(actor, "access_path_query_update", db -> db.execute(
                "update access_path_query set name = {1}, sources = cast({2} as text[]), destinations = cast({3} as text[]), "
                        + "service = {4}, updated_by = {5}, updated_at = now(), accesses = cast({6} as jsonb), saved = true, "
                        + "unreadable_lines = cast({7} as integer[]) where query_id = {0} and retired_at is null",
                queryId, name, sources.toArray(String[]::new), destinations.toArray(String[]::new), service, actor, accessesJson,
                unreadableLines.toArray(Integer[]::new))) == 1;
    }

    @Override
    public boolean retire(String actor, String queryId) {
        return audited.inTransaction(actor, "access_path_query_retire", db -> db.execute(
                "update access_path_query set retired_at = now(), updated_by = {1}, updated_at = now() "
                        + "where query_id = {0} and retired_at is null", queryId, actor)) == 1;
    }

    @Override
    public void markUnsaved(String actor, String queryId) {
        audited.inTransaction(actor, "access_path_query_unsaved", db -> {
            db.execute("update access_path_query set saved = false where query_id = {0}", queryId);
            return db.execute("update access_path_query set retired_at = now(), updated_at = now() where retired_at is null "
                    + "and not saved and query_id not in (select query_id from access_path_query where retired_at is null "
                    + "and not saved order by updated_at desc, query_id limit {0}) and query_id not in (select query_id from "
                    + "access_path_run where state in ('QUEUED', 'RUNNING'))", KEPT_UNSAVED_QUERIES);
        });
    }

    @Override
    public Optional<String> queueRun(String actor, String queryId, String source) {
        return audited.inTransaction(actor, "access_path_run", db -> {
            var query = db.fetch("select * from access_path_query where query_id = {0} and retired_at is null for update", queryId)
                    .stream().findFirst().map(JooqAccessPathStore::toQuery);
            if (query.isEmpty()) return Optional.<String>empty();
            String runId = UUID.randomUUID().toString();
            db.execute("insert into access_path_run(run_id, query_id, source, state, service, requested_at, requested_by) "
                    + "values ({0}, {1}, {2}, 'QUEUED', {3}, clock_timestamp(), {4})",
                    runId, queryId, source, query.get().service(), actor);
            // A line query whose accesses name different services: the run says so, each pair carries its own.
            db.execute("update access_path_run set service = 'lines' where run_id = {0} and exists (select 1 from "
                    + "access_path_query q, jsonb_array_elements(q.accesses) as a(access) where q.query_id = {1} "
                    + "and a.access ->> 2 <> q.service)", runId, queryId);
            if (query.get().accessesJson() != null) {
                db.execute("insert into access_path_pair(run_id, pair_no, source_ip, destination_ip, service, state) "
                        + "select {0}, a.line, a.access ->> 0, a.access ->> 1, a.access ->> 2, 'PENDING' from access_path_query q, "
                        + "jsonb_array_elements(q.accesses) with ordinality as a(access, line) where q.query_id = {1}",
                        runId, queryId);
            } else {
                int pair = 0;
                for (String from : query.get().sources()) {
                    for (String to : query.get().destinations()) {
                        db.execute("insert into access_path_pair(run_id, pair_no, source_ip, destination_ip, service, state) "
                                + "values ({0}, {1}, {2}, {3}, {4}, 'PENDING')", runId, ++pair, from, to, query.get().service());
                    }
                }
            }
            db.execute("delete from access_path_run where query_id = {0} and state not in ('QUEUED', 'RUNNING') and run_id not in "
                    + "(select run_id from access_path_run where query_id = {0} order by requested_at desc, run_id limit {1})",
                    queryId, KEPT_RUNS_PER_QUERY);
            return Optional.of(runId);
        });
    }

    @Override
    public boolean resumeRun(String actor, String queryId, String runId) {
        return audited.inTransaction(actor, "access_path_run_resume", db -> {
            int queued = db.execute("update access_path_run set state = 'QUEUED', failure_code = null, finished_at = null, "
                    + "cancel_requested = false, claim_token = null, lease_until = null "
                    + "where run_id = {0} and query_id = {1} and state in ('CANCELLED', 'FAILED')", runId, queryId);
            if (queued != 1) return false;
            db.execute("update access_path_pair set state = 'PENDING', failure_code = null, verdict = null, read_at = null "
                    + "where run_id = {0} and state = 'FAILED'", runId);
            return true;
        });
    }

    @Override
    public Optional<String> openRun(String queryId) {
        return transactions.inTransaction(db -> db.fetch("select run_id from access_path_run where query_id = {0} "
                + "and state in ('QUEUED', 'RUNNING') order by requested_at limit 1", queryId).stream().findFirst()
                .map(r -> text(r, "run_id")));
    }

    private static Run toRun(Record r) {
        Map<String, Integer> verdicts = new LinkedHashMap<>();
        verdicts.put("BLOCKED", number(r, "blocked"));
        verdicts.put("OPEN_ROUTE", number(r, "open_route"));
        verdicts.put("NO_ROUTE", number(r, "no_route"));
        verdicts.put("UNKNOWN", number(r, "unknown"));
        return new Run(text(r, "run_id"), text(r, "query_id"), text(r, "source"), text(r, "state"), text(r, "failure_code"),
                text(r, "service"), instant(r, "requested_at"), instant(r, "finished_at"),
                Boolean.TRUE.equals(r.get("cancel_requested", Boolean.class)), number(r, "total"), number(r, "done"),
                number(r, "failed"), verdicts, number(r, "excluded"), number(r, "ignored"), instant(r, "first_read"),
                instant(r, "last_read"));
    }

    private static List<Run> fetchRuns(DSLContext db, String where, String id) {
        return db.fetch("select " + RUN_COLUMNS + " from access_path_run r join access_path_pair p on p.run_id = r.run_id where "
                + where + " group by r.run_id order by r.requested_at desc, r.run_id limit " + KEPT_RUNS_PER_QUERY, id)
                .stream().map(JooqAccessPathStore::toRun).toList();
    }

    @Override
    public List<Run> runs(String queryId) {
        return transactions.inTransaction(db -> fetchRuns(db, "r.query_id = {0}", queryId));
    }

    @Override
    public Optional<Run> run(String runId) {
        return transactions.inTransaction(db -> fetchRuns(db, "r.run_id = {0}", runId).stream().findFirst());
    }

    @Override
    public List<Pair> pairs(String runId, int offset, int limit) {
        return transactions.inTransaction(db -> {
            List<Pair> out = new ArrayList<>();
            for (Record p : db.fetch("select p.pair_no, p.source_ip, p.destination_ip, coalesce(p.service, r.service) as service, "
                    + "p.state, p.failure_code, p.verdict, p.read_at, p.detail::text as detail, p.excluded_user_rules, "
                    + "p.cisco_lists_ignored, p.unverified_source_rules from access_path_pair p join access_path_run r "
                    + "on r.run_id = p.run_id where p.run_id = {0} order by p.pair_no offset {1} limit {2}", runId, offset, limit)) {
                List<RuleRow> rules = db.fetch("select * from access_path_rule where run_id = {0} and pair_no = {1} "
                        + "order by row_no", runId, number(p, "pair_no")).stream()
                        .map(r -> new RuleRow(text(r, "firewall"), text(r, "vendor"), text(r, "role"), text(r, "rule_number"),
                                text(r, "rule_name"), text(r, "rule_uid"), json(r, "sources"),
                                Boolean.TRUE.equals(r.get("source_negated", Boolean.class)), json(r, "destinations"),
                                Boolean.TRUE.equals(r.get("destination_negated", Boolean.class)), json(r, "services"),
                                Boolean.TRUE.equals(r.get("service_negated", Boolean.class)), json(r, "applications"),
                                text(r, "action"), text(r, "list_name"), text(r, "note"),
                                Boolean.TRUE.equals(r.get("source_unverified", Boolean.class)), text(r, "tufin_rule_id"),
                                text(r, "detail_unreadable"), json(r, "members"))).toList();
                out.add(new Pair(number(p, "pair_no"), text(p, "source_ip"), text(p, "destination_ip"), text(p, "service"),
                        text(p, "state"),
                        text(p, "failure_code"), text(p, "verdict"), instant(p, "read_at"), text(p, "detail"),
                        number(p, "excluded_user_rules"), number(p, "cisco_lists_ignored"), number(p, "unverified_source_rules"),
                        rules));
            }
            return out;
        });
    }

    private static final String ANSWERED_PAIRS = "from access_path_pair p join access_path_run r on r.run_id = p.run_id "
            + "where r.source = 'TUFIN' and p.state = 'DONE' and p.detail is not null";
    private static final String NEWEST_PAIRS = "with newest as (select * from (select distinct on (p.source_ip, "
            + "p.destination_ip) p.run_id, p.pair_no, p.source_ip, p.destination_ip, p.read_at, p.detail "
            + ANSWERED_PAIRS + " order by p.source_ip, p.destination_ip, p.read_at desc nulls last, p.run_id, p.pair_no) "
            + "as one order by read_at desc nulls last, run_id, pair_no limit {0}) ";

    @Override
    public List<PathRecord> newestPathRecords(int limit) {
        return transactions.inTransaction(db -> {
            Map<String, List<HopRule>> rules = new LinkedHashMap<>();
            for (Record r : db.fetch(NEWEST_PAIRS + "select distinct x.run_id, x.pair_no, x.firewall, x.vendor, "
                    + "x.rule_name, x.rule_uid from newest n join access_path_rule x on x.run_id = n.run_id "
                    + "and x.pair_no = n.pair_no order by x.run_id, x.pair_no, x.firewall, x.rule_uid, x.rule_name", limit)) {
                rules.computeIfAbsent(text(r, "run_id") + "|" + number(r, "pair_no"), k -> new ArrayList<>())
                        .add(new HopRule(text(r, "firewall"), text(r, "vendor"), text(r, "rule_name"), text(r, "rule_uid")));
            }
            return db.fetch(NEWEST_PAIRS + "select run_id, pair_no, source_ip, destination_ip, read_at, "
                    + "detail::text as detail from newest order by read_at desc nulls last, run_id, pair_no", limit).stream()
                    .map(p -> new PathRecord(text(p, "source_ip"), text(p, "destination_ip"), instant(p, "read_at"),
                            text(p, "detail"),
                            rules.getOrDefault(text(p, "run_id") + "|" + number(p, "pair_no"), List.of())))
                    .toList();
        });
    }

    @Override
    public PathRecordStamp pathRecordStamp() {
        return transactions.inTransaction(db -> {
            Record r = db.fetch("select count(*)::int as pairs, max(p.read_at) as newest " + ANSWERED_PAIRS).get(0);
            return new PathRecordStamp(number(r, "pairs"), instant(r, "newest"));
        });
    }

    private static String json(Record row, String column) {
        Object value = row.get(column);
        return value == null ? null : value.toString();
    }

    @Override
    public boolean cancel(String actor, String runId) {
        return audited.inTransaction(actor, "access_path_run_cancel", db -> db.execute(
                "update access_path_run set cancel_requested = true, "
                        + "state = case when state = 'QUEUED' then 'CANCELLED' else state end, "
                        + "finished_at = case when state = 'QUEUED' then now() else finished_at end "
                        + "where run_id = {0} and state in ('QUEUED', 'RUNNING')", runId)) == 1;
    }

    @Override
    public Optional<Claim> claim(Duration lease) {
        String token = UUID.randomUUID().toString();
        return audited.inTransaction(WORKER, "access_path_run_claim", db -> {
            // One claimer at a time, so two workers can never start two runs: Tufin is asked one request at a time.
            db.fetch("select pg_advisory_xact_lock(hashtextextended('access_path_run_claim', 0))");
            // A cancelled run whose worker died has nobody left to end it.
            db.execute("update access_path_run set state = 'CANCELLED', finished_at = now() "
                    + "where state = 'RUNNING' and cancel_requested and lease_until < now()");
            return db.fetch("update access_path_run set state = 'RUNNING', claim_token = {0}, "
                    + "lease_until = now() + make_interval(secs => {1}) where run_id = (select run_id from access_path_run "
                    + "where state = 'QUEUED' or (state = 'RUNNING' and lease_until < now()) order by requested_at, run_id limit 1) "
                    + "and not exists (select 1 from access_path_run where state = 'RUNNING' and lease_until >= now()) "
                    // A rule query run holds the server too (V427): one run at a time asks Tufin.
                    + "and not exists (select 1 from tufin_rule_query_run where state = 'RUNNING' and lease_until >= now()) "
                    + "returning run_id, service", token, (double) lease.toSeconds()).stream().findFirst()
                    .map(r -> new Claim(text(r, "run_id"), token, text(r, "service")));
        });
    }

    @Override
    public boolean proceed(Claim claim, Duration lease) {
        return audited.inTransaction(WORKER, "access_path_run_lease", db -> db.execute(
                "update access_path_run set lease_until = now() + make_interval(secs => {2}) "
                        + "where run_id = {0} and claim_token = {1} and state = 'RUNNING' and not cancel_requested",
                claim.runId(), claim.claimToken(), (double) lease.toSeconds())) == 1;
    }

    @Override
    public List<PendingPair> pendingPairs(String runId) {
        return transactions.inTransaction(db -> db.fetch("select p.pair_no, p.source_ip, p.destination_ip, "
                + "coalesce(p.service, r.service) as service from access_path_pair p join access_path_run r on r.run_id = p.run_id "
                + "where p.run_id = {0} and p.state = 'PENDING' order by p.pair_no", runId).stream()
                .map(r -> new PendingPair(number(r, "pair_no"), text(r, "source_ip"), text(r, "destination_ip"), text(r, "service")))
                .toList());
    }

    @Override
    public boolean savePair(Claim claim, Pair pair) {
        return audited.inTransaction(WORKER, "access_path_run_pair", db -> {
            // The claim is checked under a row lock, so a run taken over meanwhile is never written twice.
            if (db.fetch("select run_id from access_path_run where run_id = {0} and claim_token = {1} and state = 'RUNNING' "
                    + "for update", claim.runId(), claim.claimToken()).isEmpty()) return false;
            db.execute("update access_path_pair set state = {2}, failure_code = {3}, verdict = {4}, read_at = cast({5} as timestamptz), "
                    + "detail = cast({6} as jsonb), excluded_user_rules = {7}, cisco_lists_ignored = {8}, unverified_source_rules = {9} "
                    + "where run_id = {0} and pair_no = {1}", claim.runId(), pair.pairNo(), pair.state(), pair.failureCode(),
                    pair.verdict(), pair.readAt() == null ? null : pair.readAt().toString(), pair.detailJson(),
                    pair.excludedUserRules(), pair.ciscoListsIgnored(), pair.unverifiedSourceRules());
            db.execute("delete from access_path_rule where run_id = {0} and pair_no = {1}", claim.runId(), pair.pairNo());
            int row = 0;
            for (RuleRow r : pair.rules()) {
                db.execute("insert into access_path_rule(run_id, pair_no, row_no, firewall, vendor, role, rule_number, rule_name, "
                        + "rule_uid, sources, source_negated, destinations, destination_negated, services, service_negated, "
                        + "applications, action, list_name, note, source_unverified, tufin_rule_id, detail_unreadable, members) "
                        + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, cast({9} as jsonb), {10}, cast({11} as jsonb), "
                        + "{12}, cast({13} as jsonb), {14}, cast({15} as jsonb), {16}, {17}, {18}, {19}, {20}, {21}, "
                        + "cast({22} as jsonb))",
                        claim.runId(), pair.pairNo(), ++row, r.firewall(), r.vendor(), r.role(), r.ruleNumber(), r.ruleName(),
                        r.ruleUid(), r.sourcesJson(), r.sourceNegated(), r.destinationsJson(), r.destinationNegated(),
                        r.servicesJson(), r.serviceNegated(), r.applicationsJson(), r.action(), r.listName(), r.note(),
                        r.sourceUnverified(), r.tufinRuleId(), r.detailUnreadable(), r.membersJson());
            }
            return true;
        });
    }

    @Override
    public void finish(Claim claim, String state, String failureCode) {
        audited.inTransaction(WORKER, "access_path_run_finish", db -> db.execute(
                "update access_path_run set state = {2}, failure_code = {3}, finished_at = now(), claim_token = null, "
                        + "lease_until = null where run_id = {0} and claim_token = {1}",
                claim.runId(), claim.claimToken(), state, failureCode));
    }

    @Override
    public void release(Claim claim) {
        audited.inTransaction(WORKER, "access_path_run_release", db -> db.execute(
                "update access_path_run set state = 'QUEUED', claim_token = null, lease_until = null "
                        + "where run_id = {0} and claim_token = {1} and state = 'RUNNING'", claim.runId(), claim.claimToken()));
    }
}

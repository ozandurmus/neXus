package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link TufinRuleQueryStore}. Every write runs under an audit context (V427 triggers). */
public final class JooqTufinRuleQueryStore implements TufinRuleQueryStore {

    private static final String WORKER = "system:worker";
    private static final String RUN_SELECT = "select r.run_id, r.kind, r.input::text as input, r.state, r.failure_code, "
            + "r.requested_at, r.finished_at, r.cancel_requested, r.result::text as result, count(f.firewall_no) as total, "
            + "count(f.firewall_no) filter (where f.state = 'DONE') as done, "
            + "count(f.firewall_no) filter (where f.state = 'NOT_READ') as not_read, min(f.read_at) as first_read, "
            + "max(f.read_at) as last_read from tufin_rule_query_run r "
            + "left join tufin_rule_query_firewall f on f.run_id = r.run_id ";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqTufinRuleQueryStore(TransactionBoundary transactions) {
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
    public String queue(String actor, String kind, String inputJson) {
        String id = UUID.randomUUID().toString();
        audited.inTransaction(actor, "tufin_rule_query_run", db -> {
            db.execute("insert into tufin_rule_query_run(run_id, kind, input, state, requested_at, requested_by) "
                    + "values ({0}, {1}, cast({2} as jsonb), 'QUEUED', clock_timestamp(), {3})", id, kind, inputJson, actor);
            db.execute("delete from tufin_rule_query_run where state not in ('QUEUED', 'RUNNING') and run_id not in "
                    + "(select run_id from tufin_rule_query_run order by requested_at desc, run_id limit {0})", KEPT_RUNS);
            return null;
        });
        return id;
    }

    private static Run toRun(Record r) {
        return new Run(text(r, "run_id"), text(r, "kind"), text(r, "input"), text(r, "state"), text(r, "failure_code"),
                instant(r, "requested_at"), instant(r, "finished_at"),
                Boolean.TRUE.equals(r.get("cancel_requested", Boolean.class)), text(r, "result"), number(r, "total"),
                number(r, "done"), number(r, "not_read"), instant(r, "first_read"), instant(r, "last_read"));
    }

    @Override
    public List<Run> runs(int limit) {
        return transactions.inTransaction(db -> db.fetch(RUN_SELECT + "group by r.run_id "
                + "order by r.requested_at desc, r.run_id limit {0}", limit).stream().map(JooqTufinRuleQueryStore::toRun).toList());
    }

    @Override
    public Optional<Run> run(String runId) {
        return transactions.inTransaction(db -> db.fetch(RUN_SELECT + "where r.run_id = {0} group by r.run_id", runId).stream()
                .findFirst().map(JooqTufinRuleQueryStore::toRun));
    }

    @Override
    public List<Firewall> firewalls(String runId) {
        return transactions.inTransaction(db -> db.fetch("select firewall_no, tufin_device_id, name, vendor, domain, state, "
                + "not_read_reason, summary::text as summary, read_at from tufin_rule_query_firewall where run_id = {0} "
                + "order by firewall_no", runId).stream()
                .map(r -> new Firewall(number(r, "firewall_no"), text(r, "tufin_device_id"), text(r, "name"), text(r, "vendor"),
                        text(r, "domain"), text(r, "state"), text(r, "not_read_reason"), text(r, "summary"),
                        instant(r, "read_at"))).toList());
    }

    @Override
    public List<ResultRow> rows(String runId, int firewallNo, String section, String group, boolean nonWebOnly, int offset,
            int limit) {
        return transactions.inTransaction(db -> db.fetch("select section, grp, rule::text as rule from tufin_rule_query_row "
                + "where run_id = {0} and ({1} = 0 or firewall_no = {1}) and section = {2} "
                + "and (cast({3} as text) is null or grp = {3}) and (not cast({4} as boolean) or rule ->> 'opensNonWeb' = 'true') "
                + "order by firewall_no, row_no offset {5} limit {6}",
                runId, firewallNo, section, group, nonWebOnly, offset, limit).stream()
                .map(r -> new ResultRow(text(r, "section"), text(r, "grp"), text(r, "rule"))).toList());
    }

    @Override
    public List<SavedQuery> savedQueries() {
        return transactions.inTransaction(db -> db.fetch("select query_id, name, input::text as input, updated_at "
                + "from tufin_rule_saved_query where retired_at is null order by lower(name), query_id").stream()
                .map(r -> new SavedQuery(text(r, "query_id"), text(r, "name"), text(r, "input"), instant(r, "updated_at")))
                .toList());
    }

    @Override
    public String saveQuery(String actor, String name, String inputJson) {
        String id = UUID.randomUUID().toString();
        audited.inTransaction(actor, "tufin_rule_query_save", db -> db.execute(
                "insert into tufin_rule_saved_query(query_id, name, input, updated_at, updated_by) "
                        + "values ({0}, {1}, cast({2} as jsonb), now(), {3})", id, name, inputJson, actor));
        return id;
    }

    @Override
    public boolean updateQuery(String actor, String queryId, String name, String inputJson) {
        return audited.inTransaction(actor, "tufin_rule_query_update", db -> db.execute(
                "update tufin_rule_saved_query set name = {1}, input = cast({2} as jsonb), updated_at = now(), "
                        + "updated_by = {3} where query_id = {0} and retired_at is null", queryId, name, inputJson, actor)) == 1;
    }

    @Override
    public boolean retireQuery(String actor, String queryId) {
        return audited.inTransaction(actor, "tufin_rule_query_retire", db -> db.execute(
                "update tufin_rule_saved_query set retired_at = now(), updated_at = now(), updated_by = {1} "
                        + "where query_id = {0} and retired_at is null", queryId, actor)) == 1;
    }

    @Override
    public boolean cancel(String actor, String runId) {
        return audited.inTransaction(actor, "tufin_rule_query_cancel", db -> db.execute(
                "update tufin_rule_query_run set cancel_requested = true, "
                        + "state = case when state = 'QUEUED' then 'CANCELLED' else state end, "
                        + "finished_at = case when state = 'QUEUED' then now() else finished_at end "
                        + "where run_id = {0} and state in ('QUEUED', 'RUNNING')", runId)) == 1;
    }

    @Override
    public Optional<Claim> claim(Duration lease) {
        String token = UUID.randomUUID().toString();
        return audited.inTransaction(WORKER, "tufin_rule_query_claim", db -> {
            // The lock of the access path claim: Tufin is asked by one run at a time across all workers, of either kind.
            db.fetch("select pg_advisory_xact_lock(hashtextextended('access_path_run_claim', 0))");
            db.execute("update tufin_rule_query_run set state = 'CANCELLED', finished_at = now() "
                    + "where state = 'RUNNING' and cancel_requested and lease_until < now()");
            return db.fetch("update tufin_rule_query_run set state = 'RUNNING', claim_token = {0}, "
                    + "lease_until = now() + make_interval(secs => {1}) where run_id = (select run_id from tufin_rule_query_run "
                    + "where state = 'QUEUED' or (state = 'RUNNING' and lease_until < now()) order by requested_at, run_id limit 1) "
                    + "and not exists (select 1 from tufin_rule_query_run where state = 'RUNNING' and lease_until >= now()) "
                    + "and not exists (select 1 from access_path_run where state = 'RUNNING' and lease_until >= now()) "
                    + "returning run_id, kind, input::text as input", token, (double) lease.toSeconds()).stream().findFirst()
                    .map(r -> new Claim(text(r, "run_id"), token, text(r, "kind"), text(r, "input")));
        });
    }

    @Override
    public boolean proceed(Claim claim, Duration lease) {
        return audited.inTransaction(WORKER, "tufin_rule_query_lease", db -> db.execute(
                "update tufin_rule_query_run set lease_until = now() + make_interval(secs => {2}) "
                        + "where run_id = {0} and claim_token = {1} and state = 'RUNNING' and not cancel_requested",
                claim.runId(), claim.claimToken(), (double) lease.toSeconds())) == 1;
    }

    /** The claim checked under a row lock, so a run taken over meanwhile is never written twice. */
    private static boolean held(DSLContext db, Claim claim) {
        return !db.fetch("select run_id from tufin_rule_query_run where run_id = {0} and claim_token = {1} "
                + "and state = 'RUNNING' for update", claim.runId(), claim.claimToken()).isEmpty();
    }

    @Override
    public boolean plan(Claim claim, List<Firewall> firewalls, String resultJson) {
        return audited.inTransaction(WORKER, "tufin_rule_query_plan", db -> {
            if (!held(db, claim)) return false;
            db.execute("update tufin_rule_query_run set result = cast({1} as jsonb) where run_id = {0}", claim.runId(), resultJson);
            for (Firewall f : firewalls) {
                db.execute("insert into tufin_rule_query_firewall(run_id, firewall_no, tufin_device_id, name, vendor, domain, "
                        + "state) values ({0}, {1}, {2}, {3}, {4}, {5}, 'PENDING') on conflict (run_id, firewall_no) do nothing",
                        claim.runId(), f.firewallNo(), f.tufinDeviceId(), f.name(), f.vendor(), f.domain());
            }
            return true;
        });
    }

    @Override
    public boolean save(Claim claim, Firewall firewall, List<ResultRow> rows) {
        return audited.inTransaction(WORKER, "tufin_rule_query_firewall", db -> {
            if (!held(db, claim)) return false;
            db.execute("update tufin_rule_query_firewall set state = {2}, not_read_reason = {3}, summary = cast({4} as jsonb), "
                    + "read_at = cast({5} as timestamptz) where run_id = {0} and firewall_no = {1}", claim.runId(),
                    firewall.firewallNo(), firewall.state(), firewall.notReadReason(), firewall.summaryJson(),
                    firewall.readAt() == null ? null : firewall.readAt().toString());
            db.execute("delete from tufin_rule_query_row where run_id = {0} and firewall_no = {1}", claim.runId(),
                    firewall.firewallNo());
            int number = 0;
            for (ResultRow row : rows) {
                db.execute("insert into tufin_rule_query_row(run_id, firewall_no, row_no, section, grp, rule) "
                        + "values ({0}, {1}, {2}, {3}, {4}, cast({5} as jsonb))", claim.runId(), firewall.firewallNo(), ++number,
                        row.section(), row.group(), row.ruleJson());
            }
            return true;
        });
    }

    @Override
    public void finish(Claim claim, String state, String failureCode) {
        audited.inTransaction(WORKER, "tufin_rule_query_finish", db -> db.execute(
                "update tufin_rule_query_run set state = {2}, failure_code = {3}, finished_at = now(), claim_token = null, "
                        + "lease_until = null where run_id = {0} and claim_token = {1}",
                claim.runId(), claim.claimToken(), state, failureCode));
    }

    @Override
    public void release(Claim claim) {
        audited.inTransaction(WORKER, "tufin_rule_query_release", db -> db.execute(
                "update tufin_rule_query_run set state = 'QUEUED', claim_token = null, lease_until = null "
                        + "where run_id = {0} and claim_token = {1} and state = 'RUNNING'", claim.runId(), claim.claimToken()));
    }
}

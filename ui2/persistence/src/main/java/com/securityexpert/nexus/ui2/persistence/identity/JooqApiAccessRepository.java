package com.securityexpert.nexus.ui2.persistence.identity;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link ApiAccessRepository} on PostgreSQL. Every call is one short transaction of its own. */
public final class JooqApiAccessRepository implements ApiAccessRepository {

    private static final int EARLIER_DAYS = 14;

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqApiAccessRepository(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Check> check(String keyId, String clientAddress) {
        return transactions.inTransaction(db -> db.fetch("select s.enabled as access_on, k.key_id, k.key_digest, "
                + "k.revoked_at is not null as revoked, k.expires_at <= now() as expired, a.account_id, a.enabled as account_on, "
                + "coalesce(?::inet <<= any (a.allowed_addresses::inet[]), false) as address_allowed, a.names_mode, "
                + "a.allowed_features, a.requests_per_minute, a.device_lists_per_minute, a.parallel_requests "
                + "from api_access_setting s left join api_account_key k on k.key_id = ? "
                + "left join api_account a on a.account_id = k.account_id where s.setting_id = 'current'", clientAddress, keyId)
                .stream().findFirst().map(r -> new Check(r.get("access_on", Boolean.class),
                        r.get("key_id", String.class) == null ? Optional.empty() : Optional.of(holder(r)))));
    }

    private static Holder holder(Record r) {
        return new Holder(r.get("key_id", String.class), r.get("key_digest", String.class), r.get("revoked", Boolean.class),
                r.get("expired", Boolean.class), r.get("account_id", String.class), r.get("account_on", Boolean.class),
                r.get("address_allowed", Boolean.class), "REAL".equals(r.get("names_mode", String.class)),
                List.of(r.get("allowed_features", String[].class)), r.get("requests_per_minute", Integer.class), r.get("device_lists_per_minute", Integer.class),
                r.get("parallel_requests", Integer.class));
    }

    @Override
    public void record(Usage u) {
        transactions.inTransaction(db -> {
            int rows = db.execute("insert into api_account_usage(occurred_at, duration_ms, account_id, key_id, client_address, "
                    + "method, route, route_ids, parameters, result, status, answer_rows, answer_bytes, requests) "
                    + "values (?::timestamptz, ?, ?, ?, ?::inet, ?, ?, ?::text[], ?::jsonb, ?, ?::smallint, ?::integer, ?, ?)",
                    at(u.occurredAt()), u.durationMillis(), u.accountId(), u.keyId(), u.clientAddress(), u.method(), u.route(),
                    u.routeIds().toArray(String[]::new), u.parametersJson(), u.result(), u.status(), u.rows(), u.bytes(),
                    u.requests());
            if (rows != 1) throw new IllegalStateException("the usage row was not stored");
            return rows;
        });
    }

    @Override
    public boolean firstUse(String actor, String keyId, String clientAddress) {
        return audited.inTransaction(actor, "api_account_key_first_use", db -> db.execute(
                "insert into api_account_key_address(key_id, client_address) values (?, ?::inet) "
                        + "on conflict (key_id, client_address) do nothing", keyId, clientAddress) == 1);
    }

    @Override
    public List<StoredUsage> usage(UsageQuery q) {
        return transactions.inTransaction(db -> {
            List<Object> values = new ArrayList<>();
            StringBuilder where = new StringBuilder("true");
            if (q.accountId() != null) {
                where.append(" and account_id = ?");
                values.add(q.accountId());
            }
            if (q.before() != null) {
                where.append(" and (occurred_at, usage_id) < (?::timestamptz, ?)");
                values.add(at(q.before()));
                values.add(q.beforeId() == null ? 0L : q.beforeId());
            }
            values.add(q.limit());
            return db.fetch("select usage_id, occurred_at, duration_ms, account_id, key_id, host(client_address) as address, "
                    + "method, route, route_ids, parameters::text as parameters, result, status, answer_rows, answer_bytes, "
                    + "requests from api_account_usage where " + where + " order by occurred_at desc, usage_id desc limit ?",
                    values.toArray()).stream().map(r -> new StoredUsage(r.get("usage_id", Long.class), new Usage(
                            instant(r, "occurred_at"), r.get("duration_ms", Integer.class), r.get("account_id", String.class),
                            r.get("key_id", String.class), r.get("address", String.class), r.get("method", String.class),
                            r.get("route", String.class), List.of(r.get("route_ids", String[].class)),
                            r.get("parameters", String.class), r.get("result", String.class), r.get("status", Integer.class),
                            r.get("answer_rows", Integer.class), r.get("answer_bytes", Long.class),
                            r.get("requests", Integer.class)))).toList();
        });
    }

    /** Only keys that were ever accepted, and nothing after a key ended: each lookup stops at the first row it finds. */
    @Override
    public List<LastUse> lastUses() {
        return transactions.inTransaction(db -> db.fetch("select k.key_id, u.occurred_at from api_account_key k "
                + "cross join lateral (select occurred_at from api_account_usage where account_id = k.account_id "
                + "and key_id = k.key_id and status between 200 and 299 "
                + "and occurred_at <= least(k.expires_at, coalesce(k.revoked_at, k.expires_at)) + interval '1 minute' "
                + "order by occurred_at desc limit 1) u "
                + "where exists (select 1 from api_account_key_address f where f.key_id = k.key_id)")
                .stream().map(r -> new LastUse(r.get("key_id", String.class), instant(r, "occurred_at"))).toList());
    }

    @Override
    public List<LimitHits> limitHitsOfTheLastDay() {
        return transactions.inTransaction(db -> db.fetch("select account_id, sum(requests)::bigint as requests "
                + "from api_account_usage where occurred_at > now() - interval '1 day' and account_id is not null "
                + "and result in ('RATE_LIMITED', 'DEVICE_LISTS_LIMITED', 'PARALLEL_LIMITED') group by account_id")
                .stream().map(r -> new LimitHits(r.get("account_id", String.class), r.get("requests", Long.class))).toList());
    }

    @Override
    public long usageTableBytes() {
        return transactions.inTransaction(db -> db.fetch("select pg_total_relation_size('api_account_usage') as bytes")
                .get(0).get("bytes", Long.class));
    }

    @Override
    public long pruneUsage(int keepDays, int batch) {
        return transactions.inTransaction(db -> db.fetch("select ui2_api_account_usage_prune(?, ?) as removed", keepDays, batch)
                .get(0).get("removed", Long.class));
    }

    @Override
    public Instant now() {
        return transactions.inTransaction(db -> instant(db.fetch("select now() as now").get(0), "now"));
    }

    @Override
    public List<KeyEvent> keysMade(Instant from, Instant to) {
        return transactions.inTransaction(db -> db.fetch("select k.account_id, k.key_id, k.created_at = a.created_at as first_key "
                + "from api_account_key k join api_account a on a.account_id = k.account_id "
                + "where k.created_at > ?::timestamptz and k.created_at <= ?::timestamptz order by k.created_at, k.key_id",
                at(from), at(to)).stream().map(JooqApiAccessRepository::keyEvent).toList());
    }

    @Override
    public List<KeyEvent> firstUses(Instant from, Instant to) {
        return transactions.inTransaction(db -> db.fetch("select k.account_id, k.key_id, false as first_key "
                + "from api_account_key_address f join api_account_key k on k.key_id = f.key_id "
                + "where f.first_seen_at > ?::timestamptz and f.first_seen_at <= ?::timestamptz "
                + "order by f.first_seen_at, k.key_id", at(from), at(to)).stream().map(JooqApiAccessRepository::keyEvent).toList());
    }

    private static KeyEvent keyEvent(Record r) {
        return new KeyEvent(r.get("account_id", String.class), r.get("key_id", String.class), r.get("first_key", Boolean.class));
    }

    @Override
    public List<KeyRefusals> refusals(Instant from, Instant to, List<String> results) {
        return transactions.inTransaction(db -> db.fetch("select account_id, key_id, result, sum(requests)::bigint as requests "
                + "from api_account_usage where occurred_at > ?::timestamptz and occurred_at <= ?::timestamptz "
                + "and key_id is not null and result = any (?::text[]) group by account_id, key_id, result "
                + "order by account_id, key_id, result", at(from), at(to), results.toArray(String[]::new)).stream()
                .map(r -> new KeyRefusals(r.get("account_id", String.class), r.get("key_id", String.class),
                        r.get("result", String.class), r.get("requests", Long.class))).toList());
    }

    @Override
    public List<ExpiringKey> keysExpiringWithinDays(int days) {
        return transactions.inTransaction(db -> db.fetch("select account_id, key_id, expires_at from api_account_key "
                + "where revoked_at is null and expires_at > now() and expires_at <= now() + make_interval(hours => 24 * ?::int) "
                + "order by expires_at, key_id", days).stream().map(r -> new ExpiringKey(r.get("account_id", String.class),
                        r.get("key_id", String.class), instant(r, "expires_at"))).toList());
    }

    @Override
    public List<Volume> volumes(int earlierDays) {
        return transactions.inTransaction(db -> db.fetch("with days as (select account_id, "
                + "floor(extract(epoch from now() - occurred_at) / 86400)::int as days_ago, sum(answer_bytes) as bytes "
                + "from api_account_usage where occurred_at > now() - make_interval(hours => 24 * ?::int) "
                + "and account_id is not null and answer_bytes > 0 and status between 200 and 299 group by 1, 2) "
                + "select account_id, sum(bytes) filter (where days_ago <= 0)::bigint as today, "
                + "(avg(bytes) filter (where days_ago > 0))::bigint as usual_day from days group by account_id "
                + "having count(*) filter (where days_ago > 0) >= ? and count(*) filter (where days_ago <= 0) = 1 "
                + "order by account_id", EARLIER_DAYS + 1, earlierDays).stream().map(r -> new Volume(
                        r.get("account_id", String.class), r.get("today", Long.class), r.get("usual_day", Long.class))).toList());
    }

    private static OffsetDateTime at(Instant instant) {
        return instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(Record r, String column) {
        OffsetDateTime at = r.get(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }
}

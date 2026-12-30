package com.securityexpert.nexus.ui2.persistence.identity;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link ApiAccountRepository} on PostgreSQL. Locks are always taken in the order switch row, account row, key rows: a new key
 * holds the switch row shared, so "revoke all" (which writes that row first) can never miss a key made at the same moment.
 */
public final class JooqApiAccountRepository implements ApiAccountRepository {

    private static final String REVOKE = "update api_account_key set revoked_at = now(), revoked_by = ?, revoke_reason = ? "
            + "where revoked_at is null";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqApiAccountRepository(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Access access() {
        return transactions.inTransaction(db -> db.fetch("select enabled, key_validity_days, usage_retention_days, reason, "
                + "changed_by, changed_at from api_access_setting where setting_id = 'current'").stream().findFirst()
                .map(r -> new Access(r.get("enabled", Boolean.class), r.get("key_validity_days", Integer.class),
                        r.get("usage_retention_days", Integer.class), r.get("reason", String.class),
                        r.get("changed_by", String.class), instant(r, "changed_at")))
                .orElseThrow(() -> new IllegalStateException("the API access switch has no row")));
    }

    @Override
    public List<Account> accounts() {
        return transactions.inTransaction(db -> {
            Map<String, List<Key>> keys = new HashMap<>();
            for (Record r : db.fetch("select key_id, account_id, reason, created_by, created_at, expires_at, revoked_at, revoked_by, "
                    + "revoke_reason, case when revoked_at is not null then 'REVOKED' when expires_at <= now() then 'EXPIRED' "
                    + "else 'LIVE' end as state from api_account_key order by created_at desc, key_id")) {
                keys.computeIfAbsent(r.get("account_id", String.class), id -> new ArrayList<>()).add(new Key(
                        r.get("key_id", String.class), KeyState.valueOf(r.get("state", String.class)),
                        r.get("reason", String.class), r.get("created_by", String.class), instant(r, "created_at"),
                        instant(r, "expires_at"), instant(r, "revoked_at"), r.get("revoked_by", String.class),
                        r.get("revoke_reason", String.class)));
            }
            List<Account> accounts = new ArrayList<>();
            for (Record r : db.fetch("select account_id, display_name, purpose, responsible_person, names_mode, "
                    + "allowed_addresses::text[] as addresses, allowed_features, enabled, requests_per_minute, device_lists_per_minute, "
                    + "parallel_requests, revision, reason, created_by, created_at, changed_by, changed_at "
                    + "from api_account order by lower(display_name), account_id")) {
                String id = r.get("account_id", String.class);
                accounts.add(new Account(id, new Settings(r.get("display_name", String.class), r.get("purpose", String.class),
                        r.get("responsible_person", String.class), "REAL".equals(r.get("names_mode", String.class)),
                        List.of(r.get("addresses", String[].class)), List.of(r.get("allowed_features", String[].class)),
                        r.get("requests_per_minute", Integer.class),
                        r.get("device_lists_per_minute", Integer.class), r.get("parallel_requests", Integer.class)),
                        r.get("enabled", Boolean.class), r.get("revision", Integer.class), r.get("reason", String.class),
                        r.get("created_by", String.class), instant(r, "created_at"), r.get("changed_by", String.class),
                        instant(r, "changed_at"), keys.getOrDefault(id, List.of())));
            }
            return accounts;
        });
    }

    @Override
    public void create(String actor, String accountId, Settings s, NewKey key, String reason) {
        audited.inTransaction(actor, "api_account_create", db -> {
            int days = holdValidity(db);
            db.execute("insert into api_account(account_id, display_name, purpose, responsible_person, names_mode, "
                    + "allowed_addresses, allowed_features, requests_per_minute, device_lists_per_minute, parallel_requests, reason, "
                    + "created_by, changed_by) values (?, ?, ?, ?, ?, ?::text[]::cidr[], ?::text[], ?, ?, ?, ?, ?, ?)",
                    accountId, s.displayName(), s.purpose(), s.responsiblePerson(), names(s), addresses(s), features(s),
                    s.requestsPerMinute(), s.deviceListsPerMinute(), s.parallelRequests(), reason, actor, actor);
            return insertKey(db, actor, accountId, key, days, reason);
        });
    }

    @Override
    public Outcome change(String actor, String accountId, int readRevision, Settings s, String reason) {
        return audited.inTransaction(actor, "api_account_change", db -> {
            Record held = hold(db, accountId);
            if (held == null) return Outcome.NOT_FOUND;
            if (held.get("revision", Integer.class) != readRevision) return Outcome.CHANGED_MEANWHILE;
            db.execute("update api_account set display_name = ?, purpose = ?, responsible_person = ?, names_mode = ?, "
                    + "allowed_addresses = ?::text[]::cidr[], allowed_features = coalesce(?::text[], allowed_features), "
                    + "requests_per_minute = ?, device_lists_per_minute = ?, parallel_requests = ?, reason = ?, changed_by = ?, changed_at = now(), revision = revision + 1 "
                    + "where account_id = ?", s.displayName(), s.purpose(), s.responsiblePerson(), names(s), addresses(s),
                    features(s), s.requestsPerMinute(), s.deviceListsPerMinute(), s.parallelRequests(), reason, actor, accountId);
            if (s.realNames() && "MASKED".equals(held.get("names_mode", String.class))) {
                db.execute(REVOKE + " and account_id = ?", actor, "Changed from masked to real names", accountId);
            }
            return Outcome.DONE;
        });
    }

    @Override
    public Outcome switchAccount(String actor, String accountId, boolean enabled, String reason) {
        return audited.inTransaction(actor, enabled ? "api_account_switch_on" : "api_account_switch_off", db ->
                setEnabled(db, actor, accountId, enabled, reason) == 1 ? Outcome.DONE : Outcome.NOT_FOUND);
    }

    @Override
    public Outcome rotate(String actor, String accountId, NewKey key, String reason) {
        return audited.inTransaction(actor, "api_account_key_rotate", db -> {
            int days = holdValidity(db);
            if (hold(db, accountId) == null) return Outcome.NOT_FOUND;
            int live = db.fetch("select count(*)::int as live from api_account_key where account_id = ? and revoked_at is null "
                    + "and expires_at > now()", accountId).get(0).get("live", Integer.class);
            if (live >= MAX_LIVE_KEYS) return Outcome.TWO_LIVE_KEYS;
            insertKey(db, actor, accountId, key, days, reason);
            return Outcome.DONE;
        });
    }

    @Override
    public Outcome revokeKey(String actor, String keyId, String reason) {
        return audited.inTransaction(actor, "api_account_key_revoke", db -> {
            if (db.fetch("select 1 from api_account_key where key_id = ?", keyId).isEmpty()) return Outcome.NOT_FOUND;
            db.execute(REVOKE + " and key_id = ?", actor, reason, keyId);
            return Outcome.DONE;
        });
    }

    @Override
    public Outcome revokeAccount(String actor, String accountId, String reason) {
        return audited.inTransaction(actor, "api_account_revoke", db -> {
            if (setEnabled(db, actor, accountId, false, reason) == 0) return Outcome.NOT_FOUND;
            db.execute(REVOKE + " and account_id = ?", actor, reason, accountId);
            return Outcome.DONE;
        });
    }

    @Override
    public void saveAccess(String actor, boolean enabled, int keyValidityDays, Integer usageRetentionDays, String reason) {
        audited.inTransaction(actor, "api_access_change",
                db -> setAccess(db, actor, enabled, keyValidityDays, usageRetentionDays, reason));
    }

    @Override
    public int revokeAll(String actor, String reason) {
        return audited.inTransaction(actor, "api_access_revoke_all", db -> {
            setAccess(db, actor, false, null, null, reason);
            return db.execute(REVOKE, actor, reason);
        });
    }

    /**
     * {@code days} and {@code keep} null keep the stored numbers.
     * Fails when the row is missing: a switch that is not there cannot be set.
     */
    private static int setAccess(DSLContext db, String actor, boolean enabled, Integer days, Integer keep, String reason) {
        int rows = db.execute("update api_access_setting set enabled = ?, key_validity_days = coalesce(?::int, key_validity_days), "
                + "usage_retention_days = coalesce(?::int, usage_retention_days), reason = ?, changed_by = ?, changed_at = now() "
                + "where setting_id = 'current'", enabled, days, keep, reason, actor);
        if (rows != 1) throw new IllegalStateException("the API access switch has no row");
        return rows;
    }

    private static int setEnabled(DSLContext db, String actor, String accountId, boolean enabled, String reason) {
        return db.execute("update api_account set enabled = ?, reason = ?, changed_by = ?, changed_at = now(), "
                + "revision = revision + 1 where account_id = ?", enabled, reason, actor, accountId);
    }

    private static int holdValidity(DSLContext db) {
        return db.fetch("select key_validity_days from api_access_setting where setting_id = 'current' for share").stream()
                .findFirst().orElseThrow(() -> new IllegalStateException("the API access switch has no row"))
                .get("key_validity_days", Integer.class);
    }

    private static Record hold(DSLContext db, String accountId) {
        return db.fetch("select revision, names_mode from api_account where account_id = ? for update", accountId).stream()
                .findFirst().orElse(null);
    }

    private static int insertKey(DSLContext db, String actor, String accountId, NewKey key, int days, String reason) {
        return db.execute("insert into api_account_key(key_id, account_id, key_digest, reason, created_by, expires_at) "
                + "values (?, ?, ?, ?, ?, now() + make_interval(hours => 24 * ?::int))",
                key.keyId(), accountId, key.digest(), reason, actor, days);
    }

    private static String names(Settings s) {
        return s.realNames() ? "REAL" : "MASKED";
    }

    private static Object addresses(Settings s) {
        return s.allowedAddresses().toArray(String[]::new);
    }

    private static Object features(Settings s) {
        return s.allowedFeatures() == null ? null : s.allowedFeatures().toArray(String[]::new);
    }

    private static Instant instant(Record r, String column) {
        OffsetDateTime at = r.get(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }
}

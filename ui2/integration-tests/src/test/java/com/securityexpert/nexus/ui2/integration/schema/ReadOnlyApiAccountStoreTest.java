package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import org.flywaydb.core.Flyway;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.Usage;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.UsageQuery;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Account;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Key;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.KeyState;
import com.securityexpert.nexus.ui2.persistence.identity.JooqApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.JooqApiAccountRepository;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiAccountService;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiKeys;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes;

/** Read-only API accounts on PostgreSQL (V502, V504, V505), through the service that the admin routes call. Synthetic values only. */
class ReadOnlyApiAccountStoreTest {

    private static final String ACTOR = "actor-synthetic";

    private static Ui2PostgresFixture fixture;
    private static JooqApiAccountRepository store;
    private static JooqApiAccessRepository usage;
    private static ApiAccountService service;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("read_only_api_accounts");
        var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        store = new JooqApiAccountRepository(transactions);
        usage = new JooqApiAccessRepository(transactions);
        service = new ApiAccountService(store, usage, actor -> actor);
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static ApiAccountService.Entry entry(String name, String names) {
        return entry(name, names, null);
    }

    private static ApiAccountService.Entry entry(String name, String names, List<String> features) {
        return new ApiAccountService.Entry(name, "Purpose of " + name, "Person of " + name, names,
                List.of("192.0.2.10", "2001:db8::/64"), features, 600, 30, 4);
    }

    private static String create(String name) {
        return (String) service.create(ACTOR, entry(name, "MASKED"), "Create " + name).get("account_id");
    }

    private static Account account(String id) {
        return store.accounts().stream().filter(one -> one.accountId().equals(id)).findFirst().orElseThrow();
    }

    private static List<KeyState> states(String id) {
        return account(id).keys().stream().map(Key::state).sorted().toList();
    }

    private static long count(String sql) throws SQLException {
        try (Connection db = fixture.appConnection(); var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static void asOwner(String sql) throws SQLException {
        try (Connection db = fixture.migrateConnection(); var st = db.createStatement()) {
            db.setAutoCommit(false);
            st.execute("select set_config('app.actor_fingerprint', 'test', true), set_config('app.action_id', 'test', true)");
            st.execute(sql);
            db.commit();
        }
    }

    @Test
    void aNewAccountIsOffAndItsKeyIsStoredAndAuditedWithoutKeyOrDigest() throws Exception {
        Map<String, Object> answer = service.create(ACTOR, entry("system-alpha", null), "Reason alpha");
        String key = ((ApiKeys.Shown) answer.get("key")).text();
        String id = (String) answer.get("account_id");
        Account made = account(id);
        assertFalse(made.enabled());
        assertFalse(made.settings().realNames());
        assertEquals(List.of("192.0.2.10/32", "2001:db8::/64"), made.settings().allowedAddresses());
        Key stored = made.keys().get(0);
        assertEquals(KeyState.LIVE, stored.state());
        assertEquals(Duration.ofDays(180), Duration.between(stored.createdAt(), stored.expiresAt()));

        String keyRow = "from api_account_key where key_id = '" + stored.keyId() + "'";
        assertEquals(1, count("select count(*) " + keyRow + " and key_digest = encode(sha256(convert_to('" + key
                + "', 'UTF8')), 'hex')"));
        assertEquals(0, count("select count(*) from (select to_jsonb(t)::text as row from api_account_key t union all "
                + "select to_jsonb(a)::text from audit_log a) x where row like '%" + key.substring(21) + "%'"));
        assertEquals(0, count("select count(*) from audit_log a, api_account_key k where a.after_state::text "
                + "like '%' || k.key_digest || '%'"));
        assertEquals(0, count("select count(*) from audit_log where table_name = 'api_account' "
                + "and after_state::text ~ 'system-alpha|192\\.0\\.2\\.10'"));
        // One row for the account and one for the key, each with person and reason.
        assertEquals(2, count("select count(*) from audit_log where action_id = 'api_account_create' and row_pk in ('" + id
                + "', '" + stored.keyId() + "') and actor_fingerprint = '" + ACTOR
                + "' and after_state ->> 'reason' = 'Reason alpha'"));
        assertFalse(service.view().toString().contains(key.substring(21)), "no later answer shows the key");
    }

    @Test
    void atMostTwoKeysAreLiveAndAnEndedOneMakesRoom() throws Exception {
        String id = create("system-bravo");
        service.rotate(ACTOR, id, "Rotate");
        assertEquals(List.of(KeyState.LIVE, KeyState.LIVE), states(id));
        assertEquals("TWO_LIVE_KEYS", assertThrows(ApiAccountService.Refusal.class,
                () -> service.rotate(ACTOR, id, "Rotate")).code());

        String first = account(id).keys().get(0).keyId();
        service.revokeKey(ACTOR, first, "First revocation");
        service.revokeKey("another-actor", first, "Second revocation");
        Key revoked = account(id).keys().stream().filter(k -> k.keyId().equals(first)).findFirst().orElseThrow();
        assertEquals("First revocation", revoked.revokeReason(), "the first revocation stays on record");
        assertEquals(ACTOR, revoked.revokedBy());

        service.rotate(ACTOR, id, "Rotate");
        asOwner("update api_account_key set created_at = now() - interval '2 days', expires_at = now() - interval '1 day' "
                + "where account_id = '" + id + "' and revoked_at is null");
        assertEquals(List.of(KeyState.EXPIRED, KeyState.EXPIRED, KeyState.REVOKED), states(id));
        service.rotate(ACTOR, id, "Rotate");
        assertTrue(states(id).contains(KeyState.LIVE));
        assertEquals("NOT_FOUND", assertThrows(ApiAccountService.Refusal.class,
                () -> service.revokeKey(ACTOR, "0".repeat(16), "Revoke")).code());
    }

    @Test
    void realNamesEndTheKeysAndAChangeOnAnOldRevisionIsRefused() {
        String id = create("system-charlie");
        service.change(ACTOR, id, entry("system-charlie", "MASKED"), 1, "Same names");
        assertEquals(List.of(KeyState.LIVE), states(id));
        assertEquals("CHANGED_MEANWHILE", assertThrows(ApiAccountService.Refusal.class,
                () -> service.change(ACTOR, id, entry("system-charlie", "REAL"), 1, "Real names")).code());
        service.change(ACTOR, id, entry("system-charlie", "REAL"), 2, "Real names");
        assertTrue(account(id).settings().realNames());
        assertEquals(List.of(KeyState.REVOKED), states(id));
        service.rotate(ACTOR, id, "New key for real names");
        service.change(ACTOR, id, entry("system-charlie", "MASKED"), 3, "Masked again");
        assertEquals(List.of(KeyState.LIVE, KeyState.REVOKED), states(id));
    }

    @Test
    void switchesRevokeAccountAndRevokeAllWork() throws Exception {
        assertFalse(count("select count(*) from audit_log where table_name = 'api_access_setting' and operation = 'INSERT' "
                + "and after_state ->> 'enabled' = 'false'") == 0, "the product switch starts off");
        String one = create("system-delta");
        String two = create("system-echo");
        service.switchAccount(ACTOR, one, true, "On");
        assertTrue(account(one).enabled());
        service.revokeAccount(ACTOR, one, "Leaving");
        assertFalse(account(one).enabled());
        assertEquals(List.of(KeyState.REVOKED), states(one));
        assertEquals(List.of(KeyState.LIVE), states(two));

        service.saveAccess(ACTOR, true, 30, null, "On, shorter keys");
        assertTrue(store.access().enabled());
        service.rotate(ACTOR, two, "Rotate");
        assertTrue(account(two).keys().stream().anyMatch(
                k -> Duration.between(k.createdAt(), k.expiresAt()).equals(Duration.ofDays(30))));
        assertTrue(account(two).keys().stream().allMatch(k -> k.expiresAt().isAfter(Instant.now())));

        assertTrue((int) service.revokeAll(ACTOR, "Suspected leak").get("revoked_keys") >= 2);
        assertFalse(store.access().enabled());
        assertEquals(30, store.access().keyValidityDays(), "the validity stays");
        assertEquals(0, count("select count(*) from api_account_key where revoked_at is null"));
        assertEquals(1, count("select count(*) from audit_log where action_id = 'api_access_revoke_all' and table_name = "
                + "'api_access_setting' and after_state ->> 'reason' = 'Suspected leak'"));
        service.saveAccess(ACTOR, false, 180, null, "Back to the start");
    }

    /** Digest, account and end of a key are fixed when it is made, for the service's own database roles too. */
    @Test
    void theServiceRolesCanRevokeAKeyButNotChangeOrDeleteIt() throws Exception {
        create("system-foxtrot");
        for (String sql : List.of("update api_account_key set key_digest = repeat('0', 64)",
                "update api_account_key set expires_at = now() + interval '10 years'",
                "delete from api_account_key", "delete from api_account", "delete from api_access_setting")) {
            assertEquals("42501", assertThrows(SQLException.class, () -> {
                try (Connection db = fixture.appConnection(); var st = db.createStatement()) {
                    st.execute(sql);
                }
            }).getSQLState(), sql);
        }
        for (String check : List.of("has_table_privilege('ui2_service', 'api_account', 'INSERT')",
                "has_table_privilege('ui2_service', 'api_account', 'UPDATE')",
                "has_table_privilege('ui2_service', 'api_access_setting', 'UPDATE')",
                "has_table_privilege('ui2_service', 'api_account_key', 'INSERT')",
                "has_column_privilege('ui2_service', 'api_account_key', 'revoked_at', 'UPDATE')",
                "not has_column_privilege('ui2_service', 'api_account_key', 'key_digest', 'UPDATE')",
                "not has_table_privilege('ui2_service', 'api_account_key', 'DELETE')",
                "not has_table_privilege('ui2_policy', 'api_account_key', 'SELECT')")) {
            assertEquals(1, count("select count(*) where " + check), check);
        }
    }

    // ------------------------------------------------------------------ V505: what an account may read

    private static List<String> features(String id) {
        return usage.check(keyOf(id), "192.0.2.10").orElseThrow().holder().orElseThrow().allowedFeatures();
    }

    @Test
    void theFeaturesAreStoredReadWithTheKeyKeptWhenNotSentAndAudited() throws Exception {
        String id = create("system-lima");
        assertEquals(List.of(), account(id).settings().allowedFeatures(), "nothing until it is chosen");
        assertEquals(List.of(), features(id));

        service.change(ACTOR, id, entry("system-lima", "MASKED", List.of("POLICY", "IPAM")), 1, "Reason lima");
        assertEquals(List.of("IPAM", "POLICY"), account(id).settings().allowedFeatures());
        assertEquals(List.of("IPAM", "POLICY"), features(id));
        assertEquals(List.of(KeyState.LIVE), states(id), "more to read ends no key");
        assertEquals(1, count("select count(*) from audit_log where table_name = 'api_account' and row_pk = '" + id
                + "' and operation = 'UPDATE' and actor_fingerprint = '" + ACTOR + "' and after_state ->> 'reason' = 'Reason lima' "
                + "and before_state -> 'allowed_features' = '[]'::jsonb "
                + "and after_state -> 'allowed_features' = '[\"IPAM\", \"POLICY\"]'::jsonb"));

        service.change(ACTOR, id, entry("system-lima", "MASKED"), 2, "Not sent");
        assertEquals(List.of("IPAM", "POLICY"), features(id));
        assertEquals("CHANGED_MEANWHILE", assertThrows(ApiAccountService.Refusal.class,
                () -> service.change(ACTOR, id, entry("system-lima", "MASKED", List.of()), 2, "Old revision")).code());
        service.change(ACTOR, id, entry("system-lima", "MASKED", List.of()), 3, "Nothing");
        assertEquals(List.of(), features(id));
    }

    /** The database holds the same closed set as the code, whoever writes. */
    @Test
    void theDatabaseTakesTheWordsOfTheCodeAndNoOther() throws Exception {
        String id = create("system-mike");
        for (var feature : ReadOnlyApiRoutes.Feature.values()) {
            asOwner("update api_account set allowed_features = array['" + feature + "'] where account_id = '" + id + "'");
            assertEquals(List.of(feature.name()), features(id));
        }
        for (String bad : List.of("array['SESSIONS']", "array['IPAM', 'ipam']", "array[null]::text[]")) {
            assertEquals("23514", assertThrows(SQLException.class, () -> asOwner("update api_account set allowed_features = " + bad
                    + " where account_id = '" + id + "'")).getSQLState(), bad);
        }
        assertEquals("23502", assertThrows(SQLException.class, () -> asOwner("update api_account set allowed_features = null "
                + "where account_id = '" + id + "'")).getSQLState());
        for (String right : List.of("SELECT", "INSERT", "UPDATE")) {
            assertEquals(1, count("select count(*) where has_column_privilege('ui2_service', 'api_account', 'allowed_features', '"
                    + right + "') and not has_column_privilege('ui2_policy', 'api_account', 'allowed_features', '" + right + "')"), right);
        }
    }

    @Test
    void anAccountFromBeforeTheMigrationMayReadNothingAndKeepsItsKey() throws Exception {
        String key = "0".repeat(16);
        try (var older = Ui2PostgresFixture.create("read_only_api_upgrade")) {
            Flyway.configure().dataSource(older.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("504").load().migrate();
            try (var db = older.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'test', true), set_config('app.action_id', 'test', true)");
                st.execute("insert into api_account(account_id, display_name, purpose, responsible_person, allowed_addresses, enabled, "
                        + "reason, created_by, changed_by) values ('before', 'Synthetic', 'Synthetic', 'Synthetic', "
                        + "array['192.0.2.10/32']::cidr[], true, 'Synthetic', 'test', 'test')");
                st.execute("insert into api_account_key(key_id, account_id, key_digest, reason, created_by, expires_at) values ('" + key
                        + "', 'before', repeat('0', 64), 'Synthetic', 'test', now() + interval '1 day')");
                db.commit();
            }
            older.runFlyway();
            var transactions = new JooqTransactionBoundary(DSL.using(older.appDataSource(), SQLDialect.POSTGRES));
            var stored = new JooqApiAccountRepository(transactions).accounts();
            assertEquals(1, stored.size());
            assertEquals(List.of(), stored.get(0).settings().allowedFeatures());
            assertTrue(stored.get(0).enabled());
            assertEquals(1, stored.get(0).revision());
            assertEquals(KeyState.LIVE, stored.get(0).keys().get(0).state());
            assertEquals(List.of(), new JooqApiAccessRepository(transactions).check(key, "192.0.2.10").orElseThrow().holder()
                    .orElseThrow().allowedFeatures());
        }
    }

    // ------------------------------------------------------------------ V504: the key check, the record and its retention

    private static Usage row(Instant at, String account, String key, String result, int status, long bytes) {
        return new Usage(at, 12, account, key, "192.0.2.10", "GET", "/devices/*", List.of("device-1"), "{\"page\":\"2\"}", result,
                status, status == 200 ? 7 : null, bytes, 1);
    }

    private static Instant ago(long amount, ChronoUnit unit) {
        return Instant.now().minus(Duration.of(amount, unit)).truncatedTo(ChronoUnit.MILLIS);
    }

    private static String keyOf(String account) {
        return account(account).keys().get(0).keyId();
    }

    @Test
    void theKeyCheckComparesTheAddressInTheDatabaseAndSaysNothingOfAnUnknownKey() {
        String id = create("system-golf");
        var check = usage.check(keyOf(id), "192.0.2.10").orElseThrow().holder().orElseThrow();
        assertTrue(check.addressAllowed());
        assertFalse(check.accountOn() || check.realNames() || check.revoked() || check.expired());
        assertEquals(List.of(600, 30, 4), List.of(check.requestsPerMinute(), check.deviceListsPerMinute(), check.parallelRequests()));
        assertTrue(usage.check(keyOf(id), "2001:db8::7").orElseThrow().holder().orElseThrow().addressAllowed());
        for (String other : new String[] {"192.0.2.11", "2001:db8:1::7", null}) {
            assertFalse(usage.check(keyOf(id), other).orElseThrow().holder().orElseThrow().addressAllowed());
        }
        assertTrue(usage.check("0".repeat(16), "192.0.2.10").orElseThrow().holder().isEmpty());
        service.revokeKey(ACTOR, keyOf(id), "Revoke");
        assertTrue(usage.check(keyOf(id), "192.0.2.10").orElseThrow().holder().orElseThrow().revoked());
    }

    @Test
    void theFirstUseOfAKeyFromAnAddressIsOneRowAndOneAuditRow() throws Exception {
        String id = create("system-hotel");
        String key = keyOf(id);
        Instant before = usage.now().minusSeconds(1);
        assertTrue(usage.firstUse("api:" + id, key, "192.0.2.10"));
        assertFalse(usage.firstUse("api:" + id, key, "192.0.2.10"));
        assertTrue(usage.firstUse("api:" + id, key, "2001:db8::9"));
        assertEquals(2, count("select count(*) from api_account_key_address where key_id = '" + key + "'"));
        assertEquals(2, count("select count(*) from audit_log where table_name = 'api_account_key_address' and row_pk = '" + key
                + "' and actor_fingerprint = 'api:" + id + "'"));
        assertEquals(2, usage.firstUses(before, usage.now()).stream().filter(e -> e.keyId().equals(key)).count());
        assertTrue(usage.keysMade(before.minusSeconds(60), usage.now()).stream()
                .anyMatch(e -> e.keyId().equals(key) && e.firstKey()));
    }

    @Test
    void aUsageRowIsReadBackAsItWasStoredNewestFirst() {
        String id = create("system-india");
        String key = keyOf(id);
        Instant older = ago(2, ChronoUnit.HOURS);
        Instant newer = ago(1, ChronoUnit.HOURS);
        usage.firstUse("api:" + id, key, "192.0.2.10");
        usage.record(row(older, id, key, "OK", 200, 4_000_000_000L));
        usage.record(row(newer, id, key, "RATE_LIMITED", 429, 34));
        usage.record(new Usage(older, 0, null, null, null, null, null, List.of(), "{}", "REFUSALS_SUMMED", null, null, 0, 321));

        var rows = usage.usage(new UsageQuery(id, null, null, 10));
        assertEquals(List.of("RATE_LIMITED", "OK"), rows.stream().map(r -> r.usage().result()).toList());
        Usage read = rows.get(1).usage();
        assertEquals(List.of(older, 12, "192.0.2.10", "GET", "/devices/*", List.of("device-1"), 200, 7, 4_000_000_000L, 1),
                List.of(read.occurredAt(), read.durationMillis(), read.clientAddress(), read.method(), read.route(), read.routeIds(),
                        read.status(), read.rows(), read.bytes(), read.requests()));
        assertEquals(1, usage.usage(new UsageQuery(id, rows.get(0).usage().occurredAt(), rows.get(0).usageId(), 10)).size());
        assertTrue(usage.usage(new UsageQuery(null, null, null, 200)).stream().anyMatch(r -> r.usage().requests() == 321
                && r.usage().status() == null && r.usage().accountId() == null));

        assertEquals(older, usage.lastUses().stream().filter(u -> u.keyId().equals(key)).findFirst().orElseThrow().at());
        assertEquals(1, usage.limitHitsOfTheLastDay().stream().filter(h -> h.accountId().equals(id)).findFirst().orElseThrow().requests());
        assertTrue(usage.usageTableBytes() > 0);
    }

    @Test
    void whatTheNotificationsAskForComesFromTheStoredRows() {
        String id = create("system-juliett");
        String key = keyOf(id);
        for (int day = 1; day <= 3; day++) usage.record(row(ago(day * 24 + 2, ChronoUnit.HOURS), id, key, "OK", 200, 100));
        assertTrue(usage.volumes(3).stream().noneMatch(v -> v.accountId().equals(id)), "not used today");
        usage.record(row(ago(1, ChronoUnit.HOURS), id, key, "OK", 200, 500));
        var volume = usage.volumes(3).stream().filter(v -> v.accountId().equals(id)).findFirst().orElseThrow();
        assertEquals(List.of(500L, 100L), List.of(volume.today(), volume.usualDay()));
        assertTrue(usage.volumes(4).stream().noneMatch(v -> v.accountId().equals(id)), "too few earlier days");

        usage.record(row(ago(30, ChronoUnit.MINUTES), id, key, "KEY_REVOKED", 401, 0));
        usage.record(row(ago(29, ChronoUnit.MINUTES), id, key, "KEY_REVOKED", 429, 0));
        var refused = usage.refusals(ago(1, ChronoUnit.HOURS), Instant.now(), List.of("KEY_REVOKED", "KEY_EXPIRED")).stream()
                .filter(r -> r.keyId().equals(key)).toList();
        assertEquals(1, refused.size());
        assertEquals(2, refused.get(0).requests());
        assertTrue(usage.keysExpiringWithinDays(30).stream().noneMatch(k -> k.keyId().equals(key)));
        assertTrue(usage.keysExpiringWithinDays(181).stream().anyMatch(k -> k.keyId().equals(key)));
    }

    @Test
    void oldRowsLeaveInBatchesAndNoRowYoungerThanThirtyDaysEver() throws Exception {
        String id = create("system-kilo");
        String key = keyOf(id);
        for (int i = 0; i < 3; i++) usage.record(row(ago(200, ChronoUnit.DAYS), id, key, "OK", 200, 1));
        usage.record(row(ago(100, ChronoUnit.DAYS), id, key, "OK", 200, 1));
        assertEquals(2, usage.pruneUsage(180, 2));
        assertEquals(1, usage.pruneUsage(180, 2));
        assertEquals(0, usage.pruneUsage(180, 2));
        assertEquals(1, usage.usage(new UsageQuery(id, null, null, 10)).size());
        assertThrows(RuntimeException.class, () -> usage.pruneUsage(29, 100));
        assertEquals(1, usage.usage(new UsageQuery(id, null, null, 10)).size());

        // Neither database role of the service changes or removes a row in another way.
        for (String sql : List.of("update api_account_usage set result = 'OK'", "delete from api_account_usage",
                "truncate api_account_usage", "update api_account_key_address set first_seen_at = now()",
                "delete from api_account_key_address")) {
            assertEquals("42501", assertThrows(SQLException.class, () -> {
                try (Connection db = fixture.appConnection(); var st = db.createStatement()) {
                    st.execute(sql);
                }
            }).getSQLState(), sql);
        }
        for (String check : List.of("has_table_privilege('ui2_service', 'api_account_usage', 'SELECT, INSERT')",
                "not has_table_privilege('ui2_service', 'api_account_usage', 'UPDATE')",
                "not has_table_privilege('ui2_service', 'api_account_usage', 'DELETE')",
                "not has_table_privilege('ui2_service', 'api_account_key_address', 'DELETE')",
                "not has_table_privilege('ui2_policy', 'api_account_usage', 'SELECT')",
                "has_function_privilege('ui2_service', 'ui2_api_account_usage_prune(integer, integer)', 'EXECUTE')",
                "not has_function_privilege('ui2_policy', 'ui2_api_account_usage_prune(integer, integer)', 'EXECUTE')")) {
            assertEquals(1, count("select count(*) where " + check), check);
        }
    }

    @Test
    void theRetentionIsASettingWithAStartingValueAndStaysWhenItIsNotSent() {
        assertEquals(180, store.access().usageRetentionDays());
        service.saveAccess(ACTOR, false, 180, 365, "Keep longer");
        service.saveAccess(ACTOR, false, 180, null, "Same retention");
        assertEquals(365, store.access().usageRetentionDays());
        service.saveAccess(ACTOR, false, 180, 180, "Back to the start");
    }
}

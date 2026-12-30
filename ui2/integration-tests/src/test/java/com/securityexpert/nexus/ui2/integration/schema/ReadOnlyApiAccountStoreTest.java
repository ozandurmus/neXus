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
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Account;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Key;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.KeyState;
import com.securityexpert.nexus.ui2.persistence.identity.JooqApiAccountRepository;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiAccountService;
import com.securityexpert.nexus.ui2.service.apiaccount.ApiKeys;

/** Read-only API accounts on PostgreSQL (V502), through the service that the admin routes call. Synthetic values only. */
class ReadOnlyApiAccountStoreTest {

    private static final String ACTOR = "actor-synthetic";

    private static Ui2PostgresFixture fixture;
    private static JooqApiAccountRepository store;
    private static ApiAccountService service;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("read_only_api_accounts");
        store = new JooqApiAccountRepository(new JooqTransactionBoundary(
                DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
        service = new ApiAccountService(store, actor -> actor);
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static ApiAccountService.Entry entry(String name, String names) {
        return new ApiAccountService.Entry(name, "Purpose of " + name, "Person of " + name, names,
                List.of("192.0.2.10", "2001:db8::/64"), 600, 30, 4);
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

        service.saveAccess(ACTOR, true, 30, "On, shorter keys");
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
        service.saveAccess(ACTOR, false, 180, "Back to the start");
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
}

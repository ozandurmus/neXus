package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.sql.ResultSet;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialAdministration;
import com.securityexpert.nexus.ui2.persistence.credential.JooqCredentialRepository;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkSettingsStore;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore.Settings;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;

/**
 * The Splunk connection on PostgreSQL (V471): the settings row, the events read back from the audit log without any address
 * or account in it, and a token of the longest accepted length through the credential store. Synthetic values only.
 */
class SplunkConnectionStoreTest {

    @Test
    void theConnectionAndItsEventsAreKeptAndTheAuditLogHoldsNoAddressOrAccount() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("splunk_settings")) {
            fixture.runFlyway();
            var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var store = new JooqSplunkSettingsStore(transactions);
            var log = new JooqSplunkConnectionLog(transactions);
            log.record("actor-synthetic", Event.WORKING);
            assertTrue(log.latest().isEmpty(), "no connection row, nothing to record");
            assertEquals(Optional.empty(), store.settings());

            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            var credentials = new CredentialAdministration(new JooqCredentialRepository(transactions),
                    CredentialStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)), "key-1");
            String token = UUID.randomUUID().toString().repeat(228).substring(0, 8192);
            var created = credentials.create("actor-synthetic", "Splunk (rule log query)", CredentialKind.API_PASSWORD,
                    "svc-synthetic", false, false, token.toCharArray(), Optional.empty());

            var saved = new Settings("splunk.example", 8089, true, "svc-synthetic", "checkpoint", "cp_log",
                    created.credentialReferenceId());
            store.save("actor-synthetic", saved);
            assertEquals(Optional.of(saved), store.settings());
            assertTrue(log.latest().isEmpty(), "a save is not a test");
            assertTrue(log.latestRefusal().isEmpty());
            log.record("actor-synthetic", Event.LOGIN_REFUSED);
            log.record("actor-synthetic", Event.CONNECTION_CHANGED);
            assertEquals(Event.CONNECTION_CHANGED, log.latest().orElseThrow().event());
            assertTrue(log.latestRefusal().isPresent(), "a later event does not hide the refusal");
            assertTrue(!log.latestRefusal().orElseThrow().isBefore(created.secretSetAt()));
            new JooqSplunkSearchLog(transactions).record("actor-synthetic", SplunkSearchLog.Result.DONE, "7d", 42, 3L);
            assertEquals(Event.CONNECTION_CHANGED, log.latest().orElseThrow().event(), "a search is not a connection event");

            try (var db = fixture.appDataSource().getConnection(); var st = db.createStatement()) {
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where action_id like 'splunk_event_%' "
                        + "and actor_fingerprint = 'actor-synthetic'")) {
                    rs.next();
                    assertEquals(2, rs.getInt(1));
                }
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where action_id = "
                        + "'splunk_search_done period=7d chars=42 rows=3' and actor_fingerprint = 'actor-synthetic'")) {
                    rs.next();
                    assertEquals(1, rs.getInt(1));
                }
                try (ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'splunk_setting' and "
                        + "(coalesce(before_state::text, '') || coalesce(after_state::text, '')) ~ 'splunk.example|svc-synthetic'")) {
                    rs.next();
                    assertEquals(0, rs.getInt(1));
                }
            }
        }
    }
}

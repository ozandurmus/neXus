package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialAdministration;
import com.securityexpert.nexus.ui2.persistence.credential.JooqCredentialRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Certificate;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Decision;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Entry;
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

    /** V473: one address, several servers with a certificate each; every other endpoint keeps one accepted certificate. */
    @Test
    void severalCertificatesOfTheSplunkAddressStayAcceptedAndADeviceKeepsOne() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("splunk_certificates")) {
            fixture.runFlyway();
            var trust = new HttpsCertificateTrustRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            // The one accepted before V473 stays good.
            assertEquals(Acceptance.NOT_ACCEPTED, trust.observeForAcceptance("splunk.example", 8089, certificate("a"), "actor"));
            assertTrue(trust.accept("splunk.example", 8089, trust.entries("splunk.example", 8089).get(0).trustEntryId(), "actor"));
            assertEquals(Acceptance.ACCEPTED, trust.observeBeside("splunk.example", 8089, certificate("a"), "actor"));
            for (String server : new String[] {"b", "c"}) {
                assertEquals(Acceptance.CHANGED, trust.observeBeside("splunk.example", 8089, certificate(server), "actor"));
                assertEquals(Acceptance.CHANGED, trust.observeBeside("splunk.example", 8089, certificate(server), "actor"));
                String waiting = trust.entriesBeside("splunk.example", 8089).stream()
                        .filter(entry -> "PENDING".equals(entry.status())).map(Entry::trustEntryId)
                        .reduce((one, two) -> { throw new AssertionError("waits once only"); }).orElseThrow();
                assertTrue(trust.acceptBeside("splunk.example", 8089, waiting, "actor"));
                assertFalse(trust.acceptBeside("splunk.example", 8089, waiting, "actor"));
            }
            for (String server : new String[] {"a", "b", "c"}) {
                assertEquals(Acceptance.ACCEPTED, trust.observeBeside("splunk.example", 8089, certificate(server), "actor"));
            }
            assertEquals(List.of("ACTIVE", "ACTIVE", "ACTIVE"),
                    trust.entriesBeside("splunk.example", 8089).stream().map(Entry::status).toList());

            assertEquals(Decision.FIRST_USE, trust.observe("192.0.2.10", 443, certificate("a")));
            assertEquals(Decision.WARN, trust.observe("192.0.2.10", 443, certificate("b")));
            String changed = trust.entries("192.0.2.10", 443).stream().filter(entry -> "PENDING".equals(entry.status()))
                    .findFirst().orElseThrow().trustEntryId();
            assertFalse(trust.acceptBeside("192.0.2.10", 443, changed, "actor"));
            assertTrue(trust.accept("192.0.2.10", 443, changed, "actor"));
            assertEquals(List.of("ACTIVE"), trust.entries("192.0.2.10", 443).stream().map(Entry::status).toList());
        }
    }

    private static Certificate certificate(String digit) {
        return new Certificate(digit.repeat(64), "FW-TANGO-04", "Synthetic issuer", Instant.parse("2030-01-01T00:00:00Z"));
    }
}

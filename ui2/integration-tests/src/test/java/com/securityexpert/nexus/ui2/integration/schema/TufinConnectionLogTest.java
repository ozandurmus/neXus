package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.ResultSet;
import java.time.Instant;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqAccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqTufinConnectionLog;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;

/**
 * The Tufin settings card on PostgreSQL: a test result is an audit row the card reads back, and a certificate pins nothing
 * until it is accepted. Synthetic values only.
 */
class TufinConnectionLogTest {

    private static HttpsCertificateTrustRepository.Certificate certificate(String digit) {
        return new HttpsCertificateTrustRepository.Certificate(digit.repeat(64), "FW-TANGO-04", "FW-JULIET-06",
                Instant.parse("2030-01-01T00:00:00Z"));
    }

    @Test
    void theLatestEventIsReadFromTheAuditLogAndACertificateWaitsForAcceptance() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("tufin_settings")) {
            fixture.runFlyway();
            var transactions = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var log = new JooqTufinConnectionLog(transactions);
            log.record("actor-synthetic", Event.WORKING);
            assertTrue(log.latest().isEmpty(), "no connection row, nothing to record");

            new JooqAccessPathStore(transactions).saveSettings("actor-synthetic", "tufin.example", 443, false, null);
            assertTrue(log.latest().isEmpty(), "a save is not a test");
            log.record("actor-synthetic", Event.LOGIN_REFUSED);
            log.record("actor-synthetic", Event.CERTIFICATE_CHANGED);
            assertEquals(Event.CERTIFICATE_CHANGED, log.latest().orElseThrow().event());
            try (var db = fixture.appDataSource().getConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where action_id like 'access_path_event_%' "
                            + "and actor_fingerprint = 'actor-synthetic'")) {
                rs.next();
                assertEquals(2, rs.getInt(1));
            }

            var trust = new HttpsCertificateTrustRepository(transactions);
            assertEquals(Acceptance.NOT_ACCEPTED, trust.observeForAcceptance("tufin.example", 443, certificate("a"), "actor-synthetic"));
            assertEquals(Acceptance.NOT_ACCEPTED, trust.observeForAcceptance("tufin.example", 443, certificate("a"), "system:worker"));
            var pending = trust.entries("tufin.example", 443);
            assertEquals(List.of("PENDING"), pending.stream().map(HttpsCertificateTrustRepository.Entry::status).toList());
            assertTrue(trust.accept("tufin.example", 443, pending.get(0).trustEntryId(), "actor-synthetic"));
            assertEquals(Acceptance.ACCEPTED, trust.observeForAcceptance("tufin.example", 443, certificate("a"), "system:worker"));
            assertEquals(Acceptance.CHANGED, trust.observeForAcceptance("tufin.example", 443, certificate("b"), "system:worker"));
        }
    }
}

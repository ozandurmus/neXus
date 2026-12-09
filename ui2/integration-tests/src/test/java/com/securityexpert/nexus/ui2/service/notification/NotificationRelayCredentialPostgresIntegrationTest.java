package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;

/**
 * SCRIPT_EXECUTION_CONTRACT 3.5 on real PostgreSQL 16: the relay credential reference ({@code smtp_credential_ref}, a
 * column since V51) round-trips through {@link NotificationSettingsStore}, and a change of it, alone, is audited as
 * {@code notification_settings_update} by the trigger the relay-credential migration re-creates. The audit row carries
 * no value.
 */
class NotificationRelayCredentialPostgresIntegrationTest {

    private static Ui2PostgresFixture fixture;
    private static NotificationSettingsStore store;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("notification_relay_credential_pg");
        store = new NotificationSettingsStore(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static NotificationSettings with(NotificationSettings base, String ref, boolean starttls) {
        return new NotificationSettings(base.syslogEnabled(), base.syslogHost(), base.syslogPort(), base.syslogProtocol(),
                base.syslogFacility(), base.smtpEnabled(), base.smtpHost(), base.smtpPort(), starttls, base.smtpFrom(),
                base.smtpTo(), base.forwardAuditToSyslog(), base.notifyJobFailure(), base.updatedAt(), base.routes(),
                base.notificationIdentity(), ref);
    }

    private static long settingsAudits() throws SQLException {
        try (Connection c = fixture.adminDatabaseConnection(); Statement s = c.createStatement();
                ResultSet rs = s.executeQuery("select count(*) from audit_log where table_name = 'notification_settings' "
                        + "and action_id = 'notification_settings_update'")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    @Test
    void theReferenceRoundTripsAndAChangeOfItAloneIsAudited() throws SQLException {
        NotificationSettings fresh = store.read();
        assertNull(fresh.smtpCredentialRef(), "a fresh install sends no login");
        assertFalse(fresh.hasRelayCredential());

        // Same values as stored: the update touches every watched column once and is audited once.
        store.save(with(fresh, null, false), "actor-fp-1");
        long afterBaseline = settingsAudits();

        String ref = "cred-ref-" + UUID.randomUUID();
        store.save(with(store.read(), ref, true), "actor-fp-2");
        NotificationSettings stored = store.read();
        assertEquals(ref, stored.smtpCredentialRef());
        assertEquals(true, stored.smtpStarttls());
        assertEquals(afterBaseline + 1, settingsAudits(), "saving a reference is audited");

        // A change of the reference alone (nothing else in the SET list) fires the trigger.
        long before = settingsAudits();
        try (Connection c = fixture.adminDatabaseConnection(); Statement s = c.createStatement()) {
            s.execute("update notification_settings set smtp_credential_ref = null, updated_by = 'actor-fp-3' "
                    + "where settings_id = 'default'");
        }
        assertEquals(before + 1, settingsAudits(), "the trigger watches smtp_credential_ref");
        assertNull(store.read().smtpCredentialRef());

        // The audit row records who and what, never the reference value.
        try (Connection c = fixture.adminDatabaseConnection(); Statement s = c.createStatement();
                ResultSet rs = s.executeQuery("select a::text from audit_log a where table_name = 'notification_settings'")) {
            while (rs.next()) {
                assertFalse(rs.getString(1).contains(ref), "no reference value in the audit row");
            }
        }
    }

    @Test
    void theMailModeRoundTripsAndItsChangeIsAudited() throws SQLException {
        NotificationSettings base = store.read();
        assertEquals("combined", base.mailMode(), "a fresh install sends one combined mail");
        store.save(base.withMailMode("combined"), "actor-fp-5");
        long before = settingsAudits();
        store.save(base.withMailMode("per_type"), "actor-fp-6");
        assertEquals("per_type", store.read().mailMode());
        assertEquals(before + 1, settingsAudits(), "changing the mail mode is audited");
        store.save(base.withMailMode("combined"), "actor-fp-7");
        assertEquals("combined", store.read().mailMode());
    }

    @Test
    void aBlankReferenceIsStoredAsNull() {
        store.save(with(store.read(), "   ", true), "actor-fp-4");
        assertNull(store.read().smtpCredentialRef());
    }
}

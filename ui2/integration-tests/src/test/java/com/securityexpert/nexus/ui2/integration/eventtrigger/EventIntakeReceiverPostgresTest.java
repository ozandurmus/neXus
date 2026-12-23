package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.EventRecord;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore.TriggerOutcome;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore.DuplicateSourceException;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeReceiverRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSettingsRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;

/**
 * The receiver's stored listener setting and enrolled sources (V330) on PostgreSQL: the table CHECKs, the uniqueness, the
 * audit rows with the address, the label, the reason and the actor redacted, and the grants of the application role.
 */
class EventIntakeReceiverPostgresTest {
    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String ADDRESS = "192.0.2.10";
    private static final String LABEL = "Domain-TANGO-private-label";
    private static final String REASON = "private operator remark about the pilot";

    private static JooqEventIntakeReceiverRepository repository(Ui2PostgresFixture fixture) {
        return new JooqEventIntakeReceiverRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    /** Runs one statement as the owner inside an audit context and says whether the database accepted it. */
    private static boolean accepted(Statement st, String sql) throws SQLException {
        st.execute("SAVEPOINT probe");
        try {
            st.execute(sql);
            st.execute("RELEASE SAVEPOINT probe");
            return true;
        } catch (SQLException refused) {
            st.execute("ROLLBACK TO SAVEPOINT probe");
            return false;
        }
    }

    /** The EVENT_SOURCE kill-switch row of one source: its enabled flag, or null when no row exists. */
    private static Boolean switchState(Ui2PostgresFixture fixture, String sourceId) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rows = st.executeQuery("select enabled from event_trigger_settings where level = 'EVENT_SOURCE' and setting_key = '"
                        + sourceId + "'")) {
            return rows.next() ? rows.getBoolean(1) : null;
        }
    }

    /** How many audit rows the EVENT_SOURCE kill-switch row of one source has. */
    private static long switchAuditRows(Ui2PostgresFixture fixture, String sourceId) throws SQLException {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rows = st.executeQuery("select count(*) from audit_log where table_name = 'event_trigger_settings' "
                        + "and coalesce(after_state, before_state)::jsonb ->> 'setting_key' = '" + sourceId + "'")) {
            rows.next();
            return rows.getLong(1);
        }
    }

    private static final String SOURCE_INSERT = "insert into event_intake_source(source_id, vendor, source_address, domain_label, reason, created_by) values ";

    @Test
    void theListenerSettingIsASingletonOfTransportAndPortTogetherOrNone() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_listener_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.listener'");
                String insert = "insert into event_intake_listener_setting(setting_id, transport, port, reason, updated_by) values ";
                assertFalse(accepted(st, insert + "('LISTENER', 'ICMP', 514, 'fixture: bad transport', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', 'UDP', 0, 'fixture: port zero', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', 'UDP', 65536, 'fixture: port too high', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', 'UDP', NULL, 'fixture: transport only', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', NULL, 514, 'fixture: port only', 'f')"));
                assertFalse(accepted(st, insert + "('OTHER', 'UDP', 514, 'fixture: second row', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', 'UDP', 514, 'short', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', 'UDP', 514, '" + "x".repeat(501) + "', 'f')"));
                assertTrue(accepted(st, insert + "('LISTENER', NULL, NULL, 'fixture: explicit not listening', 'f')"));
                assertFalse(accepted(st, insert + "('LISTENER', 'TCP', 6514, 'fixture: a second singleton row', 'f')"));
                db.rollback();
            }
        }
    }

    @Test
    void aSourceIsAnOpaqueIdOfOneVendorAndOneUniqueHostAddress() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_source_checks")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.source'");
                assertFalse(accepted(st, SOURCE_INSERT + "('192.0.2.77', 'CHECK_POINT', '192.0.2.20', NULL, 'fixture: ip as id', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('has space', 'CHECK_POINT', '192.0.2.20', NULL, 'fixture: bad id', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('', 'CHECK_POINT', '192.0.2.20', NULL, 'fixture: empty id', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('" + "x".repeat(129) + "', 'CHECK_POINT', '192.0.2.20', NULL, 'fixture: long id', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'JUNOS', '192.0.2.20', NULL, 'fixture: unknown vendor', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'RELAY', '192.0.2.20', NULL, 'fixture: not a source vendor', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'CHECK_POINT', '192.0.2.0/24', NULL, 'fixture: a network, not a host', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'CHECK_POINT', '2001:db8::/64', NULL, 'fixture: an IPv6 network', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'CHECK_POINT', '192.0.2.20', '" + "d".repeat(129) + "', 'fixture: long label', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'CHECK_POINT', '192.0.2.20', NULL, 'short', 'f')"));
                assertTrue(accepted(st, SOURCE_INSERT + "('cp-src-1', 'CHECK_POINT', '192.0.2.20', '" + "d".repeat(128) + "', 'fixture: first source', 'f')"));
                assertTrue(accepted(st, SOURCE_INSERT + "('cp-src-6', 'CHECK_POINT', '2001:db8::10', NULL, 'fixture: an IPv6 host', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-1', 'CHECK_POINT', '192.0.2.21', NULL, 'fixture: duplicate id', 'f')"));
                assertFalse(accepted(st, SOURCE_INSERT + "('cp-src-2', 'CHECK_POINT', '192.0.2.20', NULL, 'fixture: duplicate address', 'f')"));
                db.rollback();
            }
        }
    }

    @Test
    void theRepositoryStoresReadsAndRemovesAndTellsWhichValueCollided() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_repository")) {
            var repository = repository(fixture);
            assertEquals(Optional.empty(), repository.readListener(), "no row = not listening");

            var none = repository.writeListener(ADMIN, null, null, REASON);
            assertEquals(null, none.transport());
            var udp = repository.writeListener(ADMIN, "UDP", 5514, REASON);
            assertEquals("UDP", udp.transport());
            assertEquals(5514, udp.port());
            assertEquals("UDP", repository.readListener().orElseThrow().transport());

            var created = repository.addSource(ADMIN, "cp-src-1", "CHECK_POINT", ADDRESS, LABEL, REASON);
            assertEquals(ADDRESS, created.sourceAddress(), "the stored host address reads back without a prefix length");
            assertEquals("CHECK_POINT", created.vendor());
            assertEquals(LABEL, created.domainLabel());
            assertEquals(ADMIN, created.createdBy());
            assertEquals("2001:db8::10", repository.addSource(ADMIN, "cp-src-6", "CHECK_POINT", "2001:db8::10", null, REASON).sourceAddress());
            assertEquals(2, repository.readSources().size());

            assertEquals(DuplicateSourceException.Kind.SOURCE_ID,
                    assertThrows(DuplicateSourceException.class, () -> repository.addSource(ADMIN, "cp-src-1", "CHECK_POINT", "192.0.2.50", null, REASON)).kind());
            assertEquals(DuplicateSourceException.Kind.SOURCE_ADDRESS,
                    assertThrows(DuplicateSourceException.class, () -> repository.addSource(ADMIN, "cp-src-9", "CHECK_POINT", ADDRESS, null, REASON)).kind());
            assertEquals(2, repository.readSources().size());

            // Enrollment created the source's kill-switch row, OFF.
            assertEquals(Boolean.FALSE, switchState(fixture, "cp-src-1"), "the EVENT_SOURCE kill-switch row exists and is OFF");
            assertEquals(1, switchAuditRows(fixture, "cp-src-1"), "the seeding is audited");

            // The PO turns it ON; removing the source switches it OFF again in an audited change, and the row stays.
            var settings = new JooqEventTriggerSettingsRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertTrue(settings.update(ADMIN, "EVENT_SOURCE", "cp-src-1", true, REASON).orElseThrow().enabled());
            assertEquals(Boolean.TRUE, switchState(fixture, "cp-src-1"));
            assertEquals(2, switchAuditRows(fixture, "cp-src-1"));
            assertTrue(repository.removeSource(ADMIN, "cp-src-1", "gateway retired from the pilot"));
            assertEquals(Boolean.FALSE, switchState(fixture, "cp-src-1"), "a removal switches the source's kill-switch row OFF");
            assertEquals(3, switchAuditRows(fixture, "cp-src-1"), "the removal's switch change is audited");
            assertFalse(repository.removeSource(ADMIN, "cp-src-1", "gateway retired from the pilot"));
            assertEquals(3, switchAuditRows(fixture, "cp-src-1"), "a refused removal changes nothing");
            assertEquals(1, repository.readSources().size());
            assertEquals(null, switchState(fixture, "cp-src-9"), "an absent row stays absent");

            // Turned ON while enrolled again, the same id must still start OFF after a removal and a re-enrollment.
            assertTrue(repository.addSource(ADMIN, "cp-src-1", "CHECK_POINT", ADDRESS, null, REASON).sourceId().equals("cp-src-1"),
                    "an id can be enrolled again");
            assertEquals(Boolean.FALSE, switchState(fixture, "cp-src-1"), "a re-enrolled source starts OFF");
            assertEquals(4, switchAuditRows(fixture, "cp-src-1"));
            assertTrue(settings.update(ADMIN, "EVENT_SOURCE", "cp-src-1", true, REASON).orElseThrow().enabled());
            assertTrue(repository.removeSource(ADMIN, "cp-src-1", "gateway retired from the pilot"));
            assertEquals(Boolean.FALSE, switchState(fixture, "cp-src-1"));
            // A row left ON by any other path is still reset by an enrollment (fail closed only).
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.switch_on'");
                st.execute("update event_trigger_settings set enabled = true where level = 'EVENT_SOURCE' and setting_key = 'cp-src-1'");
                db.commit();
            }
            assertEquals(Boolean.TRUE, switchState(fixture, "cp-src-1"));
            repository.addSource(ADMIN, "cp-src-1", "CHECK_POINT", ADDRESS, null, REASON);
            assertEquals(Boolean.FALSE, switchState(fixture, "cp-src-1"), "enrollment never resumes a previous ON state");
        }
    }

    /** V419: a source and its recorded event may carry any of the six source vendor words. */
    @Test
    void aSourceAndItsEventAreStoredForEveryVendorWord() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_vendors")) {
            var repository = repository(fixture);
            var events = new JooqEventIntakeEventRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            String[] vendors = {"CHECK_POINT", "PALO_ALTO", "PANORAMA", "FORTIGATE", "FORTIMANAGER", "CISCO_ASA"};
            for (int i = 0; i < vendors.length; i++) {
                String sourceId = "src-" + i;
                assertEquals(vendors[i],
                        repository.addSource(ADMIN, sourceId, vendors[i], "192.0.2." + (20 + i), null, REASON).vendor());
                var stored = events.record(new EventRecord(sourceId, vendors[i], "CONFIG_COMMITTED", "SUCCEEDED", null,
                        Instant.parse("2026-12-23T08:00:00Z")), new KillSwitchState(false, false, false));
                // Only a successful POLICY_INSTALLED can reach the scope; every other class is stored as evidence with this word.
                assertEquals(TriggerOutcome.NOT_TRIGGERED_OUTCOME_UNKNOWN, stored.triggerOutcome(), vendors[i]);
            }
            assertEquals(vendors.length, repository.readSources().size());
        }
    }

    @Test
    void everyWriteIsAuditedWithAddressLabelReasonAndActorRedacted() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_audit")) {
            var repository = repository(fixture);
            repository.writeListener(ADMIN, "TCP", 6514, REASON);
            repository.addSource(ADMIN, "cp-src-1", "CHECK_POINT", ADDRESS, LABEL, REASON);
            repository.removeSource(ADMIN, "cp-src-1", "gateway retired from the pilot");

            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                try (ResultSet rows = st.executeQuery("select after_state::text, action_id from audit_log "
                        + "where table_name = 'event_intake_listener_setting' and operation = 'INSERT'")) {
                    assertTrue(rows.next());
                    String after = rows.getString(1);
                    assertEquals("event_intake_listener_set", rows.getString(2));
                    assertTrue(after.contains("6514") && after.contains("TCP"), "transport and port are audited in full: " + after);
                    assertFalse(after.contains("private operator remark"), "the reason never reaches the audit log in clear");
                    assertFalse(after.contains(ADMIN), "the actor is redacted in the audit log");
                }
                try (ResultSet rows = st.executeQuery("select operation, coalesce(before_state::text, ''), coalesce(after_state::text, ''), action_id "
                        + "from audit_log where table_name = 'event_intake_source' order by audit_id")) {
                    int seen = 0;
                    while (rows.next()) {
                        seen++;
                        String state = rows.getString(2) + rows.getString(3);
                        assertFalse(state.contains(ADDRESS), "the sender address is redacted: " + state);
                        assertFalse(state.contains(LABEL), "the domain label is redacted");
                        assertFalse(state.contains("private operator remark"), "the reason is redacted");
                        assertFalse(state.contains("gateway retired"), "the removal reason is redacted");
                        assertFalse(state.contains(ADMIN), "the actor is redacted");
                        assertTrue(state.contains("cp-src-1"), "the opaque id is audited in full");
                    }
                    assertEquals(3, seen, "insert, the reason update before the delete, and the delete");
                }
                try (ResultSet rows = st.executeQuery("select count(*) from audit_log where table_name = 'event_intake_source' "
                        + "and action_id = 'event_intake_source_remove'")) {
                    rows.next();
                    assertEquals(2, rows.getLong(1));
                }
            }
        }
    }

    @Test
    void theApplicationRoleCannotWriteOutsideTheAuditAndCannotDeleteTheListenerSetting() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_intake_grants")) {
            repository(fixture).writeListener(ADMIN, "UDP", 5514, REASON);
            try (Connection db = fixture.appDataSource().getConnection(); Statement st = db.createStatement()) {
                assertThrows(SQLException.class, () -> st.execute("delete from event_intake_listener_setting"), "no DELETE privilege");
                assertThrows(SQLException.class, () -> st.execute("update event_intake_listener_setting set port = 6514"),
                        "an update without the audit context is refused by the audit trigger");
                assertThrows(SQLException.class, () -> st.execute(SOURCE_INSERT
                        + "('cp-src-1', 'CHECK_POINT', '192.0.2.10', NULL, 'fixture: no audit context', 'f')"),
                        "an insert without the audit context is refused by the audit trigger");
            }
        }
    }
}

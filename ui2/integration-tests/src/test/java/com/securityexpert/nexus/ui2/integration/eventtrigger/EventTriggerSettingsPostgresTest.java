package com.securityexpert.nexus.ui2.integration.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSettingsRepository;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Checkpoint;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.Decision;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService.Refusal;

/** The kill-switch table (PO 2026-11-26 Q6 safeguard 4) on PostgreSQL: seeded off, loaded, changed only through the audit. */
class EventTriggerSettingsPostgresTest {
    private static final String ADMIN = "synthetic-security-admin-fingerprint";
    private static final String SOURCE = "SYNTHETIC-SOURCE-01";

    private static EventTriggerSettingsService service(Ui2PostgresFixture fixture) {
        var repository = new JooqEventTriggerSettingsRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
        return new EventTriggerSettingsService(repository, Set.of(ADMIN)::contains);
    }

    @Test
    void theSeedIsOffSoTheDefaultFailsClosedAndTheSnapshotLoadsFromTheTable() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_settings_seed")) {
            var service = service(fixture);
            var snapshot = service.load();
            assertFalse(snapshot.globalEnabled());
            assertEquals(Boolean.FALSE, snapshot.vendorEnabled().get("CHECK_POINT"));
            assertEquals(Decision.KILL_SWITCH_GLOBAL_OFF,
                    EventTriggerKillSwitch.evaluate(service::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", SOURCE));

            // An event source row comes with enrollment; the owner adds one here, off by default.
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.event_source'");
                st.execute("insert into event_trigger_settings(level, setting_key, reason, updated_by) values "
                        + "('EVENT_SOURCE', '" + SOURCE + "', 'fixture: enrolled source', 'fixture')");
                db.commit();
            }
            assertTrue(service.set(ADMIN, "GLOBAL", "GLOBAL", true, "Pilot starts with all safeguards").isChanged());
            assertTrue(service.set(ADMIN, "VENDOR", "CHECK_POINT", true, "Check Point domain pilot").isChanged());
            assertEquals(Decision.KILL_SWITCH_SOURCE_OFF,
                    EventTriggerKillSwitch.evaluate(service::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", SOURCE));
            assertTrue(service.set(ADMIN, "EVENT_SOURCE", SOURCE, true, "Source enrolled and verified").isChanged());
            assertEquals(Decision.PERMITTED,
                    EventTriggerKillSwitch.evaluate(service::load, Checkpoint.UNCLAIMED_EXEMPTION_CLAIM, "CHECK_POINT", SOURCE));
        }
    }

    @Test
    void everyChangeIsAuditedWithTheReasonAndTheActorRedactedAndAnUnknownPairOrACallerWithoutTheRoleChangesNothing() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_settings_audit")) {
            var service = service(fixture);
            assertEquals(Refusal.UNKNOWN_SETTING, service.set(ADMIN, "VENDOR", "NO_SUCH_VENDOR", true, "a long enough reason").refusal());
            assertEquals(Refusal.NOT_SECURITY_ADMIN, service.set("synthetic-operator", "GLOBAL", "GLOBAL", true, "a long enough reason").refusal());
            assertEquals(Refusal.REASON_TOO_SHORT, service.set(ADMIN, "GLOBAL", "GLOBAL", true, "short").refusal());
            assertFalse(service.load().globalEnabled());

            assertTrue(service.set(ADMIN, "GLOBAL", "GLOBAL", true, "private operator remark about the pilot").isChanged());
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select before_state::text, after_state::text, actor_fingerprint from audit_log "
                            + "where table_name = 'event_trigger_settings' and operation = 'UPDATE' "
                            + "and action_id = 'event_trigger_settings_set'")) {
                assertTrue(rows.next(), "the change is audited under the action id");
                String before = rows.getString(1);
                String after = rows.getString(2);
                assertTrue(before.contains("\"enabled\": false") && after.contains("\"enabled\": true"), before + " -> " + after);
                assertFalse(after.contains("private operator remark"), "the reason never reaches the audit log in clear");
                assertFalse(after.contains(ADMIN), "the updating actor is redacted in the audit log");
                assertTrue(after.contains("GLOBAL"), "level and key are audited in full");
                assertFalse(rows.next());
            }
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                    ResultSet rows = st.executeQuery("select count(*) from audit_log where table_name = 'event_trigger_settings' "
                            + "and operation = 'INSERT'")) {
                rows.next();
                assertEquals(2, rows.getLong(1), "the two seed rows are audited as the migration's insert");
            }
        }
    }

    @Test
    void theApplicationRoleCannotDeleteOrWriteOutsideTheAuditAndTheTableRefusesBadKeys() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_settings_guard")) {
            try (Connection db = fixture.appDataSource().getConnection(); Statement st = db.createStatement()) {
                assertThrows(SQLException.class, () -> st.execute("delete from event_trigger_settings"), "no DELETE privilege");
                assertThrows(SQLException.class, () -> st.execute("update event_trigger_settings set enabled = true"),
                        "an update without the audit context is refused by the audit trigger");
            }
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.keys'");
                for (String badKey : new String[] {"192.0.2.10", "has space", "", "x".repeat(129)}) {
                    st.execute("SAVEPOINT s");
                    assertThrows(SQLException.class, () -> st.execute("insert into event_trigger_settings(level, setting_key, reason, updated_by) "
                            + "values ('EVENT_SOURCE', '" + badKey + "', 'fixture: bad key', 'fixture')"), badKey);
                    st.execute("ROLLBACK TO SAVEPOINT s");
                }
                st.execute("SAVEPOINT s");
                assertThrows(SQLException.class, () -> st.execute("insert into event_trigger_settings(level, setting_key, reason, updated_by) "
                        + "values ('GLOBAL', 'OTHER', 'fixture: second global', 'fixture')"));
                st.execute("ROLLBACK TO SAVEPOINT s");
                st.execute("SAVEPOINT s");
                assertThrows(SQLException.class, () -> st.execute("insert into event_trigger_settings(level, setting_key, reason, updated_by) "
                        + "values ('TENANT', 'X', 'fixture: bad level', 'fixture')"));
                st.execute("ROLLBACK TO SAVEPOINT s");
                db.rollback();
            }
        }
    }

    @Test
    void anUnreadableStoreIsTheUnavailableSnapshotAndFailsTheKillSwitchClosed() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("event_trigger_settings_unreadable")) {
            var service = service(fixture);
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("SET LOCAL app.actor_fingerprint = 'fixture'");
                st.execute("SET LOCAL app.action_id = 'fixture.drop'");
                st.execute("ALTER TABLE event_trigger_settings RENAME TO event_trigger_settings_gone");
                db.commit();
            }
            var snapshot = service.load();
            assertNull(snapshot.vendorEnabled());
            assertEquals(Decision.KILL_SWITCH_SETTINGS_UNAVAILABLE,
                    EventTriggerKillSwitch.evaluate(service::load, Checkpoint.NEW_SUBMISSION, "CHECK_POINT", SOURCE));
            assertEquals(Refusal.STORE_UNAVAILABLE, service.set(ADMIN, "GLOBAL", "GLOBAL", true, "a long enough reason").refusal());
        }
    }
}

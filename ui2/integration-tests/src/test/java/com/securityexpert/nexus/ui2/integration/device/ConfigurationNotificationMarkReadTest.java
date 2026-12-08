package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationNotificationRepository.MarkReadResult;
import com.securityexpert.nexus.ui2.persistence.device.configuration.JooqConfigurationNotificationRepository;

/**
 * {@code JooqConfigurationNotificationRepository.markRead} on a real PostgreSQL 16: only unread rows are written, an
 * already read row keeps its first time, a repeat is a no-op, {@code all} marks every unread row, and each real update
 * writes one audit row (the V16 trigger). The service module role holds UPDATE on the table (V242), so no migration
 * is needed. Synthetic ids only.
 */
class ConfigurationNotificationMarkReadTest {

    private static final String ACTOR = "abcdef012345";
    private static final String ACTION = "notifications_mark_read";
    private static final String EARLIER = "2026-12-01 10:00:00+00";

    @Test
    void markReadWritesOnlyUnreadRowsAndAuditsEachUpdate() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ntf_mark_read")) {
            insertRows(fixture, "ntf-1", "ntf-2", "ntf-3");
            setReadAt(fixture, "ntf-2", EARLIER);
            var repository = new JooqConfigurationNotificationRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Timestamp firstReadOfTwo = readAt(fixture, "ntf-2");
            assertNotNull(firstReadOfTwo);

            MarkReadResult first = repository.markRead(List.of("ntf-1", "ntf-2", "ntf-missing"), false, ACTOR, ACTION);
            assertEquals(new MarkReadResult(1, 1, 1), first);
            assertNotNull(readAt(fixture, "ntf-1"));
            assertEquals(firstReadOfTwo, readAt(fixture, "ntf-2"), "an already read row keeps its first time");
            assertNull(readAt(fixture, "ntf-3"));
            assertEquals(1, auditUpdates(fixture, "ntf-1"));
            assertEquals(0, auditUpdates(fixture, "ntf-2"), "a row that was not written has no update audit row");
            assertEquals(ACTOR, auditText(fixture, "ntf-1", "actor_fingerprint"));
            assertEquals(ACTION, auditText(fixture, "ntf-1", "action_id"));

            Timestamp firstReadOfOne = readAt(fixture, "ntf-1");
            assertEquals(new MarkReadResult(0, 2, 0), repository.markRead(List.of("ntf-1", "ntf-2"), false, ACTOR, ACTION));
            assertEquals(firstReadOfOne, readAt(fixture, "ntf-1"), "a repeat is idempotent");
            assertEquals(1, auditUpdates(fixture, "ntf-1"));

            insertRows(fixture, "ntf-4");
            assertEquals(new MarkReadResult(2, 2, 0), repository.markRead(List.of(), true, ACTOR, ACTION));
            assertNotNull(readAt(fixture, "ntf-3"));
            assertNotNull(readAt(fixture, "ntf-4"));
            assertEquals(firstReadOfOne, readAt(fixture, "ntf-1"));
            assertEquals(firstReadOfTwo, readAt(fixture, "ntf-2"));
            assertEquals(1, auditUpdates(fixture, "ntf-3"));
            assertEquals(new MarkReadResult(0, 4, 0), repository.markRead(List.of(), true, ACTOR, ACTION));
        }
    }

    @Test
    void theServiceRoleMayUpdateTheTable() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("ntf_mark_read_role");
                Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement()) {
            insertRows(fixture, "ntf-svc");
            statement.execute("SET ROLE ui2_service");
            connection.setAutoCommit(false);
            statement.execute("SET LOCAL app.actor_fingerprint = '" + ACTOR + "'");
            statement.execute("SET LOCAL app.action_id = '" + ACTION + "'");
            assertEquals(1, statement.executeUpdate(
                    "update configuration_notification set read_at = now() where notification_id = 'ntf-svc' and read_at is null"));
            connection.commit();
            statement.execute("RESET ROLE");
            assertNotNull(readAt(fixture, "ntf-svc"));
        }
    }

    /** The two foreign keys and the audit trigger are not this test's subject: rows go in as a replica-role superuser. */
    private static void insertRows(Ui2PostgresFixture fixture, String... ids) throws Exception {
        try (Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement()) {
            statement.execute("SET session_replication_role = replica");
            for (String id : ids) {
                statement.execute("insert into configuration_notification(notification_id, device_id, run_id, kind, summary, "
                        + "override_paths) values ('" + id + "', 'dev-synthetic', 'run-synthetic', "
                        + "'configuration_override_detected', 'FW-TANGO-04: 1 local override', 'zone/zone/zn-synthetic')");
            }
        }
    }

    private static void setReadAt(Ui2PostgresFixture fixture, String id, String at) throws Exception {
        try (Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement()) {
            statement.execute("SET session_replication_role = replica");
            statement.execute("update configuration_notification set read_at = '" + at + "' where notification_id = '" + id + "'");
        }
    }

    private static Timestamp readAt(Ui2PostgresFixture fixture, String id) throws Exception {
        try (Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery(
                        "select read_at from configuration_notification where notification_id = '" + id + "'")) {
            rows.next();
            return rows.getTimestamp(1);
        }
    }

    private static int auditUpdates(Ui2PostgresFixture fixture, String id) throws Exception {
        try (Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery("select count(*) from audit_log where table_name = "
                        + "'configuration_notification' and operation = 'UPDATE' and row_pk = '" + id + "'")) {
            rows.next();
            return rows.getInt(1);
        }
    }

    private static String auditText(Ui2PostgresFixture fixture, String id, String column) throws Exception {
        try (Connection connection = fixture.adminDatabaseConnection(); Statement statement = connection.createStatement();
                ResultSet rows = statement.executeQuery("select " + column + " from audit_log where table_name = "
                        + "'configuration_notification' and operation = 'UPDATE' and row_pk = '" + id + "'")) {
            rows.next();
            return rows.getString(1);
        }
    }
}

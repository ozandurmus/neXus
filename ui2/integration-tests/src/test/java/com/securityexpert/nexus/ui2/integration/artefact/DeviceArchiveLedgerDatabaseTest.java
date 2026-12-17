package com.securityexpert.nexus.ui2.integration.artefact;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.JooqDeviceArchiveLedger;

/**
 * Proves {@link JooqDeviceArchiveLedger#lastDeletedFor} against PostgreSQL 16 (migration V45):
 * open rows are ignored, the most recently deleted row for the target device wins, and devices stay isolated.
 */
class DeviceArchiveLedgerDatabaseTest {

    private static Ui2PostgresFixture fixture;
    private static String deviceA;
    private static String deviceB;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("device_archive_ledger");
        try (Connection app = fixture.appConnection()) {
            String credentialReferenceId = Ui2Rows.insertCredentialReference(app);
            deviceA = Ui2Rows.insertDevice(app, credentialReferenceId, "ENROLLED");
            deviceB = Ui2Rows.insertDevice(app, credentialReferenceId, "ENROLLED");
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    @Test
    void lastDeletedForReturnsMostRecentlyDeletedArchivePerDevice() throws SQLException {
        var ledger = new JooqDeviceArchiveLedger(new JooqTransactionBoundary(
                DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));

        assertEquals(Optional.empty(), ledger.lastDeletedFor(deviceA));

        ledger.record(deviceA, "backup_fw-tango-04_20261215.tgz");
        assertEquals(Optional.empty(), ledger.lastDeletedFor(deviceA), "open archive must not appear as last deleted");

        ledger.markDeleted(deviceA, "backup_fw-tango-04_20261215.tgz");
        // Backdate the first row's deleted_at so ordering is deterministic regardless of wall-clock granularity.
        try (Connection app = fixture.appConnection(); Statement st = app.createStatement()) {
            st.executeUpdate("update cp_device_archive set deleted_at = now() - interval '1 hour' "
                    + "where device_id = '" + deviceA + "' and archive_name = 'backup_fw-tango-04_20261215.tgz'");
        }
        assertEquals(Optional.of("backup_fw-tango-04_20261215.tgz"), ledger.lastDeletedFor(deviceA));
        assertEquals(Optional.empty(), ledger.lastDeletedFor(deviceB), "other device has no deleted archive");

        ledger.record(deviceA, "backup_fw-tango-04_20261216.tgz");
        ledger.markDeleted(deviceA, "backup_fw-tango-04_20261216.tgz");
        ledger.record(deviceA, "backup_fw-tango-04_20261217.tgz");
        assertEquals(List.of("backup_fw-tango-04_20261217.tgz"), ledger.pendingFor(deviceA));
        assertEquals(Optional.of("backup_fw-tango-04_20261216.tgz"), ledger.lastDeletedFor(deviceA),
                "most recently deleted archive wins and open rows are ignored");

        ledger.record(deviceB, "backup_fw-juliet-06_20261216.tgz");
        ledger.markDeleted(deviceB, "backup_fw-juliet-06_20261216.tgz");
        assertEquals(Optional.of("backup_fw-juliet-06_20261216.tgz"), ledger.lastDeletedFor(deviceB));
        assertEquals(Optional.of("backup_fw-tango-04_20261216.tgz"), ledger.lastDeletedFor(deviceA));
    }
}

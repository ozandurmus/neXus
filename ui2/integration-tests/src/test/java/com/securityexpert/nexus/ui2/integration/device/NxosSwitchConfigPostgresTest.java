package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.JooqSwitchConfigRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;

/**
 * V445 over real rows: the version rows of a switch's configuration text (newest first, the same text only moves its read
 * time), the newest job by type, the registered switch count, the grants and the removal with the device. Synthetic rows only;
 * no row holds any of the text.
 */
class NxosSwitchConfigPostgresTest {

    private static String device(Connection db, String credential, String vendor) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED")
                        .replace("'harness-vendor'", "'" + vendor + "'"));
            }
            db.commit();
        } finally {
            db.setAutoCommit(true);
        }
        return id;
    }

    private static SwitchConfigRepository.Version version(String id, String device, Instant at) {
        return new SwitchConfigRepository.Version(id, device, "job-" + id, "ref-" + id, new byte[] {1, 2, 3}, "key-1",
                "hash-" + id, 42, 7, at, at);
    }

    @Test
    void theVersionsAreStoredListedNewestFirstAndRemovedWithTheSwitch() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("nxos_switch_config");
                Connection db = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            device(db, credential, "check_point");
            String nexus = device(db, credential, "cisco_nxos");
            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var versions = new JooqSwitchConfigRepository(tx);
            Instant first = Instant.now().minus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS);
            Instant second = first.plus(10, ChronoUnit.MINUTES);

            assertEquals(1, versions.registeredSwitches());
            assertEquals(List.of(), versions.versions(nexus));
            versions.add(version("v1", nexus, first));
            versions.add(version("v2", nexus, second));
            versions.seenAgain("v2", second.plusSeconds(60));

            var stored = versions.versions(nexus);
            assertEquals(List.of("v2", "v1"), stored.stream().map(SwitchConfigRepository.Version::versionId).toList());
            assertArrayEquals(new byte[] {1, 2, 3}, stored.get(0).wrappedDataKey());
            assertEquals(second, stored.get(0).firstReadAt());
            assertEquals(second.plusSeconds(60), stored.get(0).lastReadAt());
            assertEquals(Optional.of("v2"), versions.latest(nexus).map(SwitchConfigRepository.Version::versionId));
            versions.delete("v1");
            assertEquals(1, versions.versions(nexus).size());

            Ui2Rows.insertJob(db, nexus);
            assertEquals(Optional.empty(), versions.lastJob(nexus, List.of("nxos_configuration_read")));
            var job = versions.lastJob(nexus, List.of("nxos_configuration_read", "harness.collect")).orElseThrow();
            assertEquals("harness.collect", job.jobType());
            assertEquals("REQUESTED", job.state());
            assertEquals(Optional.empty(), job.reason());

            assertEquals(1, Ui2Rows.count(db, "select count(*) where "
                    + "has_table_privilege('ui2_worker_general', 'switch_config_version', 'INSERT') "
                    + "and has_table_privilege('ui2_service', 'switch_config_version', 'SELECT') "
                    + "and not has_table_privilege('ui2_service', 'switch_config_version', 'INSERT')"));
            assertEquals(1, Ui2Rows.count(db,
                    "select count(*) where ui2_job_module('nxos_configuration_read') = 'configuration'"));

            assertTrue(new JooqDeviceRepository(tx).deleteDevice(nexus, null, Ui2Rows.ACTOR, Ui2Rows.ACTION).deleted());
            assertEquals(0, Ui2Rows.count(db, "select count(*) from switch_config_version"));
            assertEquals(0, versions.registeredSwitches());
        }
    }
}

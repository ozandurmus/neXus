package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqGenericDeviceConnectionRepository;

/**
 * V438 over real rows: Generic Devices leave the Inventory list and the read targets but stay in the registry, the check is
 * due hourly or on request, the state survives in the database, and the notification route exists. Synthetic rows only.
 */
class GenericDevicePostgresTest {

    private static String device(Connection db, String credential, String vendor, boolean disabled) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute(Ui2Rows.insertDeviceSql(id, credential, "ENROLLED")
                        .replace("'harness-vendor'", "'" + vendor + "'")
                        .replace("true, 'ENROLLED', false", "true, 'ENROLLED', " + disabled));
            }
            db.commit();
        } finally {
            db.setAutoCommit(true);
        }
        Ui2Rows.insertEndpoint(db, id);
        return id;
    }

    private static Set<String> ids(List<DeviceSummaryRecord> rows) {
        return rows.stream().map(DeviceSummaryRecord::deviceId).collect(Collectors.toSet());
    }

    @Test
    void anEnrolledNetscalerIsInNoListASchedulerStartsCollectionFrom() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("generic_netscaler");
                Connection db = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            String firewall = device(db, credential, "check_point", false);
            String netscaler = device(db, credential, "citrix_adc", false);

            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var devices = new JooqDeviceRepository(tx);
            // Inventory, configuration and backup schedules start from listAll; read collection from its targets.
            assertEquals(Set.of(firewall), ids(devices.listAll()));
            assertEquals(Set.of(firewall), ids(devices.listReadCollectionTargets("ssh_exec")));
            assertEquals(Set.of(netscaler), ids(devices.listGeneric()));
        }
    }

    @Test
    void genericDevicesLeaveInventoryAndAreCheckedFromTheirStoredState() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("generic_devices");
                Connection db = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            String firewall = device(db, credential, "check_point", false);
            String nexus = device(db, credential, "cisco_nxos", false);
            String disabled = device(db, credential, "f5_bigip", true);
            String iosXr = device(db, credential, "cisco_iosxr", true);
            String ios = device(db, credential, "cisco_ios", true);

            TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var devices = new JooqDeviceRepository(tx);
            assertEquals(Set.of(firewall), ids(devices.listAll()), "Inventory and every count built on it");
            assertEquals(Set.of(firewall, nexus, disabled, iosXr, ios), ids(devices.listRegistered()));
            assertEquals(Set.of(nexus, disabled, iosXr, ios), ids(devices.listGeneric()));
            assertEquals(Set.of(firewall), ids(devices.listReadCollectionTargets("ssh_exec")));

            var connections = new JooqGenericDeviceConnectionRepository(tx);
            var due = connections.nextDue().orElseThrow();
            assertEquals(nexus, due.deviceId(), "only the enabled generic device is due");
            connections.record(nexus, GenericDeviceConnectionRepository.Result.TIMEOUT, due.pickedAt());
            assertTrue(connections.nextDue().isEmpty(), "not due again within the hour");

            assertTrue(connections.requestCheck(nexus, Ui2Rows.ACTOR, "generic_device_check"));
            assertFalse(connections.requestCheck(nexus, Ui2Rows.ACTOR, "generic_device_check"), "one waiting request");
            assertEquals(Set.of(nexus), connections.pendingRequests());
            assertEquals(1, Ui2Rows.count(db,
                    "select count(*) from audit_log where table_name = 'generic_device_check_request'"));

            var again = connections.nextDue().orElseThrow();
            connections.record(nexus, GenericDeviceConnectionRepository.Result.TIMEOUT, again.pickedAt());
            assertTrue(connections.pendingRequests().isEmpty());
            assertEquals(GenericDeviceConnectionRepository.State.NOT_REACHABLE, connections.connections().get(nexus).state());

            connections.record(nexus, GenericDeviceConnectionRepository.Result.REACHABLE, again.pickedAt().plusSeconds(1));
            assertEquals(GenericDeviceConnectionRepository.State.REACHABLE, connections.connections().get(nexus).state());
            connections.record("dev-deleted", GenericDeviceConnectionRepository.Result.TIMEOUT, again.pickedAt());
            assertFalse(connections.connections().containsKey("dev-deleted"));

            assertEquals(1, Ui2Rows.count(db, "select count(*) from notification_routes "
                    + "where type = 'generic_device_connection' and enabled = true"));
            assertEquals(1, Ui2Rows.count(db, "select count(*) where "
                    + "has_table_privilege('ui2_worker_general', 'generic_device_connection', 'UPDATE') "
                    + "and has_table_privilege('ui2_service', 'generic_device_check_request', 'INSERT') "
                    + "and not has_table_privilege('ui2_service', 'generic_device_connection', 'UPDATE')"));
        }
    }
}

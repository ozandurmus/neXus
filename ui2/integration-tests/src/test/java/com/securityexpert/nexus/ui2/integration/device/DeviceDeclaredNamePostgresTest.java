package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.exception.DataAccessException;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDraft;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;

/**
 * V401 on PostgreSQL: a declared name is written in the device row's own INSERT (as {@code POST /devices/add-batch} does through
 * the add-single path), so the device, its endpoint and its name commit or roll back together; the INSERT's audit row carries the
 * registering action with the name itself tier-2 redacted; the column bounds hold; and the name is never a lookup key. Synthetic
 * names and documentation addresses only.
 */
class DeviceDeclaredNamePostgresTest {

    private static final String ACTOR = "synthetic-security-admin-fingerprint";
    private static final String ACTION = "device_register";
    private static final String NAME = "sw-synthetic-tango-07";

    private static Ui2PostgresFixture fixture;
    private static JooqDeviceRepository devices;
    private static DeviceDeclaredNameRepository names;
    private static String credentialReferenceId;

    @BeforeAll
    static void migrate() throws SQLException {
        fixture = Ui2PostgresFixture.createAndMigrate("device_declared_name");
        TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        devices = new JooqDeviceRepository(tx);
        names = new JooqDeviceDeclaredNameRepository(tx);
        try (Connection app = fixture.appConnection()) {
            credentialReferenceId = Ui2Rows.insertCredentialReference(app);
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static DeviceDraft draft(String deviceId, String endpointId, String address, String name, String source) {
        return new DeviceDraft(deviceId, "gateway", "cisco_nxos", "manual_registration", false, credentialReferenceId,
                endpointId, "ssh_exec", address, Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.ofNullable(name), Optional.ofNullable(source));
    }

    private static String registerWithName(String address, String name) {
        String deviceId = Ui2Rows.opaqueId("dev-declared");
        devices.registerDraft(draft(deviceId, Ui2Rows.opaqueId("ep-declared"), address, name, "tufin"), ACTOR, ACTION);
        return deviceId;
    }

    @Test
    void theNameIsStoredWithTheDeviceAndReadBackByDeviceIdOnly() {
        String deviceId = registerWithName("192.0.2.71", NAME);

        assertEquals(Optional.of(new DeviceDeclaredNameRepository.DeclaredName(deviceId, NAME, "tufin")), names.find(deviceId));
        assertEquals(new DeviceDeclaredNameRepository.DeclaredName(deviceId, NAME, "tufin"), names.findAll().get(deviceId));
        // presentation only: the one-address-one-device lookup finds the device by its address, never by its name
        assertEquals(Optional.of(deviceId), devices.findDeviceIdByEndpointAddress("192.0.2.71"));
        assertEquals(Optional.empty(), devices.findDeviceIdByEndpointAddress(NAME));
    }

    @Test
    void everyWriteIsAuditedUnderTheRegisteringActionWithTheNameRedacted() throws SQLException {
        String deviceId = registerWithName("192.0.2.72", NAME);

        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rows = st.executeQuery("select table_name, operation, action_id, actor_fingerprint, after_state::text "
                        + "from audit_log where row_pk = '" + deviceId + "' order by audit_id")) {
            List<String> seen = new ArrayList<>();
            String insert = null;
            while (rows.next()) {
                seen.add(rows.getString(1) + "/" + rows.getString(2));
                assertEquals(ACTION, rows.getString(3));
                assertEquals(ACTOR, rows.getString(4));
                if ("INSERT".equals(rows.getString(2))) {
                    insert = rows.getString(5);
                }
            }
            assertEquals(List.of("devices/INSERT"), seen, "the name rides in the device's own INSERT: one audit row");
            assertTrue(insert != null && insert.contains("declared_name"), "the insert audits the declared-name columns");
            assertFalse(insert.contains(NAME), "the declared name never reaches the audit log in clear");
            assertFalse(insert.contains("\"tufin\""), "the source is redacted too");
        }
    }

    @Test
    void aRefusedNameLeavesNeitherTheDeviceNorItsEndpointNorAnAuditRow() throws SQLException {
        // The column bounds are the database's own refusal; the device, the endpoint and the name are one write.
        List<String[]> refused = List.of(new String[] {"s".repeat(256), "tufin"}, new String[] {"", "tufin"},
                new String[] {NAME, "s".repeat(65)});
        for (String[] values : refused) {
            String deviceId = Ui2Rows.opaqueId("dev-declared-refused");
            String endpointId = Ui2Rows.opaqueId("ep-declared-refused");
            assertThrows(DataAccessException.class,
                    () -> devices.registerDraft(draft(deviceId, endpointId, "192.0.2.75", values[0], values[1]), ACTOR, ACTION));
            assertEquals(Optional.empty(), names.find(deviceId));
            try (Connection app = fixture.appConnection()) {
                assertEquals(0L, Ui2Rows.count(app, "SELECT count(*) FROM devices WHERE device_id = '" + deviceId + "'"));
                assertEquals(0L, Ui2Rows.count(app, "SELECT count(*) FROM endpoints WHERE endpoint_id = '" + endpointId + "'"));
                assertEquals(0L, Ui2Rows.countAuditRows(app, "devices", deviceId));
            }
        }
    }

    @Test
    void aDeviceRegisteredWithoutANameHasNoneAndIsNotListed() {
        String deviceId = Ui2Rows.opaqueId("dev-unnamed");
        devices.registerDraft(draft(deviceId, Ui2Rows.opaqueId("ep-unnamed"), "192.0.2.76", null, null), ACTOR, ACTION);
        assertEquals(Optional.empty(), names.find(deviceId));
        assertFalse(names.findAll().containsKey(deviceId));
    }
}

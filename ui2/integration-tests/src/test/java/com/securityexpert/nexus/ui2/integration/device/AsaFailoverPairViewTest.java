package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.JooqDeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryHaFact;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;

/**
 * The Cisco ASA failover pair as the cluster view reads it, against a real PostgreSQL server: two enrolled members whose
 * claims agree are one pair; one claim, or a peer that is not enrolled, joins nothing; a member's role is the latest
 * inventory run's, and a run that read no role is UNKNOWN even when an older read left "active" on the row.
 */
class AsaFailoverPairViewTest {

    private static Ui2PostgresFixture fixture;
    private static JooqDeviceRepository devices;
    private static JooqDeviceInventoryRepository inventory;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("asa_failover_pair_view");
        var boundary = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        devices = new JooqDeviceRepository(boundary);
        inventory = new JooqDeviceInventoryRepository(boundary);
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    @Test
    void twoEnrolledMembersWithTheSameClaimAreOnePair() throws SQLException {
        String a = asa("ENROLLED");
        String b = asa("ENROLLED");
        String pair = "asa-failover|" + hex("1");

        claim(a, pair, "a");
        assertTrue(summary(a).clusterMemberRef().isEmpty(), "one side's claim is not a pair");
        assertTrue(summary(a).haPeerUnconfirmed());

        claim(b, pair, "b");
        assertEquals(Optional.of(pair), summary(a).clusterMemberRef());
        assertEquals(List.of(a, b).stream().sorted().toList(),
                devices.findMembersByClusterRef(pair).stream().map(DeviceSummaryRecord::deviceId).sorted().toList());
        assertFalse(summary(a).haPeerUnconfirmed());
        assertFalse(summary(b).haPeerUnconfirmed());
    }

    @Test
    void eachClaimIsDatedOnEveryRecordAndAClaimStoredWithoutATimeStaysUnknown() throws SQLException {
        String id = asa("ENROLLED");
        assertTrue(summary(id).haPairClaim().isEmpty(), "no claim, nothing to date");

        // As a claim stored before the column existed: the claim is there, its time is not.
        claim(id, "asa-failover|" + hex("3"), "e");
        setRecordedAt(id, "NULL");
        assertEquals(Optional.empty(), summary(id).haPairClaim().orElseThrow().recordedAt());

        claim(id, "asa-failover|" + hex("3"), "e");
        Instant first = summary(id).haPairClaim().orElseThrow().recordedAt().orElseThrow();
        claim(id, "asa-failover|" + hex("3"), "e");
        assertTrue(summary(id).haPairClaim().orElseThrow().recordedAt().orElseThrow().isAfter(first),
                "an unchanged claim read again is dated again");
        assertTrue(summary(id).haPeerUnconfirmed(), "the time corroborates nothing");
    }

    @Test
    void aPeerThatIsNotEnrolledNeverCompletesThePair() throws SQLException {
        String enrolled = asa("ENROLLED");
        String draft = asa("DRAFT");
        String pair = "asa-failover|" + hex("2");

        claim(draft, pair, "c");
        claim(enrolled, pair, "d");

        assertTrue(summary(enrolled).clusterMemberRef().isEmpty());
        assertTrue(summary(enrolled).haPeerUnconfirmed());
        assertTrue(devices.findMembersByClusterRef(pair).isEmpty());
    }

    @Test
    void theRoleIsTheLatestInventoryRunsAndAnUnreadRoleIsUnknown() throws SQLException {
        String id = asa("ENROLLED");
        devices.refreshObservedFacts(id, Optional.empty(), Optional.empty(), Optional.empty(), Optional.of("active"),
                Ui2Rows.ACTOR, "inventory_refresh");
        assertEquals(Optional.of("active"), summary(id).observedHaRole(), "before any inventory run: the first contact's");

        run(id, Instant.parse("2026-12-01T00:00:00Z"), Optional.of("standby"));
        assertEquals(Optional.of("standby"), summary(id).observedHaRole());

        run(id, Instant.parse("2026-12-02T00:00:00Z"), Optional.empty());
        assertEquals(Optional.empty(), summary(id).observedHaRole(), "neither the row's nor an older run's role");
    }

    private static void setRecordedAt(String deviceId, String value) throws SQLException {
        try (Connection app = fixture.appConnection()) {
            app.setAutoCommit(false);
            Ui2Rows.setAuditContext(app, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement st = app.createStatement()) {
                st.execute("UPDATE devices SET ha_pair_claim_recorded_at = " + value + " WHERE device_id = '" + deviceId + "'");
            }
            app.commit();
        }
    }

    private static String hex(String digit) {
        return digit.repeat(16);
    }

    private static DeviceSummaryRecord summary(String deviceId) {
        return devices.findSummary(deviceId).orElseThrow();
    }

    private static void claim(String deviceId, String pair, String unit) {
        devices.recordHaPairClaim(deviceId, pair + "|" + hex(unit), Ui2Rows.ACTOR, "asa_failover_claim");
    }

    private static String asa(String enrollmentState) throws SQLException {
        try (Connection app = fixture.appConnection()) {
            String deviceId = Ui2Rows.insertDevice(app, Ui2Rows.insertCredentialReference(app), enrollmentState);
            app.setAutoCommit(false);
            Ui2Rows.setAuditContext(app, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement st = app.createStatement()) {
                st.execute("UPDATE devices SET vendor_hint = 'cisco_asa' WHERE device_id = '" + deviceId + "'");
            }
            app.commit();
            return deviceId;
        }
    }

    private static void run(String deviceId, Instant at, Optional<String> role) throws SQLException {
        String jobId;
        try (Connection app = fixture.appConnection()) {
            jobId = Ui2Rows.insertJob(app, deviceId);
        }
        List<InventoryHaFact> facts = role.map(r -> List.of(new InventoryHaFact(UUID.randomUUID().toString(),
                InventoryContext.PHYSICAL, r, Optional.empty(), InventoryHaFact.SOURCE_ASA_SHOW_FAILOVER)))
                .orElse(List.of());
        inventory.recordRun(new InventoryRun(UUID.randomUUID().toString(), deviceId, jobId, at, 1,
                List.of(new InventoryContext(InventoryContext.PHYSICAL, List.of(), List.of())), facts),
                Ui2Rows.ACTOR, "inventory_completed");
    }
}

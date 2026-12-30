package com.securityexpert.nexus.ui2.integration.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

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
import com.securityexpert.nexus.ui2.persistence.device.inventory.ClusterMemberRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.JooqDeviceInventoryRepository;

/**
 * The members' runs behind a cluster object's address bound, over real rows: the latest run of each enrolled Check Point
 * device that reports a cluster virtual IPv4 address, its contexts apart. Synthetic rows only.
 */
class ClusterMemberRunsPostgresTest {

    private static String device(Connection db, String credential, String vendor, String state) throws SQLException {
        String id = Ui2Rows.opaqueId("dev");
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            try (Statement statement = db.createStatement()) {
                statement.execute(Ui2Rows.insertDeviceSql(id, credential, state)
                        .replace("'harness-vendor'", "'" + vendor + "'"));
            }
            db.commit();
        } finally {
            db.setAutoCommit(true);
        }
        return id;
    }

    private static InventoryAddress address(String value, String family, String role) {
        return new InventoryAddress(Ui2Rows.opaqueId("addr"), value, family, role);
    }

    private static InventoryContext context(String name, InventoryAddress... addresses) {
        return new InventoryContext(name, List.of(new InventoryInterface(Ui2Rows.opaqueId("if"), "eth0", Optional.empty(),
                InventoryInterface.KIND_PHYSICAL, InventoryInterface.STATE_UP, List.of(addresses))), List.of());
    }

    private static void record(JooqDeviceInventoryRepository inventory, Connection db, String device, Instant at,
            List<String> notCollected, InventoryContext... contexts) throws SQLException {
        inventory.recordRun(new InventoryRun(Ui2Rows.opaqueId("run"), device, Ui2Rows.insertJob(db, device), at,
                contexts.length, List.of(contexts), List.of(), Optional.empty(), List.of(), null, notCollected),
                "system:worker", "inventory_collect");
    }

    @Test
    void onlyTheLatestRunsOfEnrolledCheckPointMembersAreRead() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("cluster_member_runs");
                Connection db = fixture.appConnection()) {
            String credential = Ui2Rows.insertCredentialReference(db);
            var inventory = new JooqDeviceInventoryRepository(
                    new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            Instant at = Instant.now().minus(1, ChronoUnit.HOURS).truncatedTo(ChronoUnit.SECONDS);
            var virtual = address("192.0.2.1/24", InventoryAddress.FAMILY_IPV4, InventoryAddress.ROLE_CLUSTER_VIRTUAL);

            String member = device(db, credential, "check_point", "ENROLLED");
            // A virtual system without interfaces is a result of reads that were sent: no read is left out.
            record(inventory, db, member, at, List.of(InventoryRun.CP_VS_WITHOUT_INTERFACES_PREFIX + "cluster_state"),
                    context("physical", address("192.0.2.2", "ipv4", "member"), virtual,
                            address("2001:db8::2", "ipv6", "member")),
                    context("2", address("203.0.113.2", "ipv4", "member")));
            // No virtual address, not Check Point, not enrolled, and one whose latest run no longer reports it.
            String standalone = device(db, credential, "check_point", "ENROLLED");
            record(inventory, db, standalone, at, List.of(), context("physical", address("192.0.2.9", "ipv4", "member")));
            String other = device(db, credential, "fortinet", "ENROLLED");
            record(inventory, db, other, at, List.of(), context("physical",
                    address("192.0.2.1", "ipv4", "cluster_virtual")));
            String draft = device(db, credential, "check_point", "DRAFT");
            record(inventory, db, draft, at, List.of(), context("physical",
                    address("192.0.2.1", "ipv4", "cluster_virtual")));
            String left = device(db, credential, "check_point", "ENROLLED");
            record(inventory, db, left, at.minus(1, ChronoUnit.DAYS), List.of(), context("physical",
                    address("192.0.2.1", "ipv4", "cluster_virtual")));
            record(inventory, db, left, at, List.of(), context("physical", address("192.0.2.8", "ipv4", "member")));

            List<ClusterMemberRun> runs = inventory.findClusterMemberRuns();

            assertEquals(List.of(member), runs.stream().map(ClusterMemberRun::deviceId).toList());
            ClusterMemberRun run = runs.get(0);
            assertEquals(at, run.collectedAt());
            assertFalse(run.readsNotCollected());
            assertEquals(List.of(
                    new ClusterMemberRun.Context("2", List.of(), List.of("203.0.113.2")),
                    new ClusterMemberRun.Context("physical", List.of("192.0.2.1/24"),
                            List.of("192.0.2.1/24", "192.0.2.2"))), run.contexts());
        }
    }
}

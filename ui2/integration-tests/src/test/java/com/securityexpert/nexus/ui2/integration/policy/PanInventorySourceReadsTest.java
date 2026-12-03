package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.Scope;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.*;
import java.util.*;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.*;

/**
 * The two reads Palo Alto Insights I11 uses to learn a source's scope tree and its device-group snapshots
 * (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 4.1, PANINV-14/15), on real PostgreSQL: the tree with its parent links and the
 * evidence age of every scope, and the stored Palo Alto snapshot rows of one source only. Synthetic names only.
 */
class PanInventorySourceReadsTest {
    private static final String SOURCE = "manager-1", OTHER = "manager-2";
    private static final Scope SHARED = new Scope(PanScopeInventory.sharedRef(SOURCE), "SHARED", null, 0, "Shared");
    private static final Scope ALPHA = new Scope("group-ref-alpha", "DEVICE_GROUP", SHARED.ref(), 1, "DG-ALPHA");
    private static final Scope CHILD = new Scope("group-ref-alpha-child", "DEVICE_GROUP", ALPHA.ref(), 2, "DG-ALPHA-CHILD");
    private static final String T1 = "2026-11-30T10:00:00Z", T2 = "2026-11-30T11:00:00Z";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PanPolicyInventoryRepository inventory;
    private static PolicySnapshotRepository snapshots;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.create("pan_inventory_source_reads");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        inventory = new PanPolicyInventoryRepository(tx);
        snapshots = new PolicySnapshotRepository(tx);
    }
    @AfterAll static void close() { if (fixture != null) fixture.close(); }
    @BeforeEach void empty() {
        sql("delete from pan_policy_snapshot_scope");
        sql("delete from policy_snapshot");
        sql("delete from pan_policy_object_inventory");
        sql("delete from pan_policy_json_chunk");
    }
    private static void sql(String statement, Object... bindings) {
        new com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(statement, bindings));
    }
    private static PanScopeItem address(String scope, String name) {
        return new PanScopeItem(PolicySnapshot.ref(SOURCE, scope, "address", name), name, "address", "address", List.of(), List.of("ip-netmask: 192.0.2.1/32"), "RESOLVED", null);
    }

    @Test void theScopeTreeOfOneSourceCarriesParentsDepthAndEvidenceAge() {
        inventory.publish(SOURCE, SHARED, T1, T1, List.of(address("shared", "FW-TANGO-04")));
        inventory.publish(SOURCE, ALPHA, T1, T1, List.of(address("alpha", "FW-TANGO-05")));
        inventory.publish(SOURCE, CHILD, T1, T1, List.of());
        inventory.markFailed(SOURCE, CHILD.ref(), T2, "SIZE_LIMIT");
        inventory.publish(OTHER, new Scope(PanScopeInventory.sharedRef(OTHER), "SHARED", null, 0, "Shared"), T1, T1, List.of(address("shared", "FW-TANGO-06")));
        var tree = inventory.sourceScopes(SOURCE);
        assertEquals(List.of(SHARED.ref(), ALPHA.ref(), CHILD.ref()), tree.stream().map(PanPolicyInventoryRepository.ScopeNode::scopeRef).toList(), "only this source, Shared first");
        assertEquals(Arrays.asList(null, SHARED.ref(), ALPHA.ref()), tree.stream().map(PanPolicyInventoryRepository.ScopeNode::parentRef).toList());
        assertEquals(List.of("SHARED", "DEVICE_GROUP", "DEVICE_GROUP"), tree.stream().map(PanPolicyInventoryRepository.ScopeNode::scopeKind).toList());
        var child = tree.get(2);
        assertEquals("COLLECTION_FAILED", child.attemptStatus());
        assertEquals(java.time.Instant.parse(T1), child.collectedAt().toInstant(), "a failed read keeps the age of the retained evidence");
        assertEquals(java.time.Instant.parse(T2), child.attemptedAt().toInstant());
        assertEquals(PanScopeInventory.hash(List.of()), child.contentHash());
        assertTrue(inventory.sourceScopes("unknown-source").isEmpty());
        // The generation and hash name items that read back.
        assertEquals(List.of(address("shared", "FW-TANGO-04")), inventory.read(new PanScopeLink(0, tree.get(0).scopeRef(), tree.get(0).generation(), tree.get(0).contentHash())));
    }

    @Test void onlyTheStoredPaloAltoSnapshotsOfOneSourceAreListedWithTheirVersion() {
        save("pan-alpha", SOURCE, "PAN", ALPHA.ref(), T1);
        save("pan-bravo", SOURCE, "PAN", "group-ref-bravo", T1);
        save("cp-one", SOURCE, "CP", "domain-1", T1);
        save("pan-other", OTHER, "PAN", ALPHA.ref(), T1);
        var rows = snapshots.panSnapshots(SOURCE);
        assertEquals(List.of("pan-alpha", "pan-bravo"), rows.stream().map(PolicySnapshotRepository.SourceSnapshot::policyId).toList());
        assertEquals(List.of(ALPHA.ref(), "group-ref-bravo"), rows.stream().map(PolicySnapshotRepository.SourceSnapshot::containerId).toList());
        assertEquals(java.time.Instant.parse(T1), java.time.Instant.parse(rows.get(0).collectedAt()));
        String before = rows.get(0).version();
        save("pan-alpha", SOURCE, "PAN", ALPHA.ref(), T2);
        assertNotEquals(before, snapshots.panSnapshots(SOURCE).get(0).version(), "a newer snapshot changes the version a cache keys on");
        assertTrue(snapshots.panSnapshots("unknown-source").isEmpty());
    }

    private static void save(String id, String source, String vendor, String container, String collectedAt) {
        String metadata = "{\"id\":\"" + id + "\",\"sourceId\":\"" + source + "\",\"vendor\":\"" + vendor + "\",\"containerId\":\"" + container
            + "\",\"collectedAt\":\"" + collectedAt + "\"}";
        snapshots.save(new PolicySnapshotRepository.Stored(id, collectedAt, metadata, "{\"sections\":[],\"objects\":{},\"failures\":[]}", List.of()),
            "synthetic-actor", "policy_collect_publish");
    }
}

package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.Scope;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.*;
import java.util.*;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.*;

/**
 * Storage of the Palo Alto policy object inventory on real PostgreSQL (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.3 to 3.4;
 * PANINV-5, PANINV-7, PANINV-8): generation reuse, retained evidence, snapshot links written with the snapshot, and the
 * rule history of a pruned snapshot equal to the full one.
 */
class PanPolicyObjectInventoryStorageTest {
    private static final String SOURCE = "manager-1";
    private static final Scope SHARED = new Scope(PanScopeInventory.sharedRef(SOURCE), "SHARED", null, 0, "Shared");
    private static final Scope GROUP = new Scope("group-ref-alpha", "DEVICE_GROUP", SHARED.ref(), 1, "DG-ALPHA");
    private static final String T1 = "2026-11-30T10:00:00Z", T2 = "2026-11-30T11:00:00Z", T3 = "2026-11-30T12:00:00Z";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PanPolicyInventoryRepository inventory;
    private static PolicySnapshotRepository snapshots;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.create("pan_inventory_storage");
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

    private static PanScopeItem address(String scope, String name, String value) {
        return new PanScopeItem(ref(scope, name), name, "address", "address", List.of(), List.of("ip-netmask: " + value), "RESOLVED", null);
    }
    private static String ref(String scope, String name) { return PolicySnapshot.ref(SOURCE, scope, "address", name); }
    private static List<PanScopeItem> sharedItems(String value) {
        return List.of(address("shared", "OBJ-A", value), address("shared", "OBJ-B", "192.0.2.2/32"));
    }
    private static int generations() {
        return tx.inTransaction(db -> db.fetchOne("select count(distinct generation) from pan_policy_json_chunk").get(0, Integer.class));
    }
    private static void sql(String statement, Object... bindings) {
        new com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(statement, bindings));
    }
    private static Map<String, Object> manifest(String scopeRef) {
        return tx.inTransaction(db -> db.fetchOne("select chunk_generation, collected_at::text as collected_at, attempted_at::text as attempted_at, "
            + "attempt_status, attempt_reason, object_count from pan_policy_object_inventory where source_id = {0} and scope_ref = {1}", SOURCE, scopeRef).intoMap());
    }
    private static PolicySnapshotRepository.Stored stored(String id, String collectedAt, List<PanScopeLink> links) {
        return new PolicySnapshotRepository.Stored(id, collectedAt, "{}", "{\"sections\":[],\"objects\":{},\"failures\":[]}", links);
    }

    // PANINV-5 ------------------------------------------------------------------------------------------------------

    @Test void anEqualHashWritesNoGenerationAndAChangeWritesOne() {
        var first = inventory.publish(SOURCE, SHARED, T1, T1, sharedItems("192.0.2.1/32"));
        assertEquals(1, generations());
        assertEquals(0, first.depth());
        assertEquals(PanScopeInventory.hash(sharedItems("192.0.2.1/32")), first.contentHash());
        // The same content in another order, a later run: the generation stays, the times and the status move.
        var reordered = new ArrayList<>(sharedItems("192.0.2.1/32"));
        Collections.reverse(reordered);
        var second = inventory.publish(SOURCE, SHARED, T2, T2, reordered);
        assertEquals(first.generation(), second.generation());
        assertEquals(1, generations());
        assertEquals(Instant(T2), Instant((String) manifest(SHARED.ref()).get("collected_at")));
        assertEquals(Instant(T2), Instant((String) manifest(SHARED.ref()).get("attempted_at")));
        // A changed definition writes one new generation and publishes it.
        var third = inventory.publish(SOURCE, SHARED, T3, T3, sharedItems("192.0.2.9/32"));
        assertNotEquals(first.generation(), third.generation());
        assertEquals(2, generations());
        assertEquals(third.generation(), manifest(SHARED.ref()).get("chunk_generation"));
        assertEquals(2, manifest(SHARED.ref()).get("object_count"));
        // The superseded generation is immutable and still reads back with its hash check.
        assertEquals(PanScopeInventory.canonical(sharedItems("192.0.2.1/32")), inventory.read(first));
        assertEquals(PanScopeInventory.canonical(sharedItems("192.0.2.9/32")), inventory.read(third));
    }

    @Test void aMissingChunkOfAReusedGenerationIsWrittenAgainInsteadOfLinkedDangling() {
        var first = inventory.publish(SOURCE, SHARED, T1, T1, sharedItems("192.0.2.1/32"));
        sql("delete from pan_policy_json_chunk where generation = {0}", first.generation());
        var second = inventory.publish(SOURCE, SHARED, T2, T2, sharedItems("192.0.2.1/32"));
        assertNotEquals(first.generation(), second.generation());
        assertEquals(PanScopeInventory.canonical(sharedItems("192.0.2.1/32")), inventory.read(second));
        assertThrows(IllegalStateException.class, () -> inventory.read(first), "an unreadable generation is never an empty list");
    }

    @Test void aFailedScopeReadUpdatesOnlyTheAttemptAndKeepsTheEvidenceAge() {
        var link = inventory.publish(SOURCE, GROUP, T1, T1, List.of(address("alpha", "OBJ-A", "198.51.100.1/32")));
        assertTrue(inventory.markFailed(SOURCE, GROUP.ref(), T2, "SIZE_LIMIT"));
        var row = manifest(GROUP.ref());
        assertEquals(link.generation(), row.get("chunk_generation"));
        assertEquals(Instant(T1), Instant((String) row.get("collected_at")));
        assertEquals(Instant(T2), Instant((String) row.get("attempted_at")));
        assertEquals("COLLECTION_FAILED", row.get("attempt_status"));
        assertEquals("SIZE_LIMIT", row.get("attempt_reason"));
        assertFalse(inventory.markFailed(SOURCE, "never-stored", T2, "SIZE_LIMIT"), "a scope that was never stored has nothing to update");
        // The next good read resolves the status again.
        inventory.publish(SOURCE, GROUP, T3, T3, List.of(address("alpha", "OBJ-A", "198.51.100.1/32")));
        assertEquals("RESOLVED", manifest(GROUP.ref()).get("attempt_status"));
        assertNull(manifest(GROUP.ref()).get("attempt_reason"));
        assertEquals(List.of(), inventory.states(SOURCE, List.of("never-stored")));
        assertEquals("DG-ALPHA", inventory.states(SOURCE, List.of(GROUP.ref())).get(0).scopeName());
    }

    @Test void aSnapshotThatDidNotRefreshKeepsItsLinksAndStaysReconstructable() {
        var sharedOld = inventory.publish(SOURCE, SHARED, T1, T1, sharedItems("192.0.2.1/32"));
        var groupOld = inventory.publish(SOURCE, GROUP, T1, T1, List.of(address("alpha", "OBJ-A", "198.51.100.1/32")));
        assertTrue(snapshots.save(stored("policy-alpha", T1, List.of(sharedOld, groupOld)), "synthetic-actor", "policy_collect_publish"));
        // A later run changes Shared; this snapshot is not refreshed (its group failed, say).
        var sharedNew = inventory.publish(SOURCE, SHARED, T2, T2, sharedItems("192.0.2.9/32"));
        assertNotEquals(sharedOld.generation(), sharedNew.generation());
        assertEquals(List.of(sharedOld, groupOld), inventory.links("policy-alpha"));
        assertEquals(PanScopeInventory.canonical(sharedItems("192.0.2.1/32")), inventory.read(inventory.links("policy-alpha").get(0)));
        // The refreshed snapshot replaces its links with the new generations.
        assertTrue(snapshots.save(stored("policy-alpha", T2, List.of(sharedNew, groupOld)), "synthetic-actor", "policy_collect_publish"));
        assertEquals(List.of(sharedNew, groupOld), inventory.links("policy-alpha"));
    }

    @Test void everyItemShapeTheMapperProducesRoundTripsThroughTheStoreWithItsHash() throws Exception {
        String xml = "<config><shared><address><entry name='OBJ-A'><ip-netmask>192.0.2.1/32</ip-netmask></entry>"
            + "<entry name='OBJ-DYN'><dynamic><filter>'t'</filter></dynamic></entry></address>"
            + "<address-group><entry name='GRP-A'><static><member>OBJ-A</member><member>OBJ-NOWHERE</member></static></entry></address-group>"
            + "<external-list><entry name='EDL-A'><type><ip><url>https://edl.example.invalid/l.txt</url><recurring><daily><at>03</at></daily></recurring></ip></type></entry></external-list>"
            + "<schedule><entry name='SCH-ONE'><schedule-type><recurring><daily><member>08:00-17:00</member></daily><weekly><monday><member>09:00-10:00</member></monday></weekly></recurring></schedule-type></entry>"
            + "<entry name='SCH-ONCE'><schedule-type><non-recurring><member>2026/11/01@08:00-2026/11/02@08:00</member></non-recurring></schedule-type></entry></schedule>"
            + "</shared></config>";
        var items = new PanoramaPolicyMapper().scopeItems(SOURCE, SHARED.ref(), PolicyXml.selectRelative(PolicyXml.parse(xml).getDocumentElement(), "shared").get(0));
        assertTrue(items.stream().anyMatch(i -> i.schedule() != null && i.schedule().kind().equals("recurring")));
        var link = inventory.publish(SOURCE, SHARED, T1, T1, items);
        assertEquals(items, inventory.read(link));
        assertEquals(PanScopeInventory.hash(items), PanScopeInventory.hash(inventory.read(link)));
    }

    // PANINV-7 ------------------------------------------------------------------------------------------------------

    @Test void aNotNewerSnapshotWritesNoLinkAndTheLinksOfTheWrittenOneStay() {
        var shared = inventory.publish(SOURCE, SHARED, T2, T2, sharedItems("192.0.2.1/32"));
        var other = inventory.publish(SOURCE, GROUP, T2, T2, List.of(address("alpha", "OBJ-A", "198.51.100.1/32")));
        assertTrue(snapshots.save(stored("policy-alpha", T2, List.of(shared)), "synthetic-actor", "policy_collect_publish"));
        assertFalse(snapshots.save(stored("policy-alpha", T1, List.of(shared, other)), "synthetic-actor", "policy_collect_publish"), "older run");
        assertFalse(snapshots.save(stored("policy-alpha", T2, List.of(shared, other)), "synthetic-actor", "policy_collect_publish"), "same run");
        assertEquals(List.of(shared), inventory.links("policy-alpha"));
    }

    @Test void theSnapshotAndItsLinksAreOneTransaction() {
        var shared = inventory.publish(SOURCE, SHARED, T1, T1, sharedItems("192.0.2.1/32"));
        assertTrue(snapshots.save(stored("policy-alpha", T1, List.of(shared)), "synthetic-actor", "policy_collect_publish"));
        // The second link repeats the scope of the first: the unique key refuses it, so the newer snapshot row is not written either.
        var duplicate = new PanScopeLink(1, shared.scopeRef(), shared.generation(), shared.contentHash());
        assertThrows(PolicyDatabaseFailure.class, () ->
            snapshots.save(stored("policy-alpha", T2, List.of(shared, duplicate)), "synthetic-actor", "policy_collect_publish"));
        assertEquals(Instant(T1), Instant(tx.inTransaction(db -> db.fetchOne("select collected_at::text from policy_snapshot where policy_id = 'policy-alpha'").get(0, String.class))));
        assertEquals(List.of(shared), inventory.links("policy-alpha"));
    }

    @Test void aSnapshotWrittenWithItsFullObjectMapDropsTheStaleLinks() {
        var shared = inventory.publish(SOURCE, SHARED, T1, T1, sharedItems("192.0.2.1/32"));
        assertTrue(snapshots.save(stored("policy-alpha", T1, List.of(shared)), "synthetic-actor", "policy_collect_publish"));
        assertTrue(snapshots.save(stored("policy-alpha", T2, List.of()), "synthetic-actor", "policy_collect_publish"));
        assertEquals(List.of(), inventory.links("policy-alpha"));
    }

    @Test void generationsPresentChecksEveryNamedGeneration() {
        var shared = inventory.publish(SOURCE, SHARED, T1, T1, sharedItems("192.0.2.1/32"));
        assertTrue(inventory.generationsPresent(List.of(shared.generation())));
        assertTrue(inventory.generationsPresent(List.of()));
        assertFalse(inventory.generationsPresent(List.of(shared.generation(), "gone")));
    }

    // PANINV-8 ------------------------------------------------------------------------------------------------------

    private static final String MAPPER_XML = "<config><shared><address><entry name='OBJ-SHARED'><ip-netmask>192.0.2.10/32</ip-netmask></entry>"
        + "<entry name='OBJ-UNUSED'><ip-netmask>192.0.2.11/32</ip-netmask></entry></address>"
        + "<service><entry name='SVC-UNUSED'><protocol><tcp><port>8443</port></tcp></protocol></entry></service></shared>"
        + "<devices><entry name='localhost.localdomain'><device-group><entry name='DG-ALPHA'>"
        + "<address><entry name='OBJ-OWN'><ip-netmask>198.51.100.5/32</ip-netmask></entry></address>"
        + "<pre-rulebase><security><rules>"
        + "<entry name='RULE-1' uuid='uuid-1'><from><member>ZONE-IN</member></from><to><member>ZONE-OUT</member></to>"
        + "<source><member>OBJ-SHARED</member></source><destination><member>OBJ-OWN</member></destination>"
        + "<service><member>any</member></service><application><member>any</member></application><action>allow</action></entry>"
        + "</rules></security></pre-rulebase></entry></device-group></entry></devices></config>";

    @Test void thePolicyRuleHistoryOfAPrunedSnapshotEqualsTheFullOne() throws Exception {
        var meta = new PolicySnapshot.Metadata(PolicySnapshot.ref("alpha-policy"), SOURCE, "Synthetic manager", "PAN", "group-ref-alpha", "DG-ALPHA", "DG-ALPHA",
            "2026-11-30T10:00:00Z", "", List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN")));
        var full = new PanoramaPolicyMapper().mapUnverifiedPrecedence(meta, PolicyXml.parse(MAPPER_XML).getDocumentElement(), "DG-ALPHA", Map.of("DG-ALPHA", ""));
        var pruned = PanoramaPolicyMapper.pruneToRuleClosure(full);
        assertTrue(pruned.objects().size() < full.objects().size(), "the fixture has unreferenced visible objects");
        var json = new ObjectMapper();
        String metadata = json.writeValueAsString(meta);
        // The same JSON under two policy ids: the history trigger reads only the document.
        for (int pass = 0; pass < 2; pass++) {
            String collectedAt = pass == 0 ? T1 : T2;
            assertTrue(snapshots.save(new PolicySnapshotRepository.Stored("history-full", collectedAt, metadata, json.writeValueAsString(full)),
                "synthetic-actor", "policy_collect_publish"));
            assertTrue(snapshots.save(new PolicySnapshotRepository.Stored("history-pruned", collectedAt, metadata, json.writeValueAsString(pruned)),
                "synthetic-actor", "policy_collect_publish"));
        }
        assertEquals(history("history-full"), history("history-pruned"));
        assertFalse(history("history-full").isEmpty());
    }

    private static List<String> history(String policyId) {
        return tx.inTransaction(db -> db.fetch("select rule_key || '|' || rule_id || '|' || identity_fallback || '|' || change_type || '|' || "
            + "coalesce(changed_on, '') || '|' || coalesce(changed_by, '') || '|' || changes::text as row from policy_rule_history "
            + "where policy_id = {0} order by collected_at, rule_key, change_type", policyId).getValues("row", String.class));
    }
    private static java.time.Instant Instant(String text) {
        try { return java.time.Instant.parse(text); }
        catch (RuntimeException notIso) { return java.time.OffsetDateTime.parse(text.replace(' ', 'T').replaceFirst("([+-][0-9]{2})$", "$1:00")).toInstant(); }
    }
}

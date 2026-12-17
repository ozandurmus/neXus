package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.CollectionFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyPrivacy;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * End-to-end PostgreSQL 16 verification of Policy Insights Part R lane R-1 {@code I8} queue metadata over real
 * {@code policy_rule_history} (V120/V150 capture trigger) and {@code policy_change_actor_link} (V208). Synthetic data
 * only.
 */
class PolicyDisabledRuleFactsPostgresTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Instant SNAP_T0 = Instant.parse("2026-06-01T10:00:00Z");
    private static final Instant SNAP_T1 = Instant.parse("2026-09-01T10:00:00Z");
    private static final Instant SNAP_T2 = Instant.parse("2026-10-15T10:00:00Z");
    private static final Instant SNAP_T3 = Instant.parse("2026-12-01T10:00:00Z");

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicySnapshotRepository snapshots;
    private static PolicyChangeActorRepository actors;
    private static PolicyQueryService query;
    private static TopologyNamePseudonymizer names;
    private static SubnetPreservingIpMasker ips;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_r1_disabled_facts");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        snapshots = new PolicySnapshotRepository(tx);
        actors = new PolicyChangeActorRepository(tx);
        names = new TopologyNamePseudonymizer(new byte[32]);
        ips = new SubnetPreservingIpMasker(new byte[32]);
        query = new PolicyQueryService(tx, JSON, names, null, ips, Clock.fixed(SNAP_T3, ZoneOffset.UTC));
    }

    @AfterAll
    static void close() {
        if (fixture != null) fixture.close();
    }

    private static Cell cell(String id) {
        return new Cell(List.of(id), false);
    }

    private static Map<String, PolicyObject> objects() {
        return Map.of(
                "any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"),
                "h1", new PolicyObject("h1", "OBJ-HOST-01", "address", List.of(), List.of("ip-netmask: 192.0.2.10/32"), "RESOLVED"),
                "svc", new PolicyObject("svc", "OBJ-SVC-443", "service", List.of(), List.of("protocol/tcp/port: 443"), "RESOLVED"));
    }

    private static Rule panRule(String id, String uuid, int number, String name, boolean enabled, String comment) {
        Map<String, List<String>> extras = Map.of("from", List.of("ZONE-A"), "to", List.of("ZONE-B"));
        return new Rule(id, uuid, number, name, enabled, cell("h1"), cell("any"), cell("svc"), cell("any"),
                "allow", "start=no, end=yes", comment, extras);
    }

    private static void save(PolicySnapshot snapshot) throws Exception {
        String metaJson = JSON.writeValueAsString(snapshot.metadata());
        String snapJson = JSON.writeValueAsString(snapshot);
        assertTrue(snapshots.save(
                new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(), metaJson, snapJson),
                "synthetic:r1-test", "policy_collect"));
    }

    private static long latestRevision(String policyId, String ruleId) {
        return tx.inTransaction(db -> db.fetchOne(
                "select revision_id from policy_rule_history where policy_id = {0} and rule_id = {1} "
                        + "order by collected_at desc, revision_id desc limit 1",
                policyId, ruleId).get("revision_id", Long.class));
    }

    @Test
    void historyTriggerAndActorLinksDriveFirstCollectionObservedTransitionsNameFallbackAndAmbiguity() throws Exception {
        String policyId = "pol-pan-r1-01";
        String uFirst = "00000000-0000-4000-8000-000000000101";
        String uObserved = "00000000-0000-4000-8000-000000000102";
        String uFlapped = "00000000-0000-4000-8000-000000000103";
        String uUncaptured = "00000000-0000-4000-8000-000000000104";
        String uDup = "00000000-0000-4000-8000-000000000105";

        // T0 (2026-06-01): initial baseline capture.
        // - r-first: already disabled at first collection
        // - r-obs: enabled at first collection
        // - r-flap: disabled at first collection (will be enabled at T1 and disabled again at T2)
        // - r-name: name-fallback rule (empty uuid) enabled at first collection
        // - r-uncap: enabled at first collection (will be disabled only in T3, which has an advisory hits failure!)
        PolicySnapshot s0 = new PolicySnapshot(
                new Metadata(policyId, "src-pan-1", "MGR-PAN-01", "PAN", "dg-1", "DG-ALPHA-01", "POL-PAN-01", SNAP_T0.toString(), null, List.of()),
                List.of(new Section("sec-pre", "Pre rules", "DG-ALPHA-01", null, List.of(
                        panRule("r-first", uFirst, 1, "RULE-FIRST-OFF", false, "born disabled"),
                        panRule("r-obs", uObserved, 2, "RULE-OBS-OFF", true, "initially active"),
                        panRule("r-flap", uFlapped, 3, "RULE-FLAP-OFF", false, "initially off"),
                        panRule("r-name", "", 4, "RULE-NAME-FALLBACK", true, "no uuid"),
                        panRule("r-uncap", uUncaptured, 5, "RULE-UNCAPTURED", true, "active")))),
                objects());
        save(s0);

        // T1 (2026-09-01, 91 days before T3):
        // - r-obs transitions enabled true -> false (linked V208 MATCHED to adm.alice)
        // - r-flap transitions enabled false -> true
        // - r-name transitions enabled true -> false (linked V208 AMBIGUOUS)
        PolicySnapshot s1 = new PolicySnapshot(
                new Metadata(policyId, "src-pan-1", "MGR-PAN-01", "PAN", "dg-1", "DG-ALPHA-01", "POL-PAN-01", SNAP_T1.toString(), null, List.of()),
                List.of(new Section("sec-pre", "Pre rules", "DG-ALPHA-01", null, List.of(
                        panRule("r-first", uFirst, 1, "RULE-FIRST-OFF", false, "born disabled"),
                        panRule("r-obs", uObserved, 2, "RULE-OBS-OFF", false, "disabled at T1"),
                        panRule("r-flap", uFlapped, 3, "RULE-FLAP-OFF", true, "re-enabled at T1"),
                        panRule("r-name", "", 4, "RULE-NAME-FALLBACK", false, "disabled by name key"),
                        panRule("r-uncap", uUncaptured, 5, "RULE-UNCAPTURED", true, "still active")))),
                objects());
        save(s1);
        actors.saveLinks("job-actor-1", List.of(
                new PolicyChangeActorRepository.Link(latestRevision(policyId, "r-obs"), "MATCHED", null, List.of("adm.alice")),
                new PolicyChangeActorRepository.Link(latestRevision(policyId, "r-name"), "AMBIGUOUS", null, List.of("adm.bob", "adm.carol"))));

        // T2 (2026-10-15, 47 days before T3):
        // - r-obs has ONLY its comment edited while staying disabled (observedDisabledSince MUST remain T1 = 91d, actor becomes latest MATCHED adm.dave!)
        // - r-flap transitions enabled true -> false again (observedDisabledSince MUST be T2 = 47d, V208 UNKNOWN / NO_COMMIT_SEEN)
        PolicySnapshot s2 = new PolicySnapshot(
                new Metadata(policyId, "src-pan-1", "MGR-PAN-01", "PAN", "dg-1", "DG-ALPHA-01", "POL-PAN-01", SNAP_T2.toString(), null, List.of()),
                List.of(new Section("sec-pre", "Pre rules", "DG-ALPHA-01", null, List.of(
                        panRule("r-first", uFirst, 1, "RULE-FIRST-OFF", false, "born disabled"),
                        panRule("r-obs", uObserved, 2, "RULE-OBS-OFF", false, "comment edited at T2 while still disabled"),
                        panRule("r-flap", uFlapped, 3, "RULE-FLAP-OFF", false, "disabled again at T2"),
                        panRule("r-name", "", 4, "RULE-NAME-FALLBACK", false, "disabled by name key"),
                        panRule("r-uncap", uUncaptured, 5, "RULE-UNCAPTURED", true, "still active")))),
                objects());
        save(s2);
        actors.saveLinks("job-actor-2", List.of(
                new PolicyChangeActorRepository.Link(latestRevision(policyId, "r-obs"), "MATCHED", null, List.of("adm.dave")),
                new PolicyChangeActorRepository.Link(latestRevision(policyId, "r-flap"), "UNKNOWN", "NO_COMMIT_SEEN", List.of())));

        // T3 (2026-12-01): advisory POLICY_HITS_UNAVAILABLE failure — snapshot replaces policy_snapshot (ruleComplete = true).
        // Since V403 (PCI-Q4) the trigger captures it; history written before V403 skipped such a snapshot, which the test
        // reproduces below by removing the captured T3 row of r-uncap.
        // - r-uncap disabled in T3 without a recorded transition -> history still shows enabled=true from T0, so
        //   disabledSinceState MUST be UNKNOWN!
        // - r-dup-a and r-dup-b share duplicate uuid uDup across Pre and Post -> occurrences == 2 -> UNKNOWN!
        PolicySnapshot s3 = new PolicySnapshot(
                new Metadata(policyId, "src-pan-1", "MGR-PAN-01", "PAN", "dg-1", "DG-ALPHA-01", "POL-PAN-01", SNAP_T3.toString(), null, List.of()),
                List.of(
                        new Section("sec-pre", "Pre rules", "DG-ALPHA-01", null, List.of(
                                panRule("r-first", uFirst, 1, "RULE-FIRST-OFF", false, "born disabled"),
                                panRule("r-obs", uObserved, 2, "RULE-OBS-OFF", false, "comment edited at T2 while still disabled"),
                                panRule("r-flap", uFlapped, 3, "RULE-FLAP-OFF", false, "disabled again at T2"),
                                panRule("r-name", "", 4, "RULE-NAME-FALLBACK", false, "disabled by name key"),
                                panRule("r-uncap", uUncaptured, 5, "RULE-UNCAPTURED", false, "disabled during advisory failure"),
                                panRule("r-dup-a", uDup, 6, "RULE-DUP-A", false, "shared uuid 1"))),
                        new Section("sec-post", "Post rules", "DG-ALPHA-01", null, List.of(
                                panRule("r-dup-b", uDup, 1, "RULE-DUP-B", false, "shared uuid 2")))),
                objects(),
                List.of(new CollectionFailure("hits", "POLICY_HITS_UNAVAILABLE")));
        save(s3);
        String uncapturedAtT3 = "from policy_rule_history where policy_id = {0} and rule_id = 'r-uncap' and collected_at = {1}::timestamptz";
        Integer capturedAtT3 = tx.inTransaction(db -> db.fetchOne("select count(*)::int " + uncapturedAtT3, policyId, SNAP_T3.toString())
                .get(0, Integer.class));
        assertEquals(Integer.valueOf(1), capturedAtT3, "V403 (PCI-Q4): an advisory failure no longer blocks history capture");
        Integer removed = tx.inTransaction(db -> db.execute("delete " + uncapturedAtT3, policyId, SNAP_T3.toString()));
        assertEquals(Integer.valueOf(1), removed);

        PolicySnapshot loaded = query.find(policyId).orElseThrow();
        var rawBody = query.insights(loaded, 0, "I8", "", 90).body();
        JsonNode raw = JSON.valueToTree(rawBody);
        assertEquals(7, raw.path("total").asInt());

        Map<String, JsonNode> counters = new LinkedHashMap<>();
        for (JsonNode row : raw.path("insights")) {
            counters.put(row.path("rules").get(0).path("ruleId").asText(), row.path("counter"));
        }

        // 1. r-first -> FIRST_COLLECTION, marker = 2026-06-01, zero invented duration
        JsonNode cFirst = counters.get("r-first");
        assertEquals("FIRST_COLLECTION", cFirst.path("disabledSinceState").asText());
        assertEquals("2026-06-01T10:00:00Z", cFirst.path("firstCollectionAt").asText());
        assertEquals("Disabled at first collection 2026-06-01", cFirst.path("disabledSinceMarker").asText());
        assertTrue(cFirst.path("observedDisabledSince").isNull());
        assertTrue(cFirst.path("observedDisabledDays").isNull());
        assertEquals("UNKNOWN", cFirst.path("attributionState").asText());
        assertEquals("NO_LINK_RECORDED", cFirst.path("actorReason").asText());

        // 2. r-obs -> OBSERVED since T1 (2026-09-01, 91 days before T3), latest modifier MATCHED adm.dave
        JsonNode cObs = counters.get("r-obs");
        assertEquals("OBSERVED", cObs.path("disabledSinceState").asText());
        assertEquals("2026-09-01T10:00:00Z", cObs.path("observedDisabledSince").asText());
        assertEquals(91L, cObs.path("observedDisabledDays").asLong());
        assertTrue(cObs.path("firstCollectionAt").isNull());
        assertTrue(cObs.path("disabledSinceMarker").isNull());
        assertEquals("MATCHED", cObs.path("attributionState").asText());
        assertEquals("adm.dave", cObs.path("actorName").asText());

        // 3. r-flap -> OBSERVED since T2 (2026-10-15, 47 days before T3, not T0!), V208 UNKNOWN / NO_COMMIT_SEEN
        JsonNode cFlap = counters.get("r-flap");
        assertEquals("OBSERVED", cFlap.path("disabledSinceState").asText());
        assertEquals("2026-10-15T10:00:00Z", cFlap.path("observedDisabledSince").asText());
        assertEquals(47L, cFlap.path("observedDisabledDays").asLong());
        assertEquals("UNKNOWN", cFlap.path("attributionState").asText());
        assertEquals("NO_COMMIT_SEEN", cFlap.path("actorReason").asText());
        assertTrue(cFlap.path("actorName").isNull());

        // 4. r-name (name-fallback key without UUID) -> OBSERVED since T1 (91 days), V208 AMBIGUOUS (no candidate names leaked)
        JsonNode cName = counters.get("r-name");
        assertEquals("OBSERVED", cName.path("disabledSinceState").asText());
        assertEquals("2026-09-01T10:00:00Z", cName.path("observedDisabledSince").asText());
        assertEquals(91L, cName.path("observedDisabledDays").asLong());
        assertEquals("AMBIGUOUS", cName.path("attributionState").asText());
        assertTrue(cName.path("actorName").isNull());
        assertFalse(raw.toString().contains("adm.bob"));
        assertFalse(raw.toString().contains("adm.carol"));

        // 5. r-uncap (disabled during uncaptured advisory-failure snapshot) -> UNKNOWN
        JsonNode cUncap = counters.get("r-uncap");
        assertEquals("UNKNOWN", cUncap.path("disabledSinceState").asText());
        assertTrue(cUncap.path("observedDisabledSince").isNull());
        assertTrue(cUncap.path("observedDisabledDays").isNull());

        // 6. r-dup-a / r-dup-b (ambiguous duplicate uuid across two sections) -> UNKNOWN
        for (String dupId : List.of("r-dup-a", "r-dup-b")) {
            JsonNode cDup = counters.get(dupId);
            assertEquals("UNKNOWN", cDup.path("disabledSinceState").asText());
            assertTrue(cDup.path("observedDisabledSince").isNull());
        }

        // 7. Masked AIView projection hides adm.dave while keeping states, markers, and ages intact.
        JsonNode masked = JSON.valueToTree(PolicyPrivacy.mask(JSON.convertValue(rawBody, Map.class), "", names, ips));
        assertFalse(masked.toString().contains("adm.dave"));
        for (JsonNode row : masked.path("insights")) {
            if ("r-obs".equals(row.path("rules").get(0).path("ruleId").asText())) {
                assertNotEquals("adm.dave", row.path("counter").path("actorName").asText());
                assertEquals("MATCHED", row.path("counter").path("attributionState").asText());
                assertEquals(91L, row.path("counter").path("observedDisabledDays").asLong());
            }
        }
    }
}

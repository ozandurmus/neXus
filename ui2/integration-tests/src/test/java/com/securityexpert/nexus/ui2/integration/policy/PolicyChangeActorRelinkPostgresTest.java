package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository.Evidence;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The relink reads of design {@code PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md} section 15 against PostgreSQL 16:
 * which UNKNOWN links are looked at again, the entries the join reads by path hash, the administrator names by keyed
 * reference, and the touch that ends a re-evaluation. Synthetic rows only; the keyed hashes are fixed hex strings.
 */
class PolicyChangeActorRelinkPostgresTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SOURCE = "src-pan-relink";
    private static final String ADMIN_A = "a".repeat(64);
    private static final String ADMIN_B = "b".repeat(64);
    private static final String PATH = "c".repeat(64);
    private static final String RULE = "d".repeat(64);

    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;
    private static PolicyChangeActorRepository actors;
    private static PolicyChangeEvidenceRepository evidence;
    private static PolicySnapshotRepository snapshots;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_actor_relink");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        actors = new PolicyChangeActorRepository(tx);
        evidence = new PolicyChangeEvidenceRepository(tx);
        snapshots = new PolicySnapshotRepository(tx);
    }

    @AfterAll
    static void close() {
        if (fixture != null) fixture.close();
    }

    private static PolicySnapshot snapshot(Instant at, String action) {
        Map<String, PolicyObject> objects = Map.of("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        Cell any = new Cell(List.of("any"), false);
        Rule rule = new Rule("r-1", "00000000-0000-4000-8000-000000000201", 1, "RULE-ALPHA", true, any, any, any, any,
                action, "start=no, end=yes", "synthetic", Map.of());
        return new PolicySnapshot(new Metadata("pol-pan-relink", SOURCE, "MGR-PAN-09", "PAN", "dg-9", "DG-ALPHA-09", "POL-PAN-09",
                at.toString(), null, List.of()), List.of(new Section("sec-pre", "Pre rules", "DG-ALPHA-09", null, List.of(rule))), objects);
    }

    private static void save(PolicySnapshot snapshot) throws Exception {
        assertTrue(snapshots.save(new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(),
                JSON.writeValueAsString(snapshot.metadata()), JSON.writeValueAsString(snapshot)), "synthetic:relink-test", "policy_collect"));
    }

    private static Evidence edit(String seqno, String adminRef, String pathHmac, String adminName, String ruleRef) {
        return new Evidence("palo_alto", PolicyChangeEvidenceRepository.PAN_CONFIG_LOG, null, seqno, "2026-11-12 10:00:" + seqno,
                "DEVICE_LOCAL", adminRef, "edit", "Succeeded", pathHmac, 0, null, null, null, null, false, adminName, ruleRef);
    }

    private static long revision() {
        return tx.inTransaction(db -> db.fetchOne("select revision_id from policy_rule_history where policy_id = 'pol-pan-relink' "
                + "and not initial_capture order by revision_id desc limit 1").get("revision_id", Long.class));
    }

    private static void ageLink(long revisionId) {
        tx.inTransaction(db -> db.execute("update policy_change_actor_link set resolved_at = now() - interval '1 hour' where revision_id = {0}",
                revisionId));
    }

    @Test
    void anOldUnknownLinkIsLookedAtAgainOnceANamedEntryIsStoredAndNotAfterItWasTouched() throws Exception {
        save(snapshot(Instant.parse("2026-11-12T03:00:00Z"), "allow"));
        save(snapshot(Instant.parse("2026-11-12T09:00:00Z"), "deny"));
        long revisionId = revision();
        actors.saveLinks("job-1", List.of(new Link(revisionId, "UNKNOWN", "NO_ENTRY", List.of())));
        ageLink(revisionId);
        assertTrue(actors.relinkCandidates(SOURCE, 10).isEmpty(), "no stored entry carries a name yet: nothing can answer more");

        // An entry stored before the fix (path hash and keyed administrator only), then a later named one by the same administrator.
        evidence.save(SOURCE, "job-2", List.of(edit("10", ADMIN_A, PATH, null, null), edit("11", ADMIN_A, "e".repeat(64), "adm.alice", RULE),
                edit("12", ADMIN_B, "f".repeat(64), null, null)), Optional.empty());

        var candidates = actors.relinkCandidates(SOURCE, 10);
        assertEquals(1, candidates.size());
        assertEquals(revisionId, candidates.get(0).revisionId());
        assertEquals("modified", candidates.get(0).changeType());

        var edits = actors.edits(SOURCE, "2026-11-12 09:00:00", "2026-11-12 11:00:00");
        assertEquals(3, edits.size(), "an entry without a name or a rule reference is still read by its path hash");
        assertNull(edits.get(0).ruleRefHmac());
        assertNull(edits.get(0).adminName());
        assertEquals(PATH, edits.get(0).pathHmac());
        assertEquals(Map.of(ADMIN_A, "adm.alice"), actors.adminNames(SOURCE));

        assertEquals(1, actors.touchLinks("job-3", List.of(revisionId)));
        assertTrue(actors.relinkCandidates(SOURCE, 10).isEmpty(), "a touched link waits for the next named entry");
        assertEquals("NO_ENTRY", actors.links(List.of(revisionId)).get(revisionId).reason(), "a touch never changes the answer");

        // ADMIN_NAME_UNAVAILABLE is re-evaluable as NO_ENTRY is: a later answer replaces it; a MATCHED link is never touched.
        actors.saveLinks("job-4", List.of(new Link(revisionId, "UNKNOWN", "ADMIN_NAME_UNAVAILABLE", List.of())));
        assertEquals("ADMIN_NAME_UNAVAILABLE", actors.links(List.of(revisionId)).get(revisionId).reason());
        assertEquals(1, actors.pending(SOURCE, Instant.parse("2026-11-01T00:00:00Z"), 10, true, Long.MAX_VALUE).size());
        actors.saveLinks("job-5", List.of(new Link(revisionId, "MATCHED", null, List.of("adm.alice"))));
        assertEquals("MATCHED", actors.links(List.of(revisionId)).get(revisionId).state());
        assertEquals(0, actors.touchLinks("job-6", List.of(revisionId)));
        ageLink(revisionId);
        assertTrue(actors.relinkCandidates(SOURCE, 10).isEmpty(), "a MATCHED link is never looked at again");
    }
}

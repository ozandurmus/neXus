package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * PO 2026-12-25 (unused rules): the last real change per rule read from the {@code policy_rule_history} the capture trigger
 * writes on PostgreSQL 16. Synthetic data only.
 */
class PolicyRuleChangeFactsPostgresTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Instant T0 = Instant.parse("2026-09-01T10:00:00Z");
    private static final Instant T1 = Instant.parse("2026-10-01T10:00:00Z");
    private static final Instant T2 = Instant.parse("2026-11-01T10:00:00Z");

    private static Ui2PostgresFixture fixture;
    private static PolicySnapshotRepository snapshots;
    private static PolicyQueryService query;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_rule_change_facts");
        TransactionBoundary tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        snapshots = new PolicySnapshotRepository(tx);
        query = new PolicyQueryService(tx, JSON, new TopologyNamePseudonymizer(new byte[32]), null,
                new SubnetPreservingIpMasker(new byte[32]), Clock.fixed(T2, ZoneOffset.UTC));
    }

    @AfterAll
    static void close() {
        if (fixture != null) fixture.close();
    }

    private static Rule rule(String id, int number, String action) {
        Cell any = new Cell(List.of("any"), false);
        return new Rule(id, "00000000-0000-4000-8000-00000000000" + id.substring(1), number, "RULE-ALPHA-" + id, true,
                any, any, any, any, action, "start=no, end=yes", "", Map.of("from", List.of("ZONE-A"), "to", List.of("ZONE-B")));
    }

    private static PolicySnapshot save(Instant at, Rule... rules) throws Exception {
        PolicySnapshot snapshot = new PolicySnapshot(
                new Metadata("pol-change-facts", "src-pan-1", "MGR-PAN-01", "PAN", "dg-1", "DG-ALPHA-01", "POL-PAN-01",
                        at.toString(), null, List.of()),
                List.of(new Section("sec-pre", "Pre rules", "DG-ALPHA-01", null, List.of(rules))),
                Map.of("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED")));
        assertTrue(snapshots.save(new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(),
                JSON.writeValueAsString(snapshot.metadata()), JSON.writeValueAsString(snapshot)), "synthetic:change-facts",
                "policy_collect"));
        return snapshot;
    }

    @Test
    void theFirstCaptureAndARenumberingAreNoChangeWhileAnActionChangeAndAnAdditionAre() throws Exception {
        save(T0, rule("r1", 1, "allow"), rule("r2", 2, "allow"), rule("r3", 3, "allow"));
        // r4 is added on top (the others are renumbered), r2 changes its action.
        save(T1, rule("r4", 1, "allow"), rule("r1", 2, "allow"), rule("r2", 3, "deny"), rule("r3", 4, "allow"));
        var latest = save(T2, rule("r4", 1, "allow"), rule("r3", 2, "allow"), rule("r1", 3, "allow"), rule("r2", 4, "deny"));

        var history = query.ruleHistory(latest);
        assertTrue(history.readable());
        assertNull(history.byRuleKey().get("uuid:00000000-0000-4000-8000-000000000001"), "only renumbered");
        assertNull(history.byRuleKey().get("uuid:00000000-0000-4000-8000-000000000003"), "only renumbered");
        var changed = history.byRuleKey().get("uuid:00000000-0000-4000-8000-000000000002");
        assertEquals(T1, changed.at());
        assertFalse(changed.added());
        var added = history.byRuleKey().get("uuid:00000000-0000-4000-8000-000000000004");
        assertEquals(T1, added.at());
        assertTrue(added.added());
    }
}

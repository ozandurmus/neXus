package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

/**
 * ROU-L6 (amendment 7.1): the ledger rule key has one builder, {@link RouRuleKeys}. The writer of usage rows
 * ({@link RouLedgerRuleKeys}) and every reader (coverage, rule table, rule drawer) must produce the same key, and the same
 * "no key" answer, for every vendor. Check Point and Palo Alto-with-uuid keys are pinned as literals because stored rows join on them.
 * Synthetic data only.
 */
class RouRuleKeysAgreementTest {
    private static final String POLICY = "pol-synth-1";
    private static final Cell NONE = new Cell(List.of(), false);

    private static Rule rule(String id, String uuid, String name) {
        return new Rule(id, uuid, 1, name, true, NONE, NONE, NONE, NONE, "Accept", "Log", "", Map.of());
    }

    /** The section id differs from its source (the rulebase phase), as in a stored snapshot. */
    private static PolicySnapshot snapshot(String policyId, String vendor, Rule rule) {
        var meta = new Metadata(policyId, "src-1", "MGR-SYNTH", vendor, "c-1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "vsys1", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("sec-hash-1", "Pre rules", "Pre-rulebase", null, List.of(rule))), Map.of(), List.of());
    }

    private static void agree(PolicySnapshot snapshot, boolean hasKey) {
        Section section = snapshot.sections().get(0);
        Rule rule = section.rules().get(0);
        Optional<String> reader = RouRuleKeys.of(snapshot, section, rule);
        Optional<RouLedgerRuleKeys.Keyed> writer = RouLedgerRuleKeys.key(snapshot, section, rule);
        assertEquals(hasKey, reader.isPresent());
        assertEquals(reader.isPresent(), writer.isPresent(), "empty exactly when the other is empty");
        if (reader.isEmpty()) return;
        assertEquals(reader.get(), writer.get().key());
        assertEquals(RouRuleKeys.identityFallback(snapshot, rule), writer.get().identityFallback());
        assertEquals(reader.get(), RouLedgerRuleKeys.keyedRules(snapshot).keySet().iterator().next());
    }

    @Test void checkPointKeyIsPinnedAndAgrees() {
        var snapshot = snapshot(POLICY, "CP", rule("r-1", "uid-synth-1", "RULE-ALPHA"));
        agree(snapshot, true);
        assertEquals(PolicySnapshot.ref("cp", POLICY, "uid-synth-1"), RouRuleKeys.of(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(0)).orElseThrow());
        assertEquals("0aa1c1db-0084-38df-802f-c5c8f5f7b0d6", RouRuleKeys.of(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(0)).orElseThrow(),
            "stored Check Point rows join on this literal; it must never change");
    }

    @Test void checkPointRuleWithoutUidHasNoKeyOnBothSides() {
        agree(snapshot(POLICY, "CP", rule("r-1", "", "RULE-ALPHA")), false);
        agree(snapshot(POLICY, "CP", rule("r-1", null, "RULE-ALPHA")), false);
    }

    @Test void paloAltoWithUuidKeyIsPinnedAndAgrees() {
        var snapshot = snapshot(POLICY, "PAN", rule("r-1", "uuid-synth-1", "RULE-ALPHA"));
        agree(snapshot, true);
        assertEquals(PolicySnapshot.ref("pan", POLICY, "uuid-synth-1"), RouRuleKeys.of(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(0)).orElseThrow());
        assertEquals("653f85bf-6e62-348e-88d8-dbeb486fede8", RouRuleKeys.of(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(0)).orElseThrow(),
            "stored Palo Alto rows join on this literal; it must never change");
        assertEquals(false, RouLedgerRuleKeys.key(snapshot, snapshot.sections().get(0), snapshot.sections().get(0).rules().get(0)).orElseThrow().identityFallback());
    }

    @Test void paloAltoNameFallbackUsesTheRulebasePhaseNotTheSectionId() {
        var snapshot = snapshot(POLICY, "PAN", rule("r-1", "", "RULE-ALPHA"));
        agree(snapshot, true);
        Section section = snapshot.sections().get(0);
        assertEquals(PolicySnapshot.ref("pan-name", POLICY, "Pre-rulebase", "RULE-ALPHA"), RouLedgerRuleKeys.key(snapshot, section, section.rules().get(0)).orElseThrow().key());
        assertTrue(RouLedgerRuleKeys.key(snapshot, section, section.rules().get(0)).orElseThrow().identityFallback());
        agree(snapshot(POLICY, "PAN", rule("r-1", "", "")), false);
    }

    @Test void fortiGateKeyNeedsAUuidAndARuleIdAndAgrees() {
        var withUuid = snapshot(POLICY, "FGT", rule("fgt-ref-d1-root-7", "uuid-a", "RULE-ALPHA"));
        agree(withUuid, true);
        Section section = withUuid.sections().get(0);
        assertEquals(PolicySnapshot.ref("fgt", "fgt-ref-d1-root-7", "uuid-a"), RouLedgerRuleKeys.key(withUuid, section, section.rules().get(0)).orElseThrow().key());
        agree(snapshot(POLICY, "FGT", rule("fgt-ref-d1-root-7", "", "RULE-ALPHA")), false);
        agree(snapshot(POLICY, "FGT", rule(null, "uuid-a", "RULE-ALPHA")), false);
    }

    @Test void ciscoAsaAndUnknownVendorsHaveNoKeyOnBothSides() {
        agree(snapshot(POLICY, "ASA", rule("r-1", "uuid-a", "RULE-ALPHA")), false);
        agree(snapshot(POLICY, null, rule("r-1", "uuid-a", "RULE-ALPHA")), false);
    }

    @Test void aNullPolicyIdGivesNoKeyOnBothSides() {
        for (String vendor : List.of("CP", "PAN", "FGT")) agree(snapshot(null, vendor, rule("r-1", "uuid-a", "RULE-ALPHA")), false);
    }
}

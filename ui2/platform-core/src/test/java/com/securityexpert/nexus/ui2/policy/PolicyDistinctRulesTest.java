package com.securityexpert.nexus.ui2.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Distinct rules per management server (PO 2026-12-09, section 9 item 4; findings record section 8): the rule's own stored id, exact
 * string equality, inside one source, vendor and rulebase kind; a rule without an id is its own bucket; the counting reads no clock.
 */
class PolicyDistinctRulesTest {
    static final Instant AT = Instant.parse("2026-12-10T08:00:00Z");

    static List<Rule> rules(String... uids) {
        var cell = new Cell(List.of(), false);
        List<Rule> list = new ArrayList<>();
        for (int i = 0; i < uids.length; i++)
            list.add(new Rule("id-" + i + "-" + uids[i], uids[i], i + 1, "RULE-TEST-" + i, true, cell, cell, cell, cell, "Accept", "Log", "", Map.of()));
        return list;
    }
    static PolicySnapshot snapshot(String source, String vendor, String container, Section... sections) {
        return new PolicySnapshot(new Metadata("p-" + container, source, "MGR-TEST-" + source, vendor, container, container, "POL-" + container,
            "2026-12-10T00:00:00Z", "a1", List.of()), List.of(sections), Map.of());
    }
    /** What the database pass does: one add per (section, rule id) with its count; here one per rule. */
    static void feed(PolicyDistinctRules.Counter counter, PolicySnapshot snapshot) {
        for (Section section : snapshot.sections())
            for (Rule rule : section.rules())
                counter.add(snapshot.metadata().sourceId(), snapshot.metadata().vendor(), section.name(), section.source(), rule.uuid(), 1);
    }
    static PolicyDistinctRules.Entry entry(PolicyDistinctRules.Summary summary, String source, PolicySnapshot.RulebaseKind kind) {
        return summary.entries().stream().filter(e -> e.sourceId().equals(source) && e.rulebase() == kind).findFirst().orElseThrow();
    }

    @Test void threeCheckPointPackagesSharingOneLayerCountTheSharedRulesOnceAndStoreThemThreeTimes() {
        var counter = new PolicyDistinctRules.Counter();
        for (String pkg : List.of("PKG-ALPHA", "PKG-BRAVO", "PKG-CHARLIE"))
            feed(counter, snapshot("src-1", "CP", pkg,
                new Section("shared", "Shared layer", "CP access layer", null, rules("u1", "u2", "u3", "u4")),
                new Section("own", "Own layer", "CP access layer", null, rules("own-" + pkg + "-1", "own-" + pkg + "-2"))));
        var access = entry(counter.finish(AT), "src-1", RulebaseKind.ACCESS);
        assertEquals(10, access.distinct(), "four shared rules once, six package rules");
        assertEquals(18, access.stored(), "the per-package sum counts the shared layer three times");
        assertEquals(0, access.withoutRuleId());
        assertTrue(access.consistent());
    }

    @Test void aRuleWithoutAStoredIdIsItsOwnBucketNeverMergedAndNeverDropped() {
        var counter = new PolicyDistinctRules.Counter();
        feed(counter, snapshot("src-1", "CP", "PKG-ALPHA", new Section("a", "L", "CP access layer", null, rules("", "u1"))));
        feed(counter, snapshot("src-1", "CP", "PKG-BRAVO", new Section("a", "L", "CP access layer", null, rules("", "u1"))));
        counter.add("src-1", "CP", "L", "CP access layer", null, 1);
        var access = entry(counter.finish(AT), "src-1", RulebaseKind.ACCESS);
        assertEquals(1, access.distinct());
        assertEquals(3, access.withoutRuleId(), "two empty ids and one missing id stay three rules");
        assertEquals(5, access.stored());
    }

    @Test void aRuleIdEqualInTwoSourcesIsNotMergedAcrossSources() {
        var counter = new PolicyDistinctRules.Counter();
        feed(counter, snapshot("src-1", "CP", "PKG-ALPHA", new Section("a", "L", "CP access layer", null, rules("same-uid", "u1"))));
        feed(counter, snapshot("src-2", "CP", "PKG-ALPHA", new Section("a", "L", "CP access layer", null, rules("same-uid"))));
        var summary = counter.finish(AT);
        assertEquals(2, entry(summary, "src-1", RulebaseKind.ACCESS).distinct());
        assertEquals(1, entry(summary, "src-2", RulebaseKind.ACCESS).distinct());
    }

    @Test void theRuleIdComparisonIsExactNoCaseFoldingNoTrimmingNoNumericNormalisation() {
        var counter = new PolicyDistinctRules.Counter();
        feed(counter, snapshot("src-1", "CP", "PKG-ALPHA", new Section("a", "L", "CP access layer", null,
            rules("AbC-1", "abc-1", " abc-1", "abc-1 ", "0012", "12", "12"))));
        var access = entry(counter.finish(AT), "src-1", RulebaseKind.ACCESS);
        assertEquals(6, access.distinct(), "only the exact repeat of 12 is the same rule");
        assertEquals(7, access.stored());
    }

    @Test void accessNatAndOtherRulebasesAreCountedApartAndNeverAdded() {
        var counter = new PolicyDistinctRules.Counter();
        feed(counter, snapshot("src-1", "CP", "PKG-ALPHA",
            new Section("a", "L", "CP access layer", null, rules("u1", "u2")),
            new Section("n", "NAT", "CP NAT rulebase", null, rules("u1", "n2", "n3"))));
        var summary = counter.finish(AT);
        assertEquals(2, entry(summary, "src-1", RulebaseKind.ACCESS).distinct());
        assertEquals(3, entry(summary, "src-1", RulebaseKind.NAT).distinct(), "an id used in two rulebases is one rule in each");
    }

    @Test void paloAltoRulesInheritedFromSharedCountOnceAcrossTwoDeviceGroups() {
        var counter = new PolicyDistinctRules.Counter();
        for (String group : List.of("DG-TANGO-01", "DG-TANGO-02"))
            feed(counter, snapshot("pano-1", "PAN", group,
                new Section("1", "Pre rules", "Shared", null, rules("s1", "s2", "s3")),
                new Section("2", "Pre rules", group, null, rules(group + "-1", group + "-2")),
                new Section("3", PAN_PRE_NAT, "Shared", null, rules("sn1")),
                new Section("4", PAN_POST_DEFAULT, "Shared", null, rules("sd1"))));
        var summary = counter.finish(AT);
        var access = entry(summary, "pano-1", RulebaseKind.ACCESS);
        assertEquals(7, access.distinct());
        assertEquals(10, access.stored());
        assertEquals(1, entry(summary, "pano-1", RulebaseKind.NAT).distinct());
        assertEquals(2, entry(summary, "pano-1", RulebaseKind.NAT).stored());
        assertEquals(1, entry(summary, "pano-1", RulebaseKind.OTHER).distinct());
    }

    @Test void aSourceCountedUnderTwoVendorsIsNeverMerged() {
        var counter = new PolicyDistinctRules.Counter();
        counter.add("src-1", "CP", "L", "CP access layer", "u1", 1);
        counter.add("src-1", "PAN", "Pre rules", "Shared", "u1", 1);
        var summary = counter.finish(AT);
        assertEquals(2, summary.entries().size());
        assertEquals(List.of("CP", "PAN"), summary.entries().stream().map(PolicyDistinctRules.Entry::vendor).toList());
    }

    @Test void localFirewallVendorsAndSourcelessRowsAreNotSummarised() {
        var counter = new PolicyDistinctRules.Counter();
        counter.add("src-1", "ASA", "x", "ASA access-group", "u1", 1);
        counter.add("src-1", "FGT", "x", "FGT firewall policy", "u1", 1);
        counter.add(null, "CP", "L", "CP access layer", "u1", 1);
        counter.add("", "CP", "L", "CP access layer", "u1", 1);
        counter.add("src-1", "CP", "L", "CP access layer", "u1", 0);
        assertEquals(List.of(), counter.finish(AT).entries());
    }

    @Test void theSummaryCarriesTheTimeTheCallerGaveAndAFixedOrder() {
        var counter = new PolicyDistinctRules.Counter();
        counter.add("src-2", "CP", "L", "CP access layer", "u1", 1);
        counter.add("src-1", "CP", "N", "CP NAT rulebase", "u1", 1);
        counter.add("src-1", "CP", "L", "CP access layer", "u1", 1);
        var summary = counter.finish(AT);
        assertEquals(AT, summary.countedAt());
        assertEquals(List.of("src-1:ACCESS", "src-1:NAT", "src-2:ACCESS"), summary.entries().stream().map(e -> e.sourceId() + ":" + e.rulebase()).toList());
    }

    @Test void aDistinctCountAboveTheStoredCountIsUnknownInconsistentWithNoNumber() {
        var bad = new PolicyDistinctRules.Entry("src-1", "CP", RulebaseKind.ACCESS, 11, 10, 0);
        var withoutId = new PolicyDistinctRules.Entry("src-1", "CP", RulebaseKind.NAT, 10, 10, 1);
        var good = new PolicyDistinctRules.Entry("src-1", "CP", RulebaseKind.OTHER, 4, 10, 2);
        assertFalse(bad.consistent());
        assertFalse(withoutId.consistent());
        assertTrue(good.consistent());
        var view = PolicyDistinctRules.view(new PolicyDistinctRules.Answer(PolicyDistinctRules.State.COUNTED, null,
            new PolicyDistinctRules.Summary(AT, List.of(bad, withoutId, good)), false, false));
        @SuppressWarnings("unchecked") var sources = (List<Map<String, Object>>) view.get("sources");
        assertEquals("UNKNOWN", sources.get(0).get("state"));
        assertEquals("INCONSISTENT", sources.get(0).get("reason"));
        assertNull(sources.get(0).get("distinct"));
        assertNull(sources.get(0).get("stored"));
        assertEquals("UNKNOWN", sources.get(1).get("state"));
        assertEquals("COUNTED", sources.get(2).get("state"));
        assertEquals(4, sources.get(2).get("distinct"));
        assertEquals(2, sources.get(2).get("withoutRuleId"));
        assertEquals("2026-12-10T08:00:00Z", view.get("countedAt"));
    }

    @Test void theViewBeforeAnyCountHasNoSourcesAndNoTime() {
        var view = PolicyDistinctRules.view(PolicyDistinctRules.Answer.NOT_COUNTED_YET);
        assertEquals("NOT_COUNTED_YET", view.get("state"));
        assertNull(view.get("countedAt"));
        assertEquals(List.of(), view.get("sources"));
        var failed = PolicyDistinctRules.view(PolicyDistinctRules.Answer.unknown(PolicyDistinctRules.COUNT_FAILED));
        assertEquals("UNKNOWN", failed.get("state"));
        assertEquals("COUNT_FAILED", failed.get("reason"));
    }
}

package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

/** The merge part of an order: what its approval covers and what its rehearsal has to show. */
class RuleMergeOrderTest {

    private static final List<String> LINES = List.of("rule_change_c1", "rule_change_c3", "rule_change_w8");
    private static final RuleChangeDigest.OldRule FIRST = new RuleChangeDigest.OldRule("uid-1", "wide-one", "a".repeat(64), "x");
    private static final RuleChangeDigest.OldRule SECOND = new RuleChangeDigest.OldRule("uid-2", "wide-two", "b".repeat(64), "y");
    private static final RuleChangeDigest.Merge MERGE =
            new RuleChangeDigest.Merge("source", List.of(FIRST, SECOND), List.of("uid-between"));

    private static RuleChangeDigest.Write write(RuleChangeDigest.Merge merge) {
        return new RuleChangeDigest.Write("mgr-1", "domain-one", "OCO123456", "uid-1", "a".repeat(64),
                List.of(new RuleChangeDigest.NewRule("OCO-1", "uid-1", "OCO123456", List.of("same:one"), List.of("same:two"),
                        List.of("same:https"), "Accept", List.of("type=Log"), List.of("Policy Targets"))),
                List.of(), "text", null, List.of(), 3, List.of(), merge);
    }

    private static String digest(RuleChangeDigest.Merge merge) {
        return RuleChangeDigest.write(null, RuleChangeDigest.writeSettings("true", "EXACT"), LINES, write(merge));
    }

    private static String takeBack(RuleChangeDigest.Merge merge) {
        return RuleChangeDigest.takeBack(null, LINES, new RuleChangeDigest.TakeBack("mgr-1", "domain-one", "job-1",
                "c".repeat(64), "uid-1", null, List.of(new RuleChangeDigest.CreatedRule("uid-new", "OCO-1")), merge));
    }

    @Test
    void theApprovalCoversEveryPartOfTheMerge() {
        var others = List.of(new RuleChangeDigest.Merge("destination", List.of(FIRST, SECOND), List.of("uid-between")),
                new RuleChangeDigest.Merge("source", List.of(SECOND, FIRST), List.of("uid-between")),
                new RuleChangeDigest.Merge("source", List.of(FIRST, SECOND), List.of()),
                new RuleChangeDigest.Merge("source", List.of(FIRST, changed("uid-3", "wide-two", "b", "y")), MERGE.between()),
                new RuleChangeDigest.Merge("source", List.of(FIRST, changed("uid-2", "other", "b", "y")), MERGE.between()),
                new RuleChangeDigest.Merge("source", List.of(FIRST, changed("uid-2", "wide-two", "d", "y")), MERGE.between()),
                new RuleChangeDigest.Merge("source", List.of(FIRST, changed("uid-2", "wide-two", "b", "z")), MERGE.between()));

        for (var other : others) {
            assertNotEquals(digest(MERGE), digest(other), other.toString());
            assertNotEquals(takeBack(MERGE), takeBack(other), other.toString());
        }
        assertNotEquals(digest(null), digest(MERGE));
        assertNotEquals(takeBack(null), takeBack(MERGE));
        assertEquals(3, write(MERGE).touchedRules());
        assertEquals(1, write(null).touchedRules());
    }

    private static RuleChangeDigest.OldRule changed(String uid, String name, String content, String comment) {
        return new RuleChangeDigest.OldRule(uid, name, content.repeat(64), comment);
    }

    @Test
    void anOrderWithoutAMergeHasTheDigestItHadBefore() {
        var before = new RuleChangeDigest.Write("mgr-1", "domain-one", "OCO123456", "uid-1", "a".repeat(64),
                write(null).rules(), List.of(), "text", null, List.of(), 3, List.of());

        assertEquals(RuleChangeDigest.write(null, RuleChangeDigest.writeSettings("true", "EXACT"), LINES, before), digest(null));
    }

    @Test
    void aMergeNeedsItsOwnFactsAndNoneAboutNewObjects() {
        Map<String, String> facts = new LinkedHashMap<>();
        for (String key : List.of("T8 SESSIONS_UNDERSTOOD", "T6 PLACED_ABOVE", "T6 NAME_KEPT", "T6 COMMENT_KEPT",
                "T6 UNSENT_TIME_IS_ANY", "T6 UNSENT_VPN_IS_ANY", "T6 UNSENT_CONTENT_IS_ANY",
                "T6 DISABLED_BESIDE_NEW_RULE", "T6 OLD_RULES_ONLY_DISABLED", "T9 LOCK_RELEASED", "T9 RULES_GONE")) {
            facts.put(key, "YES");
        }
        facts.put("T7 LOCK_SEEN_BY_OTHERS", "LOCKED_BY_OTHER_SESSION");
        assertEquals(List.of(), open(MERGE, facts));

        for (String key : new ArrayList<>(facts.keySet())) {
            for (String value : List.of("NO", "NOT_SEEN")) {
                var changed = new LinkedHashMap<>(facts);
                changed.put(key, value);
                assertEquals(1, open(MERGE, changed).size(), key + " " + value);
            }
            var unseen = new LinkedHashMap<>(facts);
            unseen.remove(key);
            assertEquals(1, open(MERGE, unseen).size(), key + " not seen");
        }
        assertTrue(open(null, facts).size() == 1, "a new rule alone still needs what a discard does to its objects");
    }

    private static List<String> open(RuleChangeDigest.Merge merge, Map<String, String> facts) {
        return RehearsalProof.open(write(merge), new RehearsalProof.Rehearsal(facts, Set.of()));
    }
}

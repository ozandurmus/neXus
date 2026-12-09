package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * S12 (design section 8): the shared merge-shape builder. The carried-text join, the closed NOT_EVALUABLE reasons, the steps and
 * the identifiers kept verbatim. Masked names and documentation addresses only.
 */
class PolicyMergeShapeTest {
    private static Cell cell(String... refs) { return new Cell(List.of(refs), false); }

    private static Rule rule(String id, int number, String name, String comment, Cell service, String action, String log,
            Boolean enabled, Map<String, List<String>> extras) {
        return new Rule(id, "uuid-" + id, number, name, enabled, cell("net-192-0-2"), cell("net-198-51-100"), service, cell("any"),
            action, log, comment, extras);
    }

    private static Rule rule(String id, int number, String name, String comment, Cell service) {
        return rule(id, number, name, comment, service, "Accept", "Log", true, Map.of("install-on", List.of("any")));
    }

    private static Map<String, Object> shape(Rule surviving, Rule merged) {
        return PolicyMergeShape.of("CP", surviving, merged, List.of(surviving, merged), "service");
    }

    @Test
    void carriedTextJoinsInOrderWithOneSpaceAndSkipsEmptyValues() {
        assertEquals("RULE-A RULE-B", PolicyMergeShape.carried(List.of("RULE-A", "RULE-B")));
        assertEquals("RULE-B", PolicyMergeShape.carried(Arrays.asList(null, "RULE-B")));
        assertEquals("RULE-A", PolicyMergeShape.carried(Arrays.asList("RULE-A", "", "  ")));
        assertEquals("", PolicyMergeShape.carried(List.of("", "")));
        assertEquals("a  b c", PolicyMergeShape.carried(List.of("a  b", "c")), "inner spacing of a value is kept, never normalized");
        String longValue = "x".repeat(5000);
        assertEquals(longValue + " y", PolicyMergeShape.carried(List.of(longValue, "y")), "never truncated");
    }

    @Test
    void proposedShapeAddsOneNewRuleDisablesMembersAndCarriesText() {
        Rule a = rule("007", 3, "OBJ-RULE-A", "OBJ-COMMENT-A", cell("svc-http"));
        Rule b = rule("0008", 4, "OBJ-RULE-B", "", cell("svc-https"));
        var shape = shape(a, b);
        assertEquals("PROPOSED", shape.get("shapeStatus"));
        assertNull(shape.get("shapeReason"));
        assertEquals("OBJ-RULE-A OBJ-RULE-B", shape.get("carriedName"));
        assertEquals("OBJ-COMMENT-A", shape.get("carriedComment"), "an empty comment is skipped");
        assertEquals("Merged from rules 007 0008", shape.get("carriedDescription"), "identifiers verbatim, leading zeros kept");
        assertEquals(List.of("007", "0008"), shape.get("memberRuleIds"));
        assertEquals(PolicyMergeShape.LIMIT_NOTE, shape.get("carriedNote"));
        assertNotNull(shape.get("descriptionNote"), "member descriptions are not collected, and the shape says so");
        @SuppressWarnings("unchecked") List<String> steps = (List<String>) shape.get("mergeSteps");
        assertEquals(5, steps.size());
        assertTrue(steps.get(0).startsWith("Add new rule at the position of rule #3 (top-most member)"));
        assertEquals("Disable rule #3 (never delete).", steps.get(1));
        assertEquals("Disable rule #4 (never delete).", steps.get(2));
        assertTrue(steps.get(3).startsWith("Rollback: re-enable rules #3 and #4, then disable the new rule."));
        assertEquals("New rule starts without usage history; see disabled members 007 0008", steps.get(4));
        assertFalse(steps.stream().anyMatch(s -> s.toLowerCase().contains("delete rule")));
        @SuppressWarnings("unchecked") List<Map<String, Object>> cells = (List<Map<String, Object>>) shape.get("mergeCells");
        assertEquals(List.of("svc-http", "svc-https"), cells.get(2).get("refs"), "union in the differing cell");
        assertEquals(List.of("net-192-0-2"), cells.get(0).get("refs"), "every other cell equals the members'");
        assertNotNull(shape.get("profileNote"), "Check Point profiles are not collected");
    }

    @Test
    void topMostMemberIsDecidedByRuleOrderNotByArgumentOrder() {
        Rule a = rule("r1", 1, "OBJ-RULE-A", "", cell("svc-http"));
        Rule b = rule("r2", 2, "OBJ-RULE-B", "", cell("svc-https"));
        var shape = PolicyMergeShape.of("CP", b, a, List.of(a, b), "service");
        assertEquals("OBJ-RULE-A OBJ-RULE-B", shape.get("carriedName"));
        assertEquals(List.of("r1", "r2"), shape.get("memberRuleIds"));
    }

    @Test
    void descriptionValuesAreCarriedWhenBothMembersHaveThem() {
        Rule a = rule("r1", 1, "A", "", cell("svc-http"), "Accept", "Log", true, Map.of("description", List.of("OBJ-DESC-A")));
        Rule b = rule("r2", 2, "B", "", cell("svc-https"), "Accept", "Log", true, Map.of("description", List.of("OBJ-DESC-B")));
        var shape = shape(a, b);
        assertEquals("OBJ-DESC-A OBJ-DESC-B Merged from rules r1 r2", shape.get("carriedDescription"));
        assertNull(shape.get("descriptionNote"));
    }

    @Test
    void notEvaluableReasonsAreClosedWords() {
        Rule a = rule("r1", 1, "A", "", cell("svc-http"));
        Rule b = rule("r2", 2, "B", "", cell("svc-https"));
        assertEquals(PolicyMergeShape.MEMBER_NOT_ENABLED, shape(a, rule("r2", 2, "B", "", cell("svc-https"), "Accept", "Log", false, a.extras())).get("shapeReason"));
        assertEquals(PolicyMergeShape.ACTION_DIFFERS, shape(a, rule("r2", 2, "B", "", cell("svc-https"), "Drop", "Log", true, a.extras())).get("shapeReason"));
        assertEquals(PolicyMergeShape.SETTING_NOT_COLLECTED, shape(a, rule("r2", 2, "B", "", cell("svc-https"), "Accept", "UNKNOWN", true, a.extras())).get("shapeReason"));
        assertEquals(PolicyMergeShape.SETTING_DIFFERS, shape(a, rule("r2", 2, "B", "", cell("svc-https"), "Accept", "None", true, a.extras())).get("shapeReason"));
        assertEquals(PolicyMergeShape.SETTING_DIFFERS, shape(a, rule("r2", 2, "B", "", cell("svc-https"), "Accept", "Log", true, Map.of("install-on", List.of("gw-1")))).get("shapeReason"));
        assertEquals(PolicyMergeShape.SETTING_DIFFERS, shape(a, rule("r2", 2, "B", "", cell("svc-https"), "Accept", "Log", true, Map.of("install-on", List.of("any"), "time", List.of("t1")))).get("shapeReason"));
        Rule otherSource = new Rule("r2", "u", 2, "B", true, cell("net-other"), b.destination(), b.service(), b.application(), "Accept", "Log", "", b.extras());
        assertEquals(PolicyMergeShape.OTHER_CELL_DIFFERS, shape(a, otherSource).get("shapeReason"));
        Rule negated = new Rule("r2", "u", 2, "B", true, b.source(), b.destination(), new Cell(List.of("svc-https"), true), b.application(), "Accept", "Log", "", b.extras());
        assertEquals(PolicyMergeShape.NEGATED_CELL, shape(a, negated).get("shapeReason"));
        assertEquals(PolicyMergeShape.NOT_AN_I5_PAIR, PolicyMergeShape.of("CP", a, b, List.of(a, b), null).get("shapeReason"));
        assertEquals(PolicyMergeShape.RULE_NOT_IN_SNAPSHOT, PolicyMergeShape.of("CP", a, null, List.of(a, b), "service").get("shapeReason"));
        assertEquals(PolicyMergeShape.RULE_NOT_IN_SNAPSHOT, PolicyMergeShape.of("CP", a, b, null, "service").get("shapeReason"));
        var refused = shape(a, otherSource);
        assertEquals("NOT_EVALUABLE", refused.get("shapeStatus"));
        assertFalse(refused.containsKey("mergeSteps"), "a pair that is not evaluable proposes no step");
        assertTrue(PolicyMergeShape.REASONS.contains(PolicyMergeShape.CHAINED_MERGE));
    }

    @Test
    void metadataExtrasAreNotSettings() {
        Rule a = rule("r1", 1, "A", "", cell("svc-http"), "Accept", "Log", true, Map.of("install-on", List.of("any"), "last-modified", List.of("2026-01-01")));
        Rule b = rule("r2", 2, "B", "", cell("svc-https"), "Accept", "Log", true, Map.of("install-on", List.of("any"), "last-modified", List.of("2026-02-02")));
        assertEquals("PROPOSED", shape(a, b).get("shapeStatus"));
    }

    @Test
    void paloAltoNeedsCollectedProfileAndLogSettings() {
        Map<String, List<String>> extras = Map.of("profile-setting/group", List.of("OBJ-PROFILES-01"));
        Rule a = rule("r1", 1, "A", "", cell("svc-http"), "allow", "start=no, end=yes", true, extras);
        Rule b = rule("r2", 2, "B", "", cell("svc-https"), "allow", "start=no, end=yes", true, extras);
        var ok = PolicyMergeShape.of("PAN", a, b, List.of(a, b), "service");
        assertEquals("PROPOSED", ok.get("shapeStatus"));
        assertNull(ok.get("profileNote"));
        Rule bare = rule("r2", 2, "B", "", cell("svc-https"), "allow", "start=no, end=yes", true, Map.of());
        Rule bareA = rule("r1", 1, "A", "", cell("svc-http"), "allow", "start=no, end=yes", true, Map.of());
        assertEquals(PolicyMergeShape.SETTING_NOT_COLLECTED, PolicyMergeShape.of("PAN", bareA, bare, List.of(bareA, bare), "service").get("shapeReason"));
    }
}

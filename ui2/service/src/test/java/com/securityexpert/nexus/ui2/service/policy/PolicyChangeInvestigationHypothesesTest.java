package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Slice 3 of the Policy Change Investigation (contract sections 12, 13 and 14): the split/merge hypotheses over synthetic row
 * maps. Rows are built as the service builds them (changeType, observedAt, cells with before/after references).
 */
class PolicyChangeInvestigationHypothesesTest {
    private static final String BATCH = "2026-06-01T11:00:00Z";
    private static final String POLICY = "policy-a-id";

    private static String id(String tail) { return "11111111-0000-4000-8000-" + tail; }

    private static final String SRC = id("0000000000aa"), DST = id("0000000000dd");
    private static final String S1 = id("000000000001"), S2 = id("000000000002"), S3 = id("000000000003");

    private static Map<String, Object> ref(String id, String name, String resolution) {
        Map<String, Object> ref = new LinkedHashMap<>();
        ref.put("id", id); ref.put("name", name); ref.put("resolution", resolution);
        return ref;
    }

    /** A reference cell {negated, refs[]} over ids; the name is a synthetic label, never compared. */
    private static Map<String, Object> refs(String... ids) {
        List<Object> list = new ArrayList<>();
        for (String id : ids) list.add(ref(id, "NET-SYN-" + id.substring(id.length() - 2), "NAME_AT_CAPTURE"));
        return cell(false, list);
    }

    private static Map<String, Object> cell(boolean negated, List<Object> refs) {
        Map<String, Object> cell = new LinkedHashMap<>();
        cell.put("negated", negated); cell.put("refs", refs);
        return cell;
    }

    /** The reference cells of one rule side. */
    private static Map<String, Object> side(Map<String, Object> source, Map<String, Object> service) {
        Map<String, Object> side = new LinkedHashMap<>();
        side.put("source", source); side.put("destination", refs(DST)); side.put("service", service);
        return side;
    }

    private static Map<String, Object> side(String... services) { return side(refs(SRC), refs(services)); }

    /** One listed row; {@code before} or {@code after} is null on an added or removed rule. */
    private static Map<String, Object> row(String revision, String type, Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("revisionId", revision); row.put("policyId", POLICY); row.put("observedAt", BATCH); row.put("changeType", type);
        row.put("vendor", "check_point"); row.put("identityFallback", false); row.put("container", "SECTION"); row.put("sectionName", "SECTION-SYN-A");
        row.put("contextStatus", "modified".equals(type) ? "REPLAYED" : null);
        List<Map<String, Object>> cells = new ArrayList<>();
        Set<String> names = new TreeSet<>();
        if (before != null) names.addAll(before.keySet());
        if (after != null) names.addAll(after.keySet());
        for (String name : names) cells.add(cellEntry(name, before == null ? null : before.get(name), after == null ? null : after.get(name)));
        cells.add(cellEntry("action", before == null ? null : "Accept", after == null ? null : "Accept"));
        cells.add(cellEntry("enabled", before == null ? null : true, after == null ? null : true));
        row.put("cells", cells);
        return row;
    }

    private static Map<String, Object> cellEntry(String name, Object before, Object after) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("cell", name); entry.put("before", before); entry.put("after", after); entry.put("fieldStatus", "CHANGED");
        return entry;
    }

    private static Map<String, Object> removed(String revision, String... services) { return row(revision, "removed", side(services), null); }
    private static Map<String, Object> added(String revision, String... services) { return row(revision, "added", null, side(services)); }
    private static Map<String, Object> modified(String revision, String[] before, String... after) { return row(revision, "modified", side(before), side(after)); }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(Map<String, Object> result) { return (List<Map<String, Object>>) result.get("items"); }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> counts(Map<String, Object> result) { return (Map<String, Object>) result.get("counts"); }

    @SuppressWarnings("unchecked")
    private static Map<String, String> cellStates(Map<String, Object> item) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map<String, Object> c : (List<Map<String, Object>>) item.get("cells")) out.put((String) c.get("cell"), (String) c.get("state"));
        return out;
    }

    // ------------------------------------------------------------------ the acceptance case and its mirror

    @Test void aRuleSplitIntoTwoNarrowerRulesIsOneHighSplit() {
        // Contract section 13: row 1 modified (narrowed), rows 2-3 added, hypothesis panel HIGH split.
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(
            modified("1", new String[] {S1, S2, S3}, S1), added("2", S2), added("3", S3)));
        assertEquals("EVALUATED", result.get("status"));
        assertEquals(PolicyChangeInvestigationHypotheses.LABEL, result.get("label"));
        assertEquals(1, items(result).size());
        var item = items(result).get(0);
        assertEquals("SPLIT", item.get("kind"));
        assertEquals("HIGH", item.get("confidence"));
        assertEquals(POLICY, item.get("policyId"));
        assertEquals(BATCH, item.get("batchObservedAt"));
        assertEquals(List.of("1"), item.get("fromRevisionIds"));
        assertEquals(List.of("2", "3"), item.get("toRevisionIds"));
        assertEquals(Map.of("source", "EXACT", "destination", "EXACT", "service", "EXACT", "application", "EXACT"), cellStates(item));
        assertEquals(1L, item.get("competingHypotheses"));
        assertEquals(false, item.get("nameDerivedIdentity"));
        assertNull(item.get("reason"));
        assertEquals(Map.of("candidateRows", 3L, "hypotheses", 1L, "notEvaluable", 0L, "rowsNotEvaluated", 0L), counts(result));
    }

    @Test void aRemovedRuleSplitIntoAddedRulesIsAHighSplit() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1), added("3", S2)));
        assertEquals(List.of("SPLIT"), items(result).stream().map(i -> i.get("kind")).toList());
        assertEquals("HIGH", items(result).get(0).get("confidence"));
    }

    @Test void rulesMergedIntoOneWiderRuleAreAHighMerge() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1), removed("2", S2), added("3", S1, S2)));
        assertEquals(1, items(result).size());
        var item = items(result).get(0);
        assertEquals("MERGE", item.get("kind"));
        assertEquals("HIGH", item.get("confidence"));
        assertEquals(List.of("1", "2"), item.get("fromRevisionIds"));
        assertEquals(List.of("3"), item.get("toRevisionIds"));
        assertTrue(cellStates(item).values().stream().allMatch("EXACT"::equals));
    }

    @Test void aModifiedWiderRuleCanBeTheMergeTarget() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S2), modified("2", new String[] {S1}, S1, S2)));
        assertEquals(1, items(result).size());
        assertEquals("MERGE", items(result).get(0).get("kind"));
        assertEquals("HIGH", items(result).get(0).get("confidence"));
    }

    @Test void aOneToOneReplacementIsNeverAHypothesis() {
        assertTrue(items(PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1), added("2", S1)))).isEmpty());
    }

    // ------------------------------------------------------------------ medium

    @Test void aSplitWhoseUnionDropsAReferenceIsMedium() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2, S3), added("2", S1), added("3", S2)));
        var item = items(result).get(0);
        assertEquals("SPLIT", item.get("kind"));
        assertEquals("MEDIUM", item.get("confidence"));
        assertEquals("REFS_DROPPED", cellStates(item).get("service"));
        assertEquals("EXACT", cellStates(item).get("source"));
    }

    @Test void aMergeWhoseTargetIntroducesAReferenceIsMedium() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1), removed("2", S2), added("3", S1, S2, S3)));
        var item = items(result).get(0);
        assertEquals("MERGE", item.get("kind"));
        assertEquals("MEDIUM", item.get("confidence"));
        assertEquals("REFS_INTRODUCED", cellStates(item).get("service"));
    }

    @Test void aPieceWithAReferenceOutsideTheSourceShowsNothing() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1, S3), added("3", S2)));
        // Only rule 3 is a subset of rule 1; one piece alone is no split.
        assertTrue(items(result).isEmpty());
    }

    // ------------------------------------------------------------------ false positives

    @Test void aNonDiscriminatingIdAloneCarriesNoHypothesis() {
        // Every id of the split also occurs in two rules of another section of the same batch: 5 rules, more than 3.
        Map<String, Object> other1 = removed("8", S1), other2 = removed("9", S1);
        for (Map<String, Object> r : List.of(other1, other2)) { r.put("sectionName", "SECTION-SYN-B"); }
        Map<String, Object> noise1 = removed("10", S2), noise2 = removed("11", S2);
        for (Map<String, Object> r : List.of(noise1, noise2)) { r.put("sectionName", "SECTION-SYN-B"); }
        var split = List.of(removed("1", S1, S2), added("2", S1), added("3", S2));
        assertEquals(1, items(PolicyChangeInvestigationHypotheses.evaluate(split)).size(), "control: the split shows without the noise");

        List<Map<String, Object>> rows = new ArrayList<>(split);
        rows.addAll(List.of(other1, other2, noise1, noise2));
        // Source and destination ids now occur in 7 rules, S1 and S2 in 4 each: nothing matched is discriminating.
        var result = PolicyChangeInvestigationHypotheses.evaluate(rows);
        assertTrue(items(result).stream().noneMatch(i -> "SPLIT".equals(i.get("kind"))), "no id of the split is discriminating");
    }

    @Test void oneDiscriminatingCellAmongCommonOnesStillCarriesTheHypothesis() {
        // Source and destination are common infrastructure ids (4 rules); the service ids are not.
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1), added("3", S2), removed("4", S3)));
        assertEquals(List.of("SPLIT"), items(result).stream().map(i -> i.get("kind")).toList());
    }

    @Test void oneRuleThatFitsTwoSplitsIsListedWithBothAndNoneIsPicked() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), removed("2", S1, S2), added("3", S1), added("4", S2)));
        assertEquals(2, items(result).size());
        for (var item : items(result)) {
            assertEquals("SPLIT", item.get("kind"));
            assertEquals(2L, item.get("competingHypotheses"));
            assertEquals(List.of("3", "4"), item.get("toRevisionIds"));
        }
        assertEquals(List.of(List.of("1"), List.of("2")), items(result).stream().map(i -> i.get("fromRevisionIds")).toList());
    }

    // ------------------------------------------------------------------ NOT_EVALUABLE

    private static void assertNotEvaluable(String reason, List<Map<String, Object>> rows) {
        var result = PolicyChangeInvestigationHypotheses.evaluate(rows);
        assertEquals(1, items(result).size(), reason);
        var item = items(result).get(0);
        assertEquals("NOT_EVALUABLE", item.get("kind"));
        assertNull(item.get("confidence"));
        assertEquals(reason, item.get("reason"));
        assertEquals(List.of(), item.get("cells"));
        assertEquals(1L, counts(result).get("notEvaluable"));
        assertEquals(0L, counts(result).get("hypotheses"));
    }

    @Test void aNegatedCellIsNotEvaluable() {
        var r = removed("1", S1, S2);
        r.put("cells", withCell(r, "source", cell(true, List.of(ref(SRC, "NET-SYN-10", "NAME_AT_CAPTURE")))));
        assertNotEvaluable("NEGATED_CELL", List.of(r, added("2", S1), added("3", S2)));
    }

    @Test void anAnyCellIsNotEvaluable() {
        var r = removed("1", S1, S2);
        r.put("cells", withCell(r, "source", cell(false, List.of(ref("any", "Any", "NAME_AT_CAPTURE")))));
        assertNotEvaluable("ANY_CELL", List.of(r, added("2", S1), added("3", S2)));
    }

    @Test void aNameFallbackRuleIsNotEvaluable() {
        var r = removed("1", S1, S2);
        r.put("identityFallback", true);
        assertNotEvaluable("NAME_FALLBACK_RULE", List.of(r, added("2", S1), added("3", S2)));
    }

    @Test void aPaloAltoSynthesizedLiteralIsNotEvaluable() {
        var r = removed("1", S1, S2);
        r.put("cells", withCell(r, "source", cell(false, List.of(ref("198.51.100.7", "198.51.100.7", "UNRESOLVED_AT_CAPTURE")))));
        var a2 = added("2", S1);
        var a3 = added("3", S2);
        for (var row : List.of(r, a2, a3)) row.put("vendor", "palo_alto");
        assertNotEvaluable("SYNTHESIZED_LITERAL", List.of(r, a2, a3));
    }

    @Test void anUnresolvedCheckPointReferenceIsStillComparedById() {
        var r = removed("1", S1, S2);
        r.put("cells", withCell(r, "source", cell(false, List.of(ref(SRC, "Unresolved object", "UNRESOLVED_AT_CAPTURE")))));
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of(r, added("2", S1), added("3", S2)));
        assertEquals(List.of("SPLIT"), items(result).stream().map(i -> i.get("kind")).toList());
    }

    @Test void anUnavailableOrInconsistentContextIsNotEvaluable() {
        for (String status : List.of("UNAVAILABLE", "INCONSISTENT")) {
            var r = modified("1", new String[] {S1, S2, S3}, S1);
            r.put("contextStatus", status);
            assertNotEvaluable("CONTEXT_UNAVAILABLE", List.of(r, added("2", S2), added("3", S3)));
        }
    }

    @Test void anUnavailableCoreCellIsNotEvaluable() {
        var r = modified("1", new String[] {S1, S2, S3}, S1);
        @SuppressWarnings("unchecked") var cells = (List<Map<String, Object>>) r.get("cells");
        cells.stream().filter(c -> "destination".equals(c.get("cell"))).forEach(c -> { c.put("before", null); c.put("after", null); c.put("fieldStatus", "UNAVAILABLE"); });
        assertNotEvaluable("CONTEXT_UNAVAILABLE", List.of(r, added("2", S2), added("3", S3)));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> withCell(Map<String, Object> row, String cell, Object value) {
        List<Map<String, Object>> cells = new ArrayList<>((List<Map<String, Object>>) row.get("cells"));
        cells.replaceAll(c -> cell.equals(c.get("cell")) ? cellEntry(cell, c.get("before") == null ? null : value, c.get("after") == null ? null : value) : c);
        return cells;
    }

    // ------------------------------------------------------------------ grouping, budget, identifiers

    @Test void rowsOfAnotherBatchOrAnotherSectionNeverCombine() {
        var otherBatch = added("3", S2);
        otherBatch.put("observedAt", "2026-06-01T12:00:00Z");
        assertTrue(items(PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1), otherBatch))).isEmpty());

        var otherSection = added("3", S2);
        otherSection.put("sectionName", "SECTION-SYN-B");
        assertTrue(items(PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1), otherSection))).isEmpty());

        var otherParent = added("3", S2);
        otherParent.put("_parentRuleId", "parent-rule-id");
        assertTrue(items(PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1), otherParent))).isEmpty());

        var otherPolicy = added("3", S2);
        otherPolicy.put("policyId", "policy-b-id");
        assertTrue(items(PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", S1, S2), added("2", S1), otherPolicy))).isEmpty());
    }

    @Test void moreThanTwoHundredCandidateRowsInOneBatchAreNotEvaluated() {
        List<Map<String, Object>> rows = new ArrayList<>();
        rows.add(removed("1", S1, S2));
        rows.add(added("2", S1));
        rows.add(added("3", S2));
        for (int i = 4; i <= 201; i++) rows.add(removed(String.valueOf(i), id(String.format("%012d", 1000 + i))));
        assertEquals(201, rows.size());
        var result = PolicyChangeInvestigationHypotheses.evaluate(rows);
        assertEquals("NOT_EVALUATED_BUDGET", result.get("status"));
        assertTrue(items(result).isEmpty());
        assertEquals(201L, counts(result).get("candidateRows"));
        assertEquals(201L, counts(result).get("rowsNotEvaluated"));

        rows.remove(rows.size() - 1);
        assertEquals("EVALUATED", PolicyChangeInvestigationHypotheses.evaluate(rows).get("status"), "200 rows are within the budget");
    }

    @Test void aSmallBatchIsStillEvaluatedBesideAnOverBudgetOne() {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = 1; i <= 201; i++) rows.add(removed(String.valueOf(i), id(String.format("%012d", 1000 + i))));
        for (var r : List.of(removed("301", S1, S2), added("302", S1), added("303", S2))) { r.put("policyId", "policy-b-id"); rows.add(r); }
        var result = PolicyChangeInvestigationHypotheses.evaluate(rows);
        assertEquals("NOT_EVALUATED_BUDGET", result.get("status"));
        assertEquals(1, items(result).size());
        assertEquals("policy-b-id", items(result).get(0).get("policyId"));
        assertEquals(201L, counts(result).get("rowsNotEvaluated"), "counts say how many rows were not evaluated");
    }

    @Test void idsThatDifferOnlyByCaseOrWhitespaceNeverMatch() {
        String s1 = id("00000000abcd"), s2 = id("00000000dcba");
        assertNotEquals(s1, s1.toUpperCase(Locale.ROOT));
        var cased = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", s1, s2), added("2", s1.toUpperCase(Locale.ROOT)), added("3", s2)));
        assertTrue(items(cased).isEmpty(), "a case difference is a different id");
        var padded = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", s1, s2), added("2", s1), added("3", " " + s2)));
        assertTrue(items(padded).isEmpty(), "surrounding whitespace is a different id");
        var exact = PolicyChangeInvestigationHypotheses.evaluate(List.of(removed("1", s1, s2), added("2", s1), added("3", s2)));
        assertEquals(1, items(exact).size(), "control: the same ids match");
    }

    @Test void aPaloAltoItemSaysItsObjectIdentityIsNameDerived() {
        var rows = List.of(removed("1", S1, S2), added("2", S1), added("3", S2));
        rows.forEach(r -> r.put("vendor", "palo_alto"));
        var item = items(PolicyChangeInvestigationHypotheses.evaluate(rows)).get(0);
        assertEquals("SPLIT", item.get("kind"));
        assertEquals(true, item.get("nameDerivedIdentity"));
    }

    @Test void theOutputCarriesNoNamesAndIsDeterministic() throws Exception {
        var rows = List.of(modified("1", new String[] {S1, S2, S3}, S1), added("2", S2), added("3", S3));
        String json = new ObjectMapper().writeValueAsString(PolicyChangeInvestigationHypotheses.evaluate(rows));
        assertFalse(json.contains("NET-SYN"), "no reference name appears in the hypotheses");
        assertFalse(json.contains("SECTION-SYN"), "no section name appears in the hypotheses");
        assertEquals(json, new ObjectMapper().writeValueAsString(PolicyChangeInvestigationHypotheses.evaluate(rows)));
    }

    @Test void noRowsGiveAnEmptyEvaluatedPanel() {
        var result = PolicyChangeInvestigationHypotheses.evaluate(List.of());
        assertEquals("EVALUATED", result.get("status"));
        assertTrue(items(result).isEmpty());
        assertEquals(Map.of("candidateRows", 0L, "hypotheses", 0L, "notEvaluable", 0L, "rowsNotEvaluated", 0L), counts(result));
    }
}

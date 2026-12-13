package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.export.CsvGuardCases;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The hygiene CSV names each rule by the one rule label (number, then name, else comment, else the number alone) and ends with the
 * rule's time status and expiring flag (PI amendment 2026-12-09 section 9 item 1) and the end and state of each stored schedule
 * (empty here: the synthetic rules carry no schedule). Synthetic snapshot; the assessments are injected
 * so each time status is known in advance and nothing reads the clock.
 */
class PolicyHygieneCsvLabelTest {

    private static final String ORIGINAL_NINE = "Rule,Number,Class,Severity,Evidence,Covering rule,Counter window,Hit source,Collected at";
    private static final String COLLECTED = "2026-10-09T12:00:00Z";

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private static Rule rule(String id, int number, String name, String comment) {
        var base = PolicyHygieneTest.rule("r1", "host", "port", "allow", true);
        return new Rule(id, "uuid-" + id, number, name, true, base.source(), base.destination(), base.service(), base.application(),
            base.action(), base.log(), comment, Map.of());
    }

    private static PolicyHygiene.Assessment assessment(String timeStatus, boolean expiring, String evidence) {
        return new PolicyHygiene.Assessment("UNKNOWN", "reason", "r-cover-1",
            List.of(new PolicyHygiene.Finding("expired", "LOW", evidence)),
            PolicyRuleMetrics.permissiveness("Unknown", List.of(), 0), timeStatus, expiring, "unknown", "device", COLLECTED);
    }

    private List<List<String>> records(List<Rule> rules, Map<String, PolicyHygiene.Assessment> assessments, boolean masked) {
        var service = new PolicyQueryService(mock(TransactionBoundary.class), new ObjectMapper(), names);
        service.setHygieneComputer((snap, days, now) -> new PolicyHygiene.Result(new HashMap<>(assessments), false));
        PolicySnapshot snapshot = PolicyHygieneTest.snapshot(rules, PolicyHygieneTest.objects());
        return CsvGuardCases.readRecords(new String(service.hygieneCsv(snapshot, "", "", 90, masked), StandardCharsets.UTF_8));
    }

    private static Map<String, PolicyHygiene.Assessment> same(List<Rule> rules) {
        Map<String, PolicyHygiene.Assessment> out = new HashMap<>();
        rules.forEach(r -> out.put(r.id(), assessment("always", false, "Stored schedule has expired.")));
        return out;
    }

    @Test
    void theRuleColumnIsTheOneLabel() {
        var rules = List.of(rule("a", 1, "FW-TANGO-04 allow web", "a comment"), rule("b", 2, "", "FW-TANGO-04 comment only"),
            rule("c", 3, "   ", "  "), rule("d", 4, null, null));
        var rows = records(rules, same(rules), false);
        assertEquals(5, rows.size());
        assertEquals("1 · FW-TANGO-04 allow web", rows.get(1).get(0));
        assertEquals("2 · FW-TANGO-04 comment only", rows.get(2).get(0));
        assertEquals("3", rows.get(3).get(0));
        assertEquals("4", rows.get(4).get(0));
        for (int i = 1; i < rows.size(); i++) {
            assertEquals(String.valueOf(i), rows.get(i).get(1), "the Number column keeps its place");
            assertFalse(rows.get(i).get(0).toLowerCase().contains("unnamed"), "no placeholder word");
        }
    }

    @Test
    void aMaskedCallerGetsTheProjectionsWordsAndNeverTheStoredText() {
        var rules = List.of(rule("a", 7, "RAW-NAME-MARKER", "RAW-COMMENT-MARKER"), rule("b", 8, "", "RAW-COMMENT-MARKER"), rule("c", 9, "", ""));
        var rows = records(rules, same(rules), true);
        String maskedName = String.valueOf(((Map<?, ?>) PolicyPrivacy.mask(Map.<String, Object>of("name", "RAW-NAME-MARKER", "number", 7), "", names, ips)).get("name"));
        assertEquals("7 · " + maskedName, rows.get(1).get(0));
        assertEquals("8 · Withheld in AIView", rows.get(2).get(0), "a comment is withheld for a masked caller, never shown");
        assertEquals("9", rows.get(3).get(0), "no name and no comment stays the bare number, with no masked placeholder");
        String all = rows.toString();
        assertFalse(all.contains("RAW-NAME-MARKER"));
        assertFalse(all.contains("RAW-COMMENT-MARKER"));
    }

    @Test
    void theTwoNewTrailingColumnsCarryTheAssessmentsTimeStatusAndExpiringFlag() {
        var rules = List.of(rule("a", 1, "expired rule", ""), rule("b", 2, "expiring rule", ""), rule("c", 3, "no schedule rule", ""));
        Map<String, PolicyHygiene.Assessment> assessments = new HashMap<>();
        assessments.put("a", assessment("expired", false, "Stored schedule has expired."));
        assessments.put("b", assessment("active", true, "Stored schedule is expiring."));
        assessments.put("c", assessment("always", false, "Stored schedule has expired."));
        for (boolean masked : new boolean[] {false, true}) {
            var rows = records(rules, assessments, masked);
            assertEquals(ORIGINAL_NINE + ",Time status,Expiring,Schedule end,Schedule state,Schedule days left,Schedule time zone known,Schedule evaluated at,Schedule recurring", String.join(",", rows.get(0)));
            assertEquals(17, rows.get(0).size());
            assertEquals(List.of("expired", "false"), rows.get(1).subList(9, 11));
            assertEquals(List.of("active", "true"), rows.get(2).subList(9, 11));
            assertEquals(List.of("always", "false"), rows.get(3).subList(9, 11), "the assessment's own word for a rule with no schedule; never a guessed active");
            for (int i = 1; i <= 3; i++) {
                assertEquals(String.valueOf(i), rows.get(i).get(1));
                assertEquals(COLLECTED, rows.get(i).get(8));
            }
        }
    }

    @Test
    void theTimeCellsStayEmptyWhenTheAssessmentHasNoWordForThem() {
        var rules = List.of(rule("a", 1, "rule", ""));
        Map<String, PolicyHygiene.Assessment> assessments = new HashMap<>();
        assessments.put("a", assessment(null, false, "Stored schedule has expired."));
        var rows = records(rules, assessments, false);
        assertEquals("", rows.get(1).get(9));
    }

    @Test
    void theFormulaGuardStillAppliesToTheEvidenceAndTheLabelStaysVerbatim() {
        var rules = List.of(rule("a", 5, "=HYPERLINK(\"http://192.0.2.1/x\")", ""));
        Map<String, PolicyHygiene.Assessment> assessments = new HashMap<>();
        assessments.put("a", assessment("expired", false, "=HYPERLINK(\"http://192.0.2.1/y\")"));
        var rows = records(rules, assessments, false);
        // The label starts with the rule number, so no cell of the Rule column can begin with a formula character.
        assertEquals("5 · =HYPERLINK(\"http://192.0.2.1/x\")", rows.get(1).get(0));
        assertTrue(rows.get(1).get(4).startsWith("'="), "the evidence cell is still escaped");
    }
}

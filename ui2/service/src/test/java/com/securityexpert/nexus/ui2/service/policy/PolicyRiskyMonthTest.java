package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Capture;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Change;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Due;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Month;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.NewRule;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.RuleRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Written;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;

/**
 * Monthly risky rules without a database: the month boundary, what the writer writes and leaves out, the five marks that count, every
 * "why", the not comparable cases, the AIView projection and the Excel file. Synthetic data only.
 */
class PolicyRiskyMonthTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Instant T1 = Instant.parse("2026-11-20T06:00:00Z"), T2 = Instant.parse("2026-12-20T06:00:00Z");
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

    private static RuleRow row(String key, int number, List<String> marks, List<String> unknown) {
        return new RuleRow(key, key, "r" + number, "u" + number, number, "RULE-TEST-" + number, "OBJ-SECTION-1", marks, unknown,
            List.of("ANY"), List.of("any"), List.of("OBJ-HOST-1"), List.of("host"), List.of("OBJ-SVC-1"), List.of("service-tcp"), 0, 0, 0, List.of());
    }

    @Test void theMonthEndsAtMidnightGmtPlusThree() {
        assertEquals(YearMonth.of(2026, 12), PolicyRiskyMonthWriter.monthOf(Instant.parse("2026-12-31T20:59:59Z")));
        assertEquals(YearMonth.of(2027, 1), PolicyRiskyMonthWriter.monthOf(Instant.parse("2026-12-31T21:00:00Z")));
    }

    // ------------------------------------------------------------------ the writer

    private static PolicySnapshot snapshot(List<PolicySnapshot.CollectionFailure> failures) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        objects.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        objects.put("h1", new PolicyObject("h1", "OBJ-HOST-1", "host", List.of(), List.of("ipv4-address: 192.0.2.1"), "RESOLVED"));
        objects.put("tel", new PolicyObject("tel", "OBJ-SVC-23", "service-tcp", List.of(), List.of("protocol: tcp", "port: 23"), "RESOLVED"));
        var one = new Cell(List.of("h1"), false);
        var rules = List.of(
            new Rule("r1", "u1", 1, "RULE-TEST-1", true, new Cell(List.of("any"), false), one, new Cell(List.of("tel"), false), new Cell(List.of(), false), "Accept", "Log", "", Map.of()),
            // Only the high-risk service: stored, never counted or shown.
            new Rule("r2", "u2", 2, "RULE-TEST-2", true, one, one, new Cell(List.of("tel"), false), new Cell(List.of(), false), "Accept", "Log", "", Map.of()));
        var metadata = new PolicySnapshot.Metadata("policy-1", "mgr", "MGR-BRAVO-01", "CP", "dom", "DOM-TANGO-1", "POL-ALPHA-1", T2.toString(), "a", List.of());
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("s", "OBJ-SECTION-1", "CP access layer", null, rules)), objects, failures);
    }

    private static final class Fake implements PolicyRiskyMonthWriter.Store, PolicyRiskyMonthWriter.Engine {
        final PolicySnapshot snapshot;
        final List<Month> written = new ArrayList<>();
        final List<NewRule> rules = new ArrayList<>();
        LocalDate pruned;
        Fake(PolicySnapshot snapshot) { this.snapshot = snapshot; }
        @Override public List<Due> due(Collection<String> vendors, Instant since, int version) { return List.of(new Due("policy-1", T2)); }
        @Override public Written write(Month month, List<NewRule> list) { written.add(month); rules.addAll(list); return Written.WRITTEN; }
        @Override public int prune(LocalDate oldestKept) { pruned = oldestKept; return 0; }
        @Override public Optional<PolicySnapshot> find(String id) { return Optional.of(snapshot); }
        @Override public PolicyQueryService.MonthlyRisk risk(PolicySnapshot s) {
            return new PolicyQueryService.MonthlyRisk(s, PolicyRiskyRules.evaluate(s,
                rule -> PolicyRuleMetrics.permissiveness(rule, s.objects(), new int[]{PolicyRuleMetrics.RULE_BUDGET}, "CP"), (rule, verdict) -> -1));
        }
    }

    private static PolicyRiskyMonthWriter writer(Fake fake) {
        return new PolicyRiskyMonthWriter(fake, fake, new PolicyBackgroundLock(), Clock.fixed(T2, ZoneOffset.UTC));
    }

    @Test void anIncompleteOrPendingCollectionWritesNothing() {
        for (String reason : List.of("POLICY_PAGE_FAILED", "COLLECTION_PENDING")) {
            var fake = new Fake(snapshot(List.of(new PolicySnapshot.CollectionFailure("layer-lost", reason))));
            var writer = writer(fake);
            assertEquals(PolicyRiskyMonthWriter.Outcome.INCOMPLETE_SKIPPED, writer.runOnce());
            assertEquals(PolicyRiskyMonthWriter.Outcome.IDLE, writer.runOnce());
            assertEquals(List.of(), fake.written);
        }
    }

    @Test void theHighRiskServiceIsStoredAndNeitherCountedNorShown() {
        var fake = new Fake(snapshot(List.of()));
        assertEquals(PolicyRiskyMonthWriter.Outcome.WRITTEN, writer(fake).runOnce());
        assertEquals(LocalDate.parse("2025-01-01"), fake.pruned);
        var month = fake.written.get(0);
        assertEquals(LocalDate.parse("2026-12-01"), month.month());
        assertEquals(1, month.risky());
        assertEquals(2, month.highRiskService());
        assertEquals(2, fake.rules.size());
        assertTrue(fake.rules.get(1).marks().equals(List.of("HIGH_RISK_SERVICE")));
        assertEquals(List.of(), PolicyRiskyMonthReader.counted(fake.rules.get(1).marks()));
        var high = row("uuid:u2", 2, List.of("HIGH_RISK_SERVICE"), List.of());
        assertEquals(List.of(), PolicyRiskyMonthReader.compare(List.of(high), List.of(high)));
    }

    // ------------------------------------------------------------------ compare and why

    @Test void whatCameInWentOutAndStayedWithEvaluabilityApart() {
        var any = List.of("ANY_SOURCE");
        var previous = List.of(row("a", 1, any, List.of()), row("b", 2, any, List.of()), row("c", 3, any, List.of()),
            row("d", 4, List.of(), any));
        var current = List.of(row("a", 1, any, List.of()), row("c", 3, List.of(), any), row("d", 4, any, List.of()), row("e", 5, any, List.of()));
        Map<String, String> out = new TreeMap<>();
        for (var c : PolicyRiskyMonthReader.compare(previous, current)) out.put(c.row().matchKey(), c.change() + " " + c.evaluability());
        assertEquals(Map.of("a", "STAYED null", "b", "REMOVED null", "c", "REMOVED NOT_EVALUABLE", "d", "ADDED NOW_EVALUABLE", "e", "ADDED null"), out);
    }

    private static Change change(String type, String changes) { return new Change("uuid:u1", type, T2, T2, changes); }

    private static String field(String name, String before, String after) {
        return "[{\"field\":\"" + name + "\",\"before\":" + before + ",\"after\":" + after + "}]";
    }

    private static String why(String change, boolean proven, Change... rows) {
        return PolicyRiskyMonthReader.why(change, List.of(rows), proven, JSON).word();
    }

    @Test void everyReasonComesFromTheHistory() {
        assertEquals("NEW_RULE", why("ADDED", true, change("added", "[]")));
        assertEquals("ENABLED", why("ADDED", true, change("modified", field("enabled", "false", "true"))));
        assertEquals("DISABLED", why("REMOVED", true, change("modified", field("enabled", "true", "false"))));
        assertEquals("DELETED", why("REMOVED", true, change("removed", "[]")));
        for (String name : List.of("source", "destination", "service", "application", "action")) {
            assertEquals("WIDENED", why("ADDED", true, change("modified", field(name, "1", "2"))));
            assertEquals("NARROWED", why("REMOVED", true, change("modified", field(name, "1", "2"))));
        }
        assertEquals("WIDENED", why("ADDED", true, change("modified", field("extras", "{\"source-user\":[\"a\"]}", "{}"))));
        // Nothing of what the rule matches changed: an object did, but only when the history is proven whole.
        assertEquals("OBJECT_CHANGED", why("ADDED", true));
        assertEquals("OBJECT_CHANGED", why("REMOVED", true, change("modified", field("name", "\"a\"", "\"b\""))));
        assertEquals("UNKNOWN", why("ADDED", false));
        assertEquals("UNKNOWN", why("ADDED", true, change("modified", "not json")));
    }

    @Test void anUnchangedRuleIsProvenOnlyByAWholeHistory() {
        var start = new Capture(T1, "FIRST_CAPTURE", 0, 0, List.of());
        var end = new Capture(T2, "DIFFED", 0, 0, List.of());
        assertTrue(PolicyRiskyMonthReader.unchangedIsProven("uuid:u1", List.of(start, end), T1, T2));
        assertFalse(PolicyRiskyMonthReader.unchangedIsProven("uuid:u1", List.of(end), T1, T2));
        assertFalse(PolicyRiskyMonthReader.unchangedIsProven("uuid:u1", List.of(start), T1, T2));
        assertFalse(PolicyRiskyMonthReader.unchangedIsProven("uuid:u1", List.of(start, new Capture(T2, "DIFFED", 1, 1, List.of("uuid:u1"))), T1, T2));
        assertFalse(PolicyRiskyMonthReader.unchangedIsProven("name:[\"a\"]", List.of(start, new Capture(T2, "DIFFED", 1, 0, List.of())), T1, T2));
    }

    @Test void monthsThatCannotBeComparedSayWhy() {
        var one = new Month("p", LocalDate.parse("2026-12-01"), T2, "READ", 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        var other = new Month("p", LocalDate.parse("2026-11-01"), T1, "REBUILT", 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        assertEquals("NOT_READ", PolicyRiskyMonthReader.reason(null, one));
        assertEquals("NOT_READ", PolicyRiskyMonthReader.reason(null, null));
        assertEquals("NO_PREVIOUS", PolicyRiskyMonthReader.reason(one, null));
        assertEquals("DEFINITION_CHANGED", PolicyRiskyMonthReader.reason(one, other));
        assertNull(PolicyRiskyMonthReader.reason(one, one));
    }

    // ------------------------------------------------------------------ masking and the file

    private static Map<String, Object> answer(String change) {
        Map<String, Object> rule = new LinkedHashMap<>();
        rule.put("ruleId", "r1");
        rule.put("uid", "SECRET-UID");
        rule.put("number", 1);
        rule.put("name", "SECRET-RULE");
        rule.put("section", "SECRET-SECTION");
        rule.put("source", List.of(new PolicyRiskyMonthName("SECRET-OBJECT", "host", true)));
        rule.put("destination", List.of(new PolicyRiskyMonthName("ANY", "any", false)));
        rule.put("service", List.of(new PolicyRiskyMonthName("SECRET-SVC", "service-tcp", false)));
        rule.put("more", Map.of("source", 2, "destination", 0, "service", 0));
        rule.put("marks", List.of("ANY_DESTINATION"));
        rule.put("previousMarks", List.of());
        rule.put("change", change);
        rule.put("why", "NEW_RULE");
        rule.put("changedAt", T2.toString());
        rule.put("unplanned", "SECRET-EXTRA");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("month", "2026-12");
        body.put("previousMonth", "2026-11");
        body.put("policyId", "policy-1");
        body.put("name", "SECRET-POLICY");
        body.put("comparable", true);
        body.put("reason", null);
        body.put("rules", List.of(rule));
        return body;
    }

    private static Map<String, Object> overview() {
        Map<String, Object> policy = new LinkedHashMap<>();
        policy.put("policyId", "policy-1");
        policy.put("name", "SECRET-POLICY");
        policy.put("vendor", "CP");
        policy.put("containerName", "SECRET-DOMAIN");
        policy.put("current", Map.of("collectedAt", T2.toString(), "basis", "READ", "risky", 1, "counts", Map.of("ANY_DESTINATION", 1),
            "assessed", 1, "notAssessed", 0, "notEvaluable", 0));
        policy.put("previous", null);
        policy.put("added", 1);
        policy.put("removed", 0);
        policy.put("evaluableChanged", 0);
        policy.put("comparable", true);
        policy.put("reason", null);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("month", "2026-12");
        body.put("previousMonth", "2026-11");
        body.put("months", List.of("2026-12"));
        body.put("open", true);
        body.put("marks", PolicyRiskyMonthReader.MARKS);
        body.put("totals", Map.of("current", 1));
        body.put("policies", List.of(policy));
        return body;
    }

    @Test void theAiviewProjectionCarriesNoName() throws Exception {
        for (var body : List.of(answer("ADDED"), overview())) {
            String masked = JSON.writeValueAsString(PolicyPrivacy.mask(body, "", names, ips));
            assertFalse(masked.contains("SECRET"), masked);
            assertTrue(masked.contains("policy-1"));
        }
        var rule = (Map<?, ?>) ((List<?>) ((Map<?, ?>) PolicyPrivacy.mask(answer("ADDED"), "", names, ips)).get("rules")).get(0);
        assertTrue(String.valueOf(((List<?>) rule.get("source")).get(0)).startsWith("not "));
        assertEquals(List.of("ANY"), rule.get("destination"));
        // Unmasked, a name is its text on the wire.
        assertEquals("not SECRET-OBJECT", JSON.valueToTree(answer("ADDED")).path("rules").get(0).path("source").get(0).asText());
    }

    private static List<List<String>> sheet(byte[] file, String name) throws IOException {
        List<List<String>> rows = new ArrayList<>();
        try (var workbook = new XSSFWorkbook(new ByteArrayInputStream(file))) {
            for (var row : workbook.getSheet(name)) {
                List<String> cells = new ArrayList<>();
                for (var cell : row) cells.add(cell.toString());
                rows.add(cells);
            }
        }
        return rows;
    }

    @Test void theFileHoldsTheChangesForAllAndEveryRuleForChosenPolicies() throws Exception {
        var all = PolicyRiskyMonthXlsx.workbook(overview(), id -> answer("STAYED"), true, 100);
        assertEquals(1, sheet(all, "Rules").size(), "a rule that stayed is not listed for all policies");
        var chosen = sheet(PolicyRiskyMonthXlsx.workbook(overview(), id -> answer("STAYED"), false, 100), "Rules");
        assertEquals("SECRET-POLICY", chosen.get(1).get(0));
        assertEquals(2, sheet(all, "Policies").size());
        String masked = sheet(PolicyRiskyMonthXlsx.workbook(PolicyRiskyMonthPrivacy.mask(overview(), names),
            id -> PolicyRiskyMonthPrivacy.mask(answer("ADDED"), names), true, 100), "Rules").toString();
        assertFalse(masked.contains("SECRET"), masked);
    }

    @Test void theRowLimitIsStatedInTheFile() throws Exception {
        var two = new LinkedHashMap<>(answer("ADDED"));
        var rules = (List<?>) two.get("rules");
        two.put("rules", List.of(rules.get(0), rules.get(0), rules.get(0)));
        var rows = sheet(PolicyRiskyMonthXlsx.workbook(overview(), id -> two, true, 1), "Rules");
        assertEquals(3, rows.size());
        assertEquals("Row limit of 1 rules reached: 2 more rules are not in this file. Choose fewer policies.", rows.get(2).get(0));
    }
}

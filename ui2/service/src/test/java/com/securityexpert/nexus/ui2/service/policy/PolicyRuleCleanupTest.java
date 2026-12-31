package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleCleanupRepository.Event;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Entry;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Kind;
import com.securityexpert.nexus.ui2.service.policy.PolicyRuleCleanup.Period;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.io.ByteArrayInputStream;
import java.time.Instant;
import java.util.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;

/** The meaning of the Rule cleanup report, its AIView projection and its Excel file. Synthetic data only. */
class PolicyRuleCleanupTest {
    // 31 December 2026 in GMT+3.
    private static final Period DAY = Period.parse("2026-12-30T21:00:00Z", "2026-12-31T21:00:00Z");
    private long revision;

    private Event event(String rule, String type, String at, Boolean before, Boolean after) {
        Instant time = Instant.parse(at);
        return new Event("p", "uuid:" + rule, rule, ++revision, type, time, time, false, "synthetic-admin", before, after,
                "CP access layer", "Network", 1);
    }

    private static Map<String, Entry> byRule(List<Entry> entries) {
        var out = new HashMap<String, Entry>();
        entries.forEach(e -> out.put(e.event().ruleId(), e));
        assertEquals(entries.size(), out.size(), "a rule is listed once");
        return out;
    }

    @Test void theNetStateOfARuleCounts() {
        String a = "2026-12-31T01:00:00Z", b = "2026-12-31T02:00:00Z";
        var found = byRule(PolicyRuleCleanup.classify(List.of(
                event("off", "modified", a, true, false),
                event("on-again", "modified", a, true, false), event("on-again", "modified", b, false, true),
                event("was-off", "modified", a, false, true),
                event("gone", "removed", a, true, null),
                event("off-gone", "modified", a, true, false), event("off-gone", "removed", b, false, null),
                event("long-off-gone", "removed", a, false, null),
                event("brief", "added", a, null, true), event("brief", "removed", b, true, null),
                event("born-off", "added", a, null, false),
                event("born-then-off", "added", a, null, true), event("born-then-off", "modified", b, true, false),
                event("on-off-on-off", "modified", a, false, true), event("on-off-on-off", "modified", b, true, false)), DAY));
        assertEquals(Kind.DISABLED, found.get("off").kind());
        assertEquals(Kind.ENABLED_AGAIN, found.get("on-again").kind());
        assertEquals(Kind.ENABLED_AGAIN, found.get("was-off").kind());
        assertEquals(Kind.DELETED, found.get("gone").kind());
        assertFalse(found.get("gone").disabledBefore());
        assertEquals(Kind.DELETED, found.get("off-gone").kind());
        assertTrue(found.get("off-gone").disabledBefore());
        assertEquals(Instant.parse(a), found.get("off-gone").disabledSince());
        assertTrue(found.get("long-off-gone").disabledBefore());
        assertNull(found.get("long-off-gone").disabledSince());
        assertTrue(found.get("brief").createdInPeriod());
        assertFalse(found.get("brief").inShare());
        assertTrue(found.get("gone").inShare());
        assertFalse(found.containsKey("born-off"));
        assertFalse(found.containsKey("born-then-off"));
        assertFalse(found.containsKey("on-off-on-off"), "disabled at the start and at the end is no change");
    }

    @Test void aDayBeginsAndEndsAtMidnightGmtPlusThree() {
        var found = byRule(PolicyRuleCleanup.classify(List.of(
                event("first-instant", "modified", "2026-12-30T21:00:00Z", true, false),
                event("evening-before", "modified", "2026-12-30T20:59:59Z", true, false),
                event("next-day", "modified", "2026-12-31T21:00:00Z", true, false)), DAY));
        assertEquals(Set.of("first-instant"), found.keySet());
    }

    @Test void aPeriodIsOrderedAndAtMost366Days() {
        assertDoesNotThrow(() -> Period.parse("2028-01-01T00:00:00+03:00", "2029-01-01T00:00:00+03:00"));
        for (String[] bad : List.of(new String[] {"", ""}, new String[] {"2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z"},
                new String[] {"2026-01-01T00:00:00Z", "2027-01-03T00:00:00Z"}, new String[] {"yesterday", "2026-12-01T00:00:00Z"}))
            assertThrows(IllegalArgumentException.class, () -> Period.parse(bad[0], bad[1]));
    }

    @Test void theTotalAtTheStartAndTheShare() {
        var events = List.of(event("new", "added", "2026-12-31T01:00:00Z", null, true),
                event("x", "removed", "2026-12-31T01:00:00Z", true, null), event("y", "removed", "2026-12-31T01:00:00Z", true, null));
        assertEquals(11, PolicyRuleCleanup.rulesAtStart(10, events));
        assertNull(PolicyRuleCleanup.rulesAtStart(null, events));
        assertEquals(14.3, PolicyRuleCleanup.share(1, 7));
        assertNull(PolicyRuleCleanup.share(0, 0));
        assertNull(PolicyRuleCleanup.share(1, null));
    }

    @Test void natRulesAreLeftOut() {
        var cp = new PolicySnapshot.Metadata("p", "m", "MGR-BRAVO-01", "CP", "d", "DOM-TANGO", "POL-ALPHA", "2026-12-01T00:00:00Z", "a",
                List.of(), null, List.of());
        var pan = new PolicySnapshot.Metadata("q", "m", "MGR-BRAVO-01", "PAN", "d", "DOM-TANGO", "POL-BRAVO", "2026-12-01T00:00:00Z", "a",
                List.of(), null, List.of());
        Instant at = Instant.parse("2026-12-31T01:00:00Z");
        var cpNat = new Event("p", "uuid:n", "n", 1, "modified", at, at, false, null, true, false, "CP NAT rulebase", "NAT", 1);
        var panNat = new Event("q", "uuid:n", "n", 2, "modified", at, at, true, null, true, false, "device-group", PolicySnapshot.PAN_PRE_NAT, 1);
        var unknown = new Event("p", "uuid:n", "n", 3, "modified", at, at, false, null, true, false, null, null, null);
        assertFalse(PolicyRuleCleanup.security(cp, cpNat));
        assertFalse(PolicyRuleCleanup.security(pan, panNat));
        assertTrue(PolicyRuleCleanup.security(cp, unknown));
    }

    @Test void aiViewGetsPseudonymsAndNoComment() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var row = new LinkedHashMap<String, Object>();
        row.put("policyId", "opaque-1"); row.put("policyName", "POL-ALPHA"); row.put("ruleId", "r1"); row.put("uid", "uid-secret");
        row.put("name", "RULE-TEST"); row.put("section", "OBJ-SECTION"); row.put("kind", "DELETED"); row.put("by", "synthetic-admin");
        row.put("comment", "a private note"); row.put("at", "2026-12-31T01:00:00Z"); row.put("atSource", "READ");
        row.put("source", Map.of("names", List.of("OBJ-HOST-1", "Any"), "more", 3, "negated", false));
        row.put("surprise", "OBJ-SURPRISE");
        var body = new LinkedHashMap<String, Object>(Map.of("cleanupView", "rules", "rows", List.of(row), "total", 1,
                "counts", Map.of("DELETED", 1)));
        String masked = String.valueOf(PolicyPrivacy.mask(body, "", names, ips));
        for (String secret : List.of("POL-ALPHA", "uid-secret", "RULE-TEST", "OBJ-SECTION", "synthetic-admin", "private note", "OBJ-HOST-1", "SURPRISE"))
            assertFalse(masked.contains(secret), secret + " in " + masked);
        for (String kept : List.of("opaque-1", "DELETED", "2026-12-31T01:00:00Z", "READ", "ANY", "more=3", "total=1"))
            assertTrue(masked.contains(kept), kept + " missing in " + masked);

        var summary = new LinkedHashMap<String, Object>(Map.of("cleanupView", "policies", "totals", Map.of("policies", 1, "disabled", 2),
                "policies", List.of(Map.of("policyId", "opaque-1", "name", "POL-ALPHA", "containerName", "DOM-TANGO", "reason", "NOT_READ_SINCE"))));
        String second = String.valueOf(PolicyPrivacy.mask(summary, "", names, ips));
        assertFalse(second.contains("POL-ALPHA"), second);
        assertFalse(second.contains("DOM-TANGO"), second);
        assertTrue(second.contains("NOT_READ_SINCE") && second.contains("policies=1"), second);
    }

    @Test void theExcelFileNamesItsRowLimit() throws Exception {
        var summary = Map.of("from", "a", "to", "b",
                "policies", List.of(Map.of("name", "POL-ALPHA", "vendor", "CP", "disabled", 3)),
                "totals", Map.of("disabled", 3, "differentRules", 3));
        Map<String, Object> rule = Map.of("policyName", "POL-ALPHA", "kind", "DISABLED", "name", "=RULE",
                "source", Map.of("names", List.of("OBJ-1", "OBJ-2"), "negated", false));
        byte[] file = PolicyRuleCleanupXlsx.workbook(summary, List.of("p"), 3, id -> List.of(rule, rule, rule), 2);
        try (var book = new XSSFWorkbook(new ByteArrayInputStream(file))) {
            var policies = book.getSheet("Policies");
            assertEquals("not known", policies.getRow(1).getCell(3).getStringCellValue());
            assertEquals("Total", policies.getRow(2).getCell(0).getStringCellValue());
            var rules = book.getSheet("Rules");
            assertEquals("OBJ-1; OBJ-2", rules.getRow(1).getCell(12).getStringCellValue());
            assertNotEquals("=RULE", rules.getRow(1).getCell(3).getStringCellValue(), "formula guard");
            assertTrue(rules.getRow(3).getCell(0).getStringCellValue().startsWith("Row limit reached: 2 of 3"));
        }
    }
}

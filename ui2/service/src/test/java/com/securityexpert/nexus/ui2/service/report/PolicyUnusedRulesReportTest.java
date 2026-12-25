package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.IntStream;

import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.FirewallHits;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyPrivacy;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;

/** POL-01 over several policies (PO 2026-12-25): the unused-rule workbook. Synthetic snapshots; raw names are planted. */
class PolicyUnusedRulesReportTest {

    private static final Instant NOW = Instant.parse("2026-12-20T12:00:00Z");
    private static final Instant AT = NOW.minus(Duration.ofHours(2));
    private static final String RAW_POLICY = "synthetic-raw-" + "package", RAW_RULE = "synthetic-raw-" + "rule";
    private static final String RAW_ALPHA = "synthetic-raw-" + "dom-a", RAW_BRAVO = "synthetic-raw-" + "dom-b";
    private static final ReportBuilder.Caller RAW = new ReportBuilder.Caller(ProjectionMode.RAW, false, true, false, true);
    private static final ReportBuilder.Caller MASKED = new ReportBuilder.Caller(ProjectionMode.MASKED, false, true, false, false);

    private static final class Store implements PolicyProposalReportBuilder.Source {
        final Map<String, PolicySnapshot> snapshots = new LinkedHashMap<>();
        private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
        private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);

        @Override
        public boolean proposalExists(String proposalId) {
            return false;
        }

        @Override
        public boolean policyExists(String policyId) {
            return snapshots.containsKey(policyId);
        }

        @Override
        public Optional<Map<String, Object>> proposal(String proposalId) {
            return Optional.empty();
        }

        @Override
        public Optional<Map<String, Object>> facts(String policyId, int days, Set<String> types, int cap) {
            return Optional.empty();
        }

        @Override
        public Optional<PolicySnapshot> snapshot(String policyId) {
            return Optional.ofNullable(snapshots.get(policyId));
        }

        @Override
        @SuppressWarnings("unchecked")
        public Map<String, Object> masked(Map<String, Object> body) {
            return (Map<String, Object>) PolicyPrivacy.mask(body, "", names, ips);
        }
    }

    private static Rule rule(int number, int ageDays, long hits, Integer lastHitDays) {
        String created = AT.minus(Duration.ofDays(ageDays)).minus(Duration.ofMinutes(number)).toString();
        String lastHit = lastHitDays == null ? null : AT.minus(Duration.ofDays(lastHitDays)).toString();
        Cell any = new Cell(List.of("any"), false);
        return new Rule("r" + number, "uuid-" + number, number, RAW_RULE + "-" + number, true, any, any, any, any, "allow", "Log", "",
                Map.of(), new HitCounts(hits, null, lastHit, "device", AT.toString(), null,
                        List.of(new FirewallHits("d1", "vsys1", hits, null, lastHit, created, created, AT.toString()))));
    }

    private static PolicySnapshot snapshot(String id, String name, String domain, boolean installed, List<Rule> rules) {
        return new PolicySnapshot(new Metadata(id, "src-1", "MGR-BRAVO-01", "PAN", "c-" + domain, domain, name, AT.toString(), "a1",
                installed ? List.of(new Target("d1", "FW-TANGO-04", "vsys1", "UNKNOWN")) : List.of()),
                List.of(new Section("s1", "OBJ-SECTION-01", domain, null, rules)), Map.of());
    }

    private static Store twoDomains() {
        Store store = new Store();
        store.snapshots.put("p1", snapshot("p1", RAW_POLICY, RAW_ALPHA, true,
                List.of(rule(1, 500, 0, null), rule(2, 10, 0, null), rule(3, 500, 4, 200), rule(4, 500, 4, 1))));
        store.snapshots.put("p2", snapshot("p2", RAW_POLICY, RAW_BRAVO, true, List.of(rule(1, 500, 4, 120))));
        store.snapshots.put("p3", snapshot("p3", "POL-BRAVO-03", RAW_BRAVO, false, List.of(rule(1, 500, 0, null))));
        return store;
    }

    private static ReportDocument build(Store store, ReportBuilder.Caller caller, String... ids) {
        ReportParameters p = ReportParameters.unusedRules(ReportTemplate.POL_01, List.of(ids), null, false, NOW);
        ReportData data = mock(ReportData.class);
        when(data.policyProposals()).thenReturn(store);
        return new PolicyProposalReportBuilder().build(new ReportBuilder.Context(ReportTemplate.POL_01, p, NOW,
                "synthetic-raw-actor", caller), data);
    }

    private static List<String> sheetNames(XSSFWorkbook wb) {
        return IntStream.range(0, wb.getNumberOfSheets()).mapToObj(wb::getSheetName).toList();
    }

    private static String text(XSSFWorkbook wb) {
        StringBuilder out = new StringBuilder();
        wb.forEach(sheet -> {
            out.append(sheet.getSheetName()).append('\n');
            sheet.forEach(row -> row.forEach(cell -> out.append(cell.getStringCellValue()).append('\t')));
        });
        return out.toString();
    }

    @Test
    void twoPoliciesWithOneNameGetTheirOwnSheetsAndAPolicyWithoutATargetIsNamedAsLeftOut() throws IOException {
        ReportDocument doc = build(twoDomains(), RAW, "p1", "p2", "p3", "p1");
        var policies = ReportFixtures.rows(doc, "unused_policies");
        assertEquals(2, policies.size(), "a repeated id counts once");
        assertEquals(List.of("01", RAW_POLICY, RAW_ALPHA), policies.get(0).subList(0, 3));
        assertEquals(List.of("02", RAW_POLICY, RAW_BRAVO), policies.get(1).subList(0, 3));
        // enabled, never, 180+, 90 to 180, no counter, marked, candidates
        assertEquals(List.of("4", "2", "1", "0", "0", "1", "2"), policies.get(0).subList(6, 13));
        assertEquals(List.of(List.of("POL-BRAVO-03", RAW_BRAVO, "No installed target")),
                ReportFixtures.rows(doc, "unused_left_out"));
        var recent = ReportFixtures.rows(doc, "unused_rules_recent");
        assertEquals(1, recent.size());
        assertEquals(RAW_RULE + "-2", recent.get(0).get(3));
        assertEquals("added", recent.get(0).get(4));

        byte[] bytes = new XlsxReportRenderer().render(ReportFixtures.masker().project(doc, ProjectionMode.RAW));
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(bytes))) {
            List<String> sheets = sheetNames(wb);
            assertEquals(4, sheets.size(), sheets.toString());
            assertEquals("Summary", sheets.get(0));
            assertTrue(sheets.get(1).startsWith("01 "), sheets.toString());
            assertTrue(sheets.get(2).startsWith("02 "), sheets.toString());
            assertEquals("Added or changed in 30 days", sheets.get(3));
            String all = text(wb);
            assertTrue(all.contains("No installed target"));
            assertTrue(all.contains("not yet: added or changed within 90 days"));
        }
    }

    @Test
    void aMaskedViewCarriesNoRawName() throws IOException {
        ReportDocument doc = build(twoDomains(), MASKED, "p1", "p2", "p3");
        byte[] bytes = new XlsxReportRenderer().render(ReportFixtures.masker().project(doc, ProjectionMode.MASKED));
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(bytes))) {
            String all = text(wb);
            assertFalse(all.contains("synthetic-raw"), "a raw policy, domain or rule name reached a masked workbook");
        }
    }

    @Test
    void theListTakesAtMostFiftyPoliciesAndOnlyTheUnusedQueue() {
        List<String> fifty = IntStream.range(0, 50).mapToObj(i -> "p" + i).toList();
        assertEquals(50, ReportParameters.unusedRules(ReportTemplate.POL_01, fifty, "unused", false, NOW).policyIdList().size());
        List<String> more = new ArrayList<>(fifty);
        more.add("p50");
        assertThrows(ReportParameters.Invalid.class,
                () -> ReportParameters.unusedRules(ReportTemplate.POL_01, more, null, false, NOW));
        assertThrows(ReportParameters.Invalid.class,
                () -> ReportParameters.unusedRules(ReportTemplate.POL_01, List.of(), null, false, NOW));
        assertThrows(ReportParameters.Invalid.class,
                () -> ReportParameters.unusedRules(ReportTemplate.POL_01, List.of("p1,p2"), null, false, NOW));
        assertThrows(ReportParameters.Invalid.class,
                () -> ReportParameters.unusedRules(ReportTemplate.POL_01, List.of("p1"), "broad", false, NOW));
    }

    @Test
    @ScaledTimeout(20)
    void tenThousandRulesAreBuiltAndWrittenWithinThePreviewWait() throws IOException {
        Store store = new Store();
        store.snapshots.put("p1", snapshot("p1", RAW_POLICY, RAW_ALPHA, true,
                IntStream.rangeClosed(1, 10_000).mapToObj(i -> rule(i, 500, 0, null)).toList()));
        ReportDocument doc = build(store, MASKED, "p1");
        assertEquals(10_000, ReportFixtures.rows(doc, "unused_rules_policy_01").size());
        byte[] bytes = new XlsxReportRenderer().render(ReportFixtures.masker().project(doc, ProjectionMode.MASKED));
        assertTrue(bytes.length > 0);
    }
}

package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.apache.poi.ss.usermodel.CellType;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * POL-01 (Policy Insights Part R lane R-6): parameters, document, masking and the three file formats, over a synthetic
 * stored proposal and policy snapshot. Raw values are planted so a masked file can be proven free of them.
 */
class PolicyProposalReportTest {

    private static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");
    /** A synthetic installation Unused setting, deliberately not the last-resort default of 180. */
    private static final int INSTALLATION_DAYS = 120;
    private static final String SECADMIN = "synthetic-secadmin";
    private static final String AIVIEW = "synthetic-aiview";
    private static final String OPERATOR = "synthetic-operator";
    private static final Map<String, Set<String>> ROLES = Map.of(
            SECADMIN, Set.of(RoleToken.SECURITY_ADMIN),
            AIVIEW, Set.of(RoleToken.REPLAY_VIEWER),
            OPERATOR, Set.of(RoleToken.OPERATOR));
    private static final ReportBuilder.Caller RAW = new ReportBuilder.Caller(ProjectionMode.RAW, false, true, false, true);
    private static final ReportBuilder.Caller MASKED = new ReportBuilder.Caller(ProjectionMode.MASKED, false, true, false, false);

    @TempDir Path root;
    private ReportFixtures.Data data;
    private PolicyProposalReportFixture fx;
    private InMemoryReportRunStore runs;
    private ReportService service;

    @BeforeEach
    void setUp() {
        data = new ReportFixtures.Data();
        fx = data.policy;
        runs = new InMemoryReportRunStore();
        service = new ReportService(data, runs, ReportServiceTest.store(root), ReportFixtures.masker(),
                new ReportExecutor(Runnable::run, 2, Duration.ofSeconds(1)), new ReportAccess(rbac(), new ActionRegistry()),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static RbacEvaluator rbac() {
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty());
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> {
            Set<?> wanted = call.getArgument(1);
            return ROLES.getOrDefault(call.getArgument(0), Set.of()).stream().anyMatch(wanted::contains) ? permitted : denied;
        });
        return rbac;
    }

    // ------------------------------------------------------------------ helpers

    private static ReportParameters proposal() {
        return ReportParameters.parse(ReportTemplate.POL_01, null, null, null, null, null, null, null, null,
                PolicyProposalReportFixture.PROPOSAL_ID, null, null, INSTALLATION_DAYS, NOW);
    }

    private static ReportParameters queue(String queue, Integer days) {
        return ReportParameters.parse(ReportTemplate.POL_01, null, null, null, PolicyProposalReportFixture.POLICY_ID, null, null,
                null, null, null, queue, days, INSTALLATION_DAYS, NOW);
    }

    private ReportDocument build(ReportParameters p, ReportBuilder.Caller caller) {
        return new PolicyProposalReportBuilder().build(new ReportBuilder.Context(ReportTemplate.POL_01, p, NOW,
                "synthetic-raw-actor", caller), data);
    }

    private static ReportDocument project(ReportDocument doc, ProjectionMode mode) {
        return ReportFixtures.masker().project(doc, mode);
    }

    private static String csv(ReportDocument doc, ProjectionMode mode) {
        return new String(new CsvReportRenderer().render(project(doc, mode)), StandardCharsets.UTF_8);
    }

    private static List<String> sectionIds(ReportDocument doc) {
        return doc.sections().stream().map(ReportDocument.Section::id).toList();
    }

    private static Map<String, String> fields(ReportDocument doc, String table) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        for (List<String> row : ReportFixtures.rows(doc, table)) out.put(row.get(0), row.get(1));
        return out;
    }

    // ------------------------------------------------------------------ catalogue and parameters

    @Test
    void theCatalogueEntryIsPdfXlsxCsvReadingPoliciesAndTakesTheProposalParameters() {
        assertEquals(ReportTemplate.POL_01, ReportTemplate.fromId("POL-01").orElseThrow());
        assertEquals(List.of(ReportFormat.PDF, ReportFormat.XLSX, ReportFormat.CSV), ReportTemplate.POL_01.fileFormatsOrdered());
        assertEquals(List.of(ActionRegistry.POLICY_READ), ReportTemplate.POL_01.domainReadActions());
        assertTrue(ReportTemplate.POL_01.policyProposalParameters());
        assertFalse(ReportTemplate.ACI_01.policyProposalParameters());
        assertTrue(ReportBuilder.forTemplate(ReportTemplate.POL_01) instanceof PolicyProposalReportBuilder);
        assertEquals("Security / Change Board / Auditor", ReportTemplate.POL_01.audience());
    }

    @Test
    void aProposalRunIsOneUuidAndAQueueRunIsAPolicyQueueAndUnusedDaysWithTheInstallationSettingAsDefault() {
        ReportParameters byProposal = proposal();
        assertTrue(byProposal.proposalMode());
        assertEquals(Map.of("proposal_id", PolicyProposalReportFixture.PROPOSAL_ID), byProposal.asMap());
        ReportParameters byQueue = queue("unused", null);
        assertFalse(byQueue.proposalMode());
        assertEquals(INSTALLATION_DAYS, byQueue.unusedDays());
        assertTrue(byQueue.unusedDaysFromSetting());
        assertEquals(Map.of("policy_id", PolicyProposalReportFixture.POLICY_ID, "finding_queue", "unused", "unused_days", "120"),
                byQueue.asMap());
        assertEquals(1, queue("all", 1).unusedDays());
        assertEquals(36500, queue("all", 36500).unusedDays());
        ReportParameters explicit = queue("unused", 90);
        assertEquals(90, explicit.unusedDays());
        assertFalse(explicit.unusedDaysFromSetting());
        assertEquals("90", explicit.asMap().get("unused_days"));
        // The installation number is only a default: an unusable one falls back to the last-resort constant, never refuses.
        assertEquals(ReportParameters.DEFAULT_UNUSED_DAYS, ReportParameters.parse(ReportTemplate.POL_01, null, null, null,
                PolicyProposalReportFixture.POLICY_ID, null, null, null, null, null, "unused", null, 0, NOW).unusedDays());
        for (String q : ReportParameters.FINDING_QUEUES) assertEquals(q, queue(q, null).findingQueue());
    }

    @Test
    void everyMalformedPolicyReportParameterIsRefusedByItsNamedCode() {
        String id = PolicyProposalReportFixture.PROPOSAL_ID;
        String policy = PolicyProposalReportFixture.POLICY_ID;
        assertCode("POLICY_REPORT_TARGET_REQUIRED", null, null, null, null);
        assertCode("INVALID_PROPOSAL_ID", "not-a-uuid", null, null, null);
        assertCode("INVALID_PROPOSAL_ID", "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", null, null, null);
        assertCode("INVALID_PROPOSAL_ID", " ", policy, "unused", null);
        assertCode("INVALID_PARAMETER", id, policy, null, null);
        assertCode("INVALID_PARAMETER", id, null, "unused", null);
        assertCode("INVALID_PARAMETER", id, null, null, 90);
        assertCode("INVALID_FINDING_QUEUE", null, policy, "everything", null);
        assertCode("INVALID_FINDING_QUEUE", null, policy, null, null);
        assertCode("INVALID_UNUSED_DAYS", null, policy, "unused", 0);
        assertCode("INVALID_UNUSED_DAYS", null, policy, "unused", 36501);
        assertCode("INVALID_POLICY_ID", null, "p".repeat(201), "unused", null);
        assertCode("INVALID_POLICY_ID", null, "bad\u0007id", "unused", null);
        // No date range, framework, zone matrix or assessment parameter.
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                ReportTemplate.POL_01, "2026-11-01", null, null, null, null, null, null, null, id, null, null, INSTALLATION_DAYS, NOW)).code());
        assertEquals("INVALID_FRAMEWORK", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                ReportTemplate.POL_01, null, null, "CIS", null, null, null, null, null, id, null, null, INSTALLATION_DAYS, NOW)).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                ReportTemplate.POL_01, null, null, null, null, "GAP", null, null, null, id, null, null, INSTALLATION_DAYS, NOW)).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                ReportTemplate.POL_01, null, null, null, null, null, true, null, null, id, null, null, INSTALLATION_DAYS, NOW)).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                ReportTemplate.POL_01, null, null, null, null, null, null, id, null, id, null, null, INSTALLATION_DAYS, NOW)).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(
                ReportTemplate.POL_01, null, null, null, null, null, null, null, "ALL", id, null, null, INSTALLATION_DAYS, NOW)).code());
    }

    private static void assertCode(String code, String proposalId, String policyId, String queue, Integer days) {
        var e = assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(ReportTemplate.POL_01, null, null, null,
                policyId, null, null, null, null, proposalId, queue, days, INSTALLATION_DAYS, NOW));
        assertEquals(code, e.code(), String.valueOf(proposalId) + "/" + policyId + "/" + queue + "/" + days);
    }

    @Test
    void everyOtherTemplateRefusesTheProposalIdTheFindingQueueAndTheUnusedDays() {
        for (ReportTemplate template : ReportTemplate.values()) {
            if (template == ReportTemplate.POL_01) continue;
            for (Object[] extra : List.of(new Object[] {PolicyProposalReportFixture.PROPOSAL_ID, null, null},
                    new Object[] {null, "unused", null}, new Object[] {null, null, 90})) {
                var e = assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(template, null, null, null, null,
                        null, null, template == ReportTemplate.ACI_01 ? PolicyProposalReportFixture.PROPOSAL_ID : null, null,
                        (String) extra[0], (String) extra[1], (Integer) extra[2], INSTALLATION_DAYS, NOW), template.id());
                assertEquals("INVALID_PARAMETER", e.code(), template.id());
            }
            if (template == ReportTemplate.ACI_01) continue; // ACI-01 needs its own assessment id (CutoverImpactReportTest)
            assertNull(ReportParameters.parse(template, null, null, null, NOW).proposalId());
            assertNull(ReportParameters.parse(template, null, null, null, NOW).findingQueue());
            assertNull(ReportParameters.parse(template, null, null, null, NOW).unusedDays());
        }
    }

    @Test
    void theUnusedSentenceNamesTheNumberAndItsOriginInTwoClosedPhrases() {
        assertEquals("Unused for 120 days (installation setting)", PolicyProposalReportBuilder.unusedSentence(120, true));
        assertEquals("Unused for 90 days (set for this report)", PolicyProposalReportBuilder.unusedSentence(90, false));
        // The masked projection carries the same fixed sentence.
        ReportDocument masked = project(build(queue("unused", null), RAW), ProjectionMode.MASKED);
        assertEquals("Unused for 120 days (installation setting)", fields(masked, "header").get("Unused threshold"));
        assertTrue(csv(build(queue("unused", 60), RAW), ProjectionMode.MASKED).contains("Unused for 60 days (set for this report)"));
    }

    @Test
    void theRouteResolvesAMissingUnusedDaysToTheInstallationSettingAndAFailedSettingsReadToTheDefault() throws Exception {
        String body = "{\"template_id\":\"POL-01\",\"projection\":\"RAW\",\"policy_id\":\""
                + PolicyProposalReportFixture.POLICY_ID + "\",\"finding_queue\":\"unused\"%s}";
        assertTrue(preview(new ReportsController(service, () -> 45), String.format(body, "")).contains("Unused for 45 days (installation setting)"));
        assertEquals(45, fx.lastFactsDays);
        assertTrue(preview(new ReportsController(service, () -> 45), String.format(body, ",\"unused_days\":30"))
                .contains("Unused for 30 days (set for this report)"));
        assertEquals(30, fx.lastFactsDays);
        ReportsController unreadable = new ReportsController(service, () -> {
            throw new IllegalStateException("settings store unreachable");
        });
        assertTrue(preview(unreadable, String.format(body, "")).contains("Unused for 180 days (installation setting)"));
        assertEquals(180, fx.lastFactsDays);
        assertTrue(preview(new ReportsController(service), String.format(body, "")).contains("Unused for 180 days (installation setting)"));
    }

    private String preview(ReportsController controller, String json) throws Exception {
        var res = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(controller).build()
                .perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v2/reports/preview")
                        .requestAttr(com.securityexpert.nexus.ui2.service.security.GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, SECADMIN)
                        .contentType("application/json").content(json))
                .andReturn().getResponse();
        assertEquals(200, res.getStatus(), res.getContentAsString());
        return res.getContentAsString();
    }

    // ------------------------------------------------------------------ the document

    @Test
    void aProposalDocumentCarriesEverySectionTheCoverageBlockAndBothFixedSentences() {
        ReportDocument doc = build(proposal(), RAW);
        assertEquals(List.of("header", "coverage", "summary", "change_board", "order_appendix"), sectionIds(doc));
        assertEquals("POL-01", doc.templateId());
        assertEquals(PolicyProposalReportBuilder.HONESTY_RECORDS, doc.notices().get(0));
        assertEquals(PolicyProposalReportBuilder.HONESTY_INTENT, doc.notices().get(1));
        assertEquals("Overwatch records proposed policy changes and owner/administrator approvals; it has not modified any "
                + "firewall or management server.", PolicyProposalReportBuilder.HONESTY_RECORDS);
        assertTrue(PolicyProposalReportBuilder.HONESTY_INTENT.endsWith("(INSTALL_STATE_NOT_VERIFIED)."));

        Map<String, String> header = fields(doc, "header");
        assertEquals(PolicyProposalReportFixture.PROPOSAL_ID, header.get("Proposal id"));
        assertEquals("APPROVED", header.get("Proposal state"));
        assertEquals("b".repeat(64), header.get("Proposal digest (SHA-256)"));
        assertEquals(PolicyProposalReportFixture.CORRELATION_ID, header.get("Correlation id"));
        assertEquals("2026-11-28T10:00:00Z", header.get("Snapshot collected at (UTC)"));
        assertEquals("COMPLETE", header.get("Snapshot completeness"));
        assertEquals("26 h", header.get("Age of the snapshot evidence"));
        assertEquals(PolicyProposalReportFixture.PACKAGE_NAME, header.get("Package"));

        Map<String, String> coverage = fields(doc, "coverage");
        assertEquals("120", coverage.get("Enabled security rules"));
        assertEquals("9", coverage.get("Disabled rules"));
        assertEquals("4", coverage.get("Rules outside the security rulebase"));
        assertEquals("100", coverage.get("Rules decided"));
        assertEquals("12", coverage.get("Rules not readable"));
        assertEquals("0", coverage.get("Proposal items graded NOT_EVALUABLE"));
        List<List<String>> reasons = ReportFixtures.rows(doc, "not_evaluated");
        assertEquals(1, reasons.size());
        assertEquals(List.of("I9", "schedule evidence not collected", "5", "to PROVEN needs NEW_COLLECTION"), reasons.get(0));
    }

    @Test
    void theChangeBoardListsEveryItemInStepOrderWithItsOptionEffectAndPinnedRuleVersion() {
        ReportDocument doc = build(proposal(), RAW);
        List<List<String>> board = ReportFixtures.rows(doc, "change_board");
        assertEquals(4, board.size());
        assertEquals(List.of("1", "2", "3", "4"), board.stream().map(r -> r.get(0)).toList());
        List<String> first = board.get(0);
        assertEquals("7", first.get(1));
        assertEquals(PolicyProposalReportFixture.RULE_NAME_1, first.get(2));
        assertEquals("I9 Time-limited rule (expired)", first.get(5));
        assertEquals("PROVEN", first.get(6));
        assertEquals("Delete", first.get(8));
        assertEquals("Behaviour may change", first.get(9));
        assertEquals("RULE_WAS_ENABLED", first.get(10));
        assertEquals("c1c1c1c1c1c1", first.get(11));
        assertEquals("PENDING", first.get(14));
        // An objects hash that could not be computed is UNKNOWN, never an empty cell that reads as pinned.
        assertEquals("UNKNOWN", board.get(1).get(12));
        assertEquals("Disable", board.get(1).get(8));
        // A kept rule carries its reason in a RAW report; the reorder says where it goes.
        assertEquals(PolicyProposalReportFixture.REASON, board.get(3).get(13));
        List<List<String>> order = ReportFixtures.rows(doc, "order_appendix");
        assertEquals(1, order.size());
        assertTrue(order.get(0).get(6).contains("directly above rule #3 " + PolicyProposalReportFixture.TARGET_NAME), order.get(0).get(6));
        Map<String, String> options = optionRow(doc, "options_by_effect", "Delete");
        assertEquals("1", options.get("Behaviour may change"));
        assertEquals("1", options.get("Total"));
        assertEquals("1", optionRow(doc, "options_by_grade", "Reorder").get("PROVEN"));
        assertEquals("1", optionRow(doc, "options_by_effect", "Keep (with reason)").get("Retention note"));
    }

    private static Map<String, String> optionRow(ReportDocument doc, String table, String option) {
        for (ReportDocument.Section s : doc.sections()) {
            for (ReportDocument.Table t : s.tables()) {
                if (!t.id().equals(table)) continue;
                for (List<ReportDocument.Cell> row : t.rows()) {
                    if (!row.get(0).text().equals(option)) continue;
                    Map<String, String> out = new java.util.LinkedHashMap<>();
                    for (int c = 0; c < t.columns().size(); c++) out.put(t.columns().get(c).label(), row.get(c).text());
                    return out;
                }
            }
        }
        throw new AssertionError("no row " + option + " in " + table);
    }

    @Test
    void aQueueSnapshotListsFindingsOnlyAndNeverInventsAChosenOption() {
        ReportDocument doc = build(queue("expired", null), RAW);
        assertEquals(List.of("header", "coverage", "summary", "change_board"), sectionIds(doc));
        List<List<String>> board = ReportFixtures.rows(doc, "change_board");
        assertEquals(2, board.size(), "the expired queue holds the two I9 findings");
        assertEquals("Not decided (queue snapshot)", board.get(0).get(8));
        assertEquals("Not assessed", board.get(0).get(9));
        assertEquals("Not pinned", board.get(0).get(11));
        assertEquals("NOT_EVALUABLE", board.get(1).get(6));
        assertEquals("1", fields(doc, "coverage").get("Listed findings graded NOT_EVALUABLE"));
        assertEquals("expired", fields(doc, "header").get("Finding queue"));
        assertEquals("Unused for 120 days (installation setting)", fields(doc, "header").get("Unused threshold"));
        assertEquals(120, fx.lastFactsDays, "the facts query receives the installation number");
        assertTrue(doc.notices().contains(PolicyProposalReportBuilder.HONESTY_RECORDS));
        ReportDocument unused = build(queue("unused", 365), RAW);
        assertEquals(1, ReportFixtures.rows(unused, "change_board").size());
        assertEquals("Unused for 365 days (set for this report)", fields(unused, "header").get("Unused threshold"));
        assertEquals(365, fx.lastFactsDays, "the facts query receives the explicit number");
        assertTrue(ReportFixtures.rows(unused, "change_board").get(0).get(7).contains("hits 0"));
        ReportDocument all = build(queue("all", null), RAW);
        assertEquals(3, ReportFixtures.rows(all, "change_board").size());
    }

    @Test
    void theCheckPointUnusedQueueReportSaysInItsHeaderWhatAZeroHitCountProvesInEveryFormat() throws Exception {
        // Word for word from PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md section 1.2.
        List<String> sentences = List.of("Check Point hit counts total only supported gateways with Hit Count enabled; a zero means no match "
                + "on those gateways, and gateways with Hit Count disabled, unsupported gateways, or documented vendor hit-count defects "
                + "also report zero.",
                "Management hit-count retention is not known (Check Point default is 3 months); hits older than the management retention "
                + "period are not reported by the manager.");
        for (ReportBuilder.Caller caller : List.of(RAW, MASKED)) {
            ReportDocument doc = project(build(queue("unused", null), caller), caller == RAW ? ProjectionMode.RAW : ProjectionMode.MASKED);
            assertTrue(headerNotes(doc).containsAll(sentences), headerNotes(doc).toString());
            for (var format : Map.of(ReportFormat.CSV, new CsvReportRenderer(), ReportFormat.XLSX, new XlsxReportRenderer(),
                    ReportFormat.PDF, new PdfReportRenderer()).entrySet()) {
                String text = ReportMaskingBytesTest.scan(format.getKey(), format.getValue().render(doc)).replaceAll("\\s+", " ");
                for (String sentence : sentences) assertTrue(text.contains(sentence), format.getKey() + " misses: " + sentence);
            }
        }
        for (String other : List.of("expired", "all")) {
            assertEquals(1, headerNotes(build(queue(other, null), RAW)).size(), other);
        }
        fx.factsVendor = "PAN";
        ReportDocument paloAlto = build(queue("unused", null), RAW);
        assertEquals(1, headerNotes(paloAlto).size(), headerNotes(paloAlto).toString());
        assertFalse(csv(paloAlto, ProjectionMode.RAW).contains("Check Point hit counts"));
    }

    private static List<String> headerNotes(ReportDocument doc) {
        return doc.sections().stream().filter(s -> s.id().equals("header")).findFirst().orElseThrow().notes();
    }

    @Test
    void anI9FindingPrintsItsSubKindInWordsAndNoNumberTheStoredInsightDoesNotCarry() {
        Map<String, Object> counter = new java.util.LinkedHashMap<>();
        counter.put("scheduleSubKind", "EXPIRING_14D");
        counter.put("expiringHorizonDays", 30);
        counter.put("scheduleEnd", "2026-12-20T00:00:00Z");
        fx.firstI9Counter = counter;
        fx.firstI9Evidence = List.of("Stored schedule expires within 30 days.");
        ReportDocument doc = build(queue("expired", null), RAW);
        String evidence = ReportFixtures.rows(doc, "change_board").get(0).get(7);
        assertEquals("Stored schedule expires within 30 days. [expiring; schedule end 20 Dec 2026]", evidence);
        assertFalse(evidence.contains("14"), evidence);
        assertFalse(evidence.contains("EXPIRING_14D"), evidence);
        for (var entry : Map.of("EXPIRED", "[expired]", "SCHEDULE_UNKNOWN", "[schedule unknown]", "LEAK", "[schedule unknown]").entrySet()) {
            fx.firstI9Counter = Map.of("scheduleSubKind", entry.getKey());
            fx.firstI9Evidence = List.of("Schedule ended");
            String text = ReportFixtures.rows(build(queue("expired", null), RAW), "change_board").get(0).get(7);
            assertEquals("Schedule ended " + entry.getValue(), text);
        }
        // The same words in the file a masked caller downloads: no wire name in any format's cell text.
        fx.firstI9Counter = counter;
        assertFalse(csv(build(queue("expired", null), RAW), ProjectionMode.MASKED).contains("EXPIRING_14D"));
    }

    private String firstQueueEvidenceFor(Map<String, Object> counter) {
        fx.firstI9Counter = counter;
        fx.firstI9Evidence = List.of("Schedule ended");
        return ReportFixtures.rows(build(queue("expired", null), RAW), "change_board").get(0).get(7);
    }

    @Test
    void anI9QueueRowPrintsTheStoredScheduleEndWithTheUnknownTimeZoneNoteAndTheStoredMargin() {
        Map<String, Object> unknownZone = new java.util.LinkedHashMap<>();
        unknownZone.put("scheduleSubKind", "EXPIRED");
        unknownZone.put("scheduleEnd", "2026-12-01T00:00:00Z");
        unknownZone.put("timezoneKnown", false);
        unknownZone.put("expiryMarginHours", 26);
        assertEquals("Schedule ended [expired; schedule end 1 Dec 2026 (time zone unknown, ended only once 26 h have passed)]",
                firstQueueEvidenceFor(unknownZone));
        // The margin is the stored one, never a constant.
        unknownZone.put("expiryMarginHours", 30);
        assertEquals("Schedule ended [expired; schedule end 1 Dec 2026 (time zone unknown, ended only once 30 h have passed)]",
                firstQueueEvidenceFor(unknownZone));
        Map<String, Object> knownZone = new java.util.LinkedHashMap<>();
        knownZone.put("scheduleSubKind", "EXPIRED");
        knownZone.put("scheduleEnd", "2026-12-01T00:00:00Z");
        knownZone.put("timezoneKnown", true);
        knownZone.put("expiryMarginHours", 0);
        assertEquals("Schedule ended [expired; schedule end 1 Dec 2026]", firstQueueEvidenceFor(knownZone));
    }

    @Test
    void anI9QueueRowWithNoEndOrAnUnreadableEndPrintsNothingExtra() {
        Map<String, Object> missing = new java.util.LinkedHashMap<>();
        missing.put("scheduleSubKind", "EXPIRED");
        missing.put("timezoneKnown", false);
        missing.put("expiryMarginHours", 26);
        assertEquals("Schedule ended [expired]", firstQueueEvidenceFor(missing));
        Map<String, Object> unreadable = new java.util.LinkedHashMap<>(missing);
        unreadable.put("scheduleEnd", "not-a-date");
        assertEquals("Schedule ended [expired]", firstQueueEvidenceFor(unreadable));
        Map<String, Object> notText = new java.util.LinkedHashMap<>(missing);
        notText.put("scheduleEnd", 12345);
        assertEquals("Schedule ended [expired]", firstQueueEvidenceFor(notText));
    }

    @Test
    void aRowThatIsNotAnI9PrintsNoScheduleEndEvenIfItsCounterCarriesOne() {
        fx.secondCounter = Map.of("hits", 0, "scheduleEnd", "2026-12-01T00:00:00Z", "timezoneKnown", false, "expiryMarginHours", 26);
        List<List<String>> board = ReportFixtures.rows(build(queue("all", null), RAW), "change_board");
        String evidence = board.get(1).get(7);
        assertTrue(evidence.endsWith(" [hits 0]"), evidence);
        assertFalse(evidence.contains("schedule end"), evidence);
    }

    @Test
    void anObservedDisabledRulePrintsItsAgeAtTheSnapshotAndFirstCollectionAndUnknownPrintNoDuration() {
        // The counter keys are the ones PolicyInsights.disabledRule writes (the fixture's first row only carries the counter).
        Map<String, Object> observed = new java.util.LinkedHashMap<>();
        observed.put("disabledSinceState", "OBSERVED");
        observed.put("observedDisabledSince", "2026-09-01T12:00:00Z");
        observed.put("observedDisabledDays", 97L);
        observed.put("firstCollectionAt", null);
        assertEquals("Schedule ended [disabled 97 d at the snapshot]", firstQueueEvidenceFor(observed));
        observed.put("observedDisabledDays", 0L);
        assertEquals("Schedule ended [disabled 0 d at the snapshot]", firstQueueEvidenceFor(observed));

        Map<String, Object> first = new java.util.LinkedHashMap<>();
        first.put("disabledSinceState", "FIRST_COLLECTION");
        first.put("observedDisabledSince", null);
        first.put("observedDisabledDays", null);
        first.put("firstCollectionAt", "2026-05-20T06:15:00Z");
        assertEquals("Schedule ended", firstQueueEvidenceFor(first));
        first.put("observedDisabledDays", 200L); // a stray number beside a non-OBSERVED state is never printed
        assertEquals("Schedule ended", firstQueueEvidenceFor(first));

        Map<String, Object> unknown = new java.util.LinkedHashMap<>();
        unknown.put("disabledSinceState", "UNKNOWN");
        unknown.put("observedDisabledDays", null);
        assertEquals("Schedule ended", firstQueueEvidenceFor(unknown));
        // The old, never-sent key prints nothing.
        assertEquals("Schedule ended", firstQueueEvidenceFor(Map.of("disabledAgeDays", 40)));
    }

    @Test
    void aCappedQueueSaysHowManyFindingsItDoesNotList() {
        fx.insightsTotal = 12;
        ReportDocument doc = build(queue("all", null), RAW);
        assertTrue(doc.notices().stream().anyMatch(n -> n.startsWith("+9 more findings of this queue are not listed")),
                doc.notices().toString());
        assertTrue(doc.sections().stream().filter(s -> s.id().equals("change_board")).findFirst().orElseThrow().notes()
                .contains("+9 more not listed."));
    }

    @Test
    void theBroadQueueReportKeepsOnlyTheChosenRuleActionAndSaysSo() {
        fx.addBroad("b-1", "ALLOW", 801);
        fx.addBroad("b-2", "DENY", 802);
        fx.addBroad("b-3", "OTHER", 803);
        fx.addBroad("b-4", "DENY", 804);
        assertEquals(4, ReportFixtures.rows(build(queue("broad", null), RAW), "change_board").size());
        for (var expected : Map.of("ALLOW", 1, "DENY", 2, "OTHER", 1).entrySet()) {
            ReportDocument doc = build(queue("broad", null).withFindingAction(expected.getKey()), RAW);
            assertEquals(expected.getValue(), ReportFixtures.rows(doc, "change_board").size(), expected.getKey());
            assertFalse(doc.notices().stream().anyMatch(n -> n.contains("more findings of this queue")), expected.getKey());
        }
        ReportParameters deny = queue("broad", null).withFindingAction("DENY");
        assertEquals("Deny", fields(build(deny, RAW), "header").get("Rule action filter"));
        String text = csv(build(deny, RAW), ProjectionMode.MASKED);
        assertTrue(text.contains("Rule action filter"));
        assertEquals("DENY", deny.asMap().get("finding_action"));
        assertFalse(queue("broad", null).withFindingAction(" ").asMap().containsKey("finding_action"));
        assertEquals("INVALID_FINDING_ACTION", assertThrows(ReportParameters.Invalid.class,
                () -> queue("broad", null).withFindingAction("BOGUS")).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class,
                () -> queue("unused", null).withFindingAction("DENY")).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class,
                () -> proposal().withFindingAction("DENY")).code());
    }

    @Test
    void anUnreadableOrIncompleteSnapshotIsNeverPrintedAsComplete() {
        fx.snapshotComplete = false;
        ReportDocument incomplete = build(queue("expired", null), RAW);
        assertEquals("INCOMPLETE", fields(incomplete, "header").get("Snapshot completeness"));
        assertTrue(incomplete.notices().stream().anyMatch(n -> n.startsWith("INCOMPLETE:")));
        fx.snapshotComplete = true;
        fx.policyStored = false;
        // The proposal outlives its snapshot: the report still prints the proposal and says what it could not read.
        ReportDocument gone = build(proposal(), RAW);
        assertTrue(gone.notices().stream().anyMatch(n -> n.startsWith("NO EVIDENCE: the stored policy snapshot")), gone.notices().toString());
        assertEquals("UNKNOWN", fields(gone, "coverage").get("Enabled security rules"));
        assertEquals("UNKNOWN", fields(gone, "coverage").get("Rules decided"));
        assertEquals(4, ReportFixtures.rows(gone, "change_board").size());
        // A queue of a policy that is not stored is refused by name, never an empty report.
        var refused = assertThrows(ReportService.Refusal.class, () -> build(queue("expired", null), RAW));
        assertEquals("POLICY_NOT_FOUND", refused.code());
    }

    // ------------------------------------------------------------------ the masked view

    @Test
    void aMaskedDocumentCarriesPseudonymsAndReasonPresentNeverTheRawValues() throws Exception {
        for (ReportParameters p : List.of(proposal(), queue("all", null))) {
            ReportDocument projected = project(build(p, MASKED), ProjectionMode.MASKED);
            for (ReportRenderer renderer : List.of(new PdfReportRenderer(), new XlsxReportRenderer(), new CsvReportRenderer())) {
                String scan = ReportMaskingBytesTest.scan(renderer.format(), renderer.render(projected));
                for (String raw : PolicyProposalReportFixture.RAW_VALUES) {
                    assertFalse(scan.contains(raw), renderer.format() + " " + p.asMap() + " MASKED leaks " + raw);
                }
                assertTrue(scan.contains("MASKED"), "the projection is stamped in the file");
                assertTrue(scan.contains("INSTALL_STATE_NOT_VERIFIED"), "the fixed sentence is in every file");
            }
        }
        String masked = csv(build(proposal(), MASKED), ProjectionMode.MASKED);
        assertTrue(masked.contains("reason present"), "an operator reason is never printed in a masked file");
        assertTrue(masked.contains("USR-"), "the principals are tokens");
        // Non-vacuity: the same scan finds the raw values in the RAW file of the same proposal.
        String raw = csv(build(proposal(), RAW), ProjectionMode.RAW);
        for (String value : List.of(PolicyProposalReportFixture.RULE_NAME_1, PolicyProposalReportFixture.PACKAGE_NAME,
                PolicyProposalReportFixture.REASON, PolicyProposalReportFixture.TARGET_NAME)) {
            assertTrue(raw.contains(value), "a raw file carries " + value + ", or the masked scans prove nothing");
        }
    }

    @Test
    void aReplayViewerAskingForRawStillGetsTheMaskedView() {
        ReportBuilder.Caller viewer = new ReportBuilder.Caller(ProjectionMode.RAW, true, true, false, false);
        ReportDocument doc = build(proposal(), viewer);
        String text = csv(doc, ProjectionMode.MASKED);
        assertFalse(text.contains(PolicyProposalReportFixture.RULE_NAME_1));
        assertTrue(text.contains("reason present"));
    }

    // ------------------------------------------------------------------ the files

    @Test
    void theXlsxHasABoldFrozenHeaderRowAnAutofilterOnTheChangeBoardAndReadableWidths() throws Exception {
        ReportDocument doc = project(build(proposal(), RAW), ProjectionMode.RAW);
        byte[] bytes = new XlsxReportRenderer().render(doc);
        assertEquals(new String(bytes, StandardCharsets.ISO_8859_1).length(),
                new String(new XlsxReportRenderer().render(doc), StandardCharsets.ISO_8859_1).length(), "stable bytes");
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(bytes))) {
            assertEquals("Summary", wb.getSheetName(0));
            XSSFSheet board = wb.getSheet("Change board");
            assertTrue(board != null, "the change board has its own sheet: " + wb.getSheetName(1));
            var pane = board.getPaneInformation();
            assertTrue(pane != null && pane.isFreezePane() && (pane.getHorizontalSplitPosition() == 2 || pane.getVerticalSplitPosition() == 2),
                    "title and header rows are frozen");
            assertTrue(board.getRow(1).getCell(0).getCellStyle().getFont().getBold(), "the header row is bold");
            assertEquals("Step", board.getRow(1).getCell(0).getStringCellValue());
            assertEquals("A2:O6", board.getCTWorksheet().getAutoFilter().getRef(), "autofilter over the header and the 4 items");
            assertTrue(board.getColumnWidth(2) > board.getColumnWidth(0), "widths follow the content");
            assertTrue(board.getColumnWidth(2) <= 60 * 256 && board.getColumnWidth(0) >= 10 * 256);
            for (org.apache.poi.ss.usermodel.Sheet sheet : wb) {
                for (var row : sheet) for (var cell : row) assertEquals(CellType.STRING, cell.getCellType());
            }
            for (String name : List.of("Header and freshness", "Coverage", "Change board", "Before and after")) {
                assertTrue(wb.getSheet(name) != null, "one sheet per section block: " + name);
            }
        }
    }

    @Test
    void theFormulaGuardPrefixesTheSameCellsInCsvAndXlsx() throws Exception {
        fx.ruleNameIsFormula = true;
        ReportDocument doc = project(build(proposal(), RAW), ProjectionMode.RAW);
        String csv = new String(new CsvReportRenderer().render(doc), StandardCharsets.UTF_8);
        assertTrue(csv.contains("\"'=HYPERLINK("), "the CSV guard prefixes the formula-shaped rule name");
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(new XlsxReportRenderer().render(doc)))) {
            String cell = wb.getSheet("Change board").getRow(2).getCell(2).getStringCellValue();
            assertTrue(cell.startsWith("'=HYPERLINK("), cell);
            assertEquals(CsvReportRenderer.guard(PolicyProposalReportFixture.FORMULA_NAME), cell);
        }
        for (String lead : List.of("=1+1", "+1", "-1", "@SUM(A1)", "\tx", " =1")) {
            assertTrue(CsvReportRenderer.guard(lead).startsWith("'"), lead);
        }
        assertEquals("FW-TANGO-04", CsvReportRenderer.guard("FW-TANGO-04"));
    }

    // ------------------------------------------------------------------ the service

    private ReportRunStore.RunRow submit(String actor, boolean viewer, ReportParameters p, ProjectionMode mode, ReportFormat format) {
        return service.submit(actor, viewer, ReportTemplate.POL_01, p, mode, format);
    }

    private byte[] download(String actor, boolean viewer, UUID runId) throws Exception {
        try (InputStream in = service.download(actor, viewer, runId).stream()) {
            return in.readAllBytes();
        }
    }

    @Test
    void everyFileFormatIsGeneratedStoredAndDownloadableForAProposalAndAQueue() throws Exception {
        for (ReportParameters p : List.of(proposal(), queue("unused", 90))) {
            for (ReportFormat format : List.of(ReportFormat.PDF, ReportFormat.CSV, ReportFormat.XLSX)) {
                var run = submit(SECADMIN, false, p, ProjectionMode.MASKED, format);
                assertEquals("SUCCEEDED", runs.find(run.runId()).orElseThrow().state(), format + " " + p.asMap());
                byte[] bytes = download(SECADMIN, false, run.runId());
                assertTrue(bytes.length > 100, format.name());
                String scan = ReportMaskingBytesTest.scan(format, bytes);
                for (String raw : PolicyProposalReportFixture.RAW_VALUES) assertFalse(scan.contains(raw), format + " leaks " + raw);
            }
        }
        assertTrue(runs.rows.values().iterator().next().parametersJson().contains(PolicyProposalReportFixture.PROPOSAL_ID));
    }

    @Test
    void aReplayViewerAndAnAdminGetTheSameMaskedFileAndRawIsRefusedToTheViewer() throws Exception {
        String admin = new String(download(SECADMIN, false, submit(SECADMIN, false, proposal(), ProjectionMode.MASKED,
                ReportFormat.CSV).runId()), StandardCharsets.UTF_8);
        String viewer = new String(download(AIVIEW, true, submit(AIVIEW, true, proposal(), ProjectionMode.MASKED,
                ReportFormat.CSV).runId()), StandardCharsets.UTF_8);
        for (String file : List.of(admin, viewer)) {
            assertTrue(file.contains("reason present"));
            for (String raw : PolicyProposalReportFixture.RAW_VALUES) assertFalse(file.contains(raw), "a masked file carries " + raw);
        }
        var refused = assertThrows(ReportService.Refusal.class,
                () -> submit(AIVIEW, true, proposal(), ProjectionMode.RAW, ReportFormat.CSV));
        assertEquals("RAW_VIEW_REFUSED", refused.code());
    }

    @Test
    void aCallerWithoutPolicyReadIsRefusedByNameAndNothingIsStored() {
        var refused = assertThrows(ReportService.Refusal.class,
                () -> submit(OPERATOR, false, proposal(), ProjectionMode.MASKED, ReportFormat.CSV));
        assertEquals("DOMAIN_READ_REQUIRED", refused.code());
        assertTrue(refused.getMessage().contains(ActionRegistry.POLICY_READ));
        assertEquals(List.of(ActionRegistry.POLICY_READ), service.missingDomainReads(OPERATOR, ReportTemplate.POL_01));
        assertTrue(runs.rows.isEmpty());
        assertEquals(0, fx.proposalReads, "nothing was read for a refused caller");
    }

    @Test
    void anUnknownProposalOrPolicyIsRefusedByNameBeforeAnyRunExists() {
        ReportParameters unknownProposal = ReportParameters.parse(ReportTemplate.POL_01, null, null, null, null, null, null, null,
                null, PolicyProposalReportFixture.UNKNOWN_ID, null, null, INSTALLATION_DAYS, NOW);
        var proposal = assertThrows(ReportService.Refusal.class,
                () -> submit(SECADMIN, false, unknownProposal, ProjectionMode.MASKED, ReportFormat.CSV));
        assertEquals(404, proposal.status());
        assertEquals("PROPOSAL_NOT_FOUND", proposal.code());
        fx.policyStored = false;
        var policy = assertThrows(ReportService.Refusal.class,
                () -> submit(SECADMIN, false, queue("expired", null), ProjectionMode.MASKED, ReportFormat.XLSX));
        assertEquals("POLICY_NOT_FOUND", policy.code());
        assertTrue(runs.rows.isEmpty(), "no run row for an unknown target");
        var preview = assertThrows(ReportService.Refusal.class,
                () -> service.preview(SECADMIN, false, ReportTemplate.POL_01, unknownProposal, ProjectionMode.MASKED));
        assertEquals("PROPOSAL_NOT_FOUND", preview.code());
    }

    @Test
    void anAbsentPolicySourceFailsTheRunClosedNeverAsNoFindings() {
        ReportData withoutSource = new ReportData() {
            @Override public List<com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> devices() { return List.of(); }
            @Override public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.ComplianceRow> complianceEvaluations() { return List.of(); }
            @Override public Map<String, Instant> newestInventory() { return Map.of(); }
            @Override public Map<String, Instant> newestConfiguration() { return Map.of(); }
            @Override public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.BackupRow> latestBackups(Instant from, Instant to) { return List.of(); }
            @Override public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.DeviationRow> sizeDeviations(Instant from, Instant to) { return List.of(); }
            @Override public List<HaUnit> haUnits(String actor) { return List.of(); }
        };
        var absent = new ReportService(withoutSource, runs, ReportServiceTest.store(root), ReportFixtures.masker(),
                new ReportExecutor(Runnable::run, 2, Duration.ofSeconds(1)), new ReportAccess(rbac(), new ActionRegistry()),
                Clock.fixed(NOW, ZoneOffset.UTC));
        var refused = assertThrows(ReportService.Refusal.class,
                () -> absent.submit(SECADMIN, false, ReportTemplate.POL_01, proposal(), ProjectionMode.MASKED, ReportFormat.CSV));
        assertEquals("POLICY_UNAVAILABLE", refused.code());
        assertEquals(503, refused.status());
        assertTrue(runs.rows.isEmpty());
    }

    private static Map<String, Object> proposedShape() {
        Map<String, Object> shape = new java.util.LinkedHashMap<>();
        shape.put("shapeStatus", "PROPOSED");
        shape.put("shapeReason", null);
        shape.put("mergeSteps", List.of("Add new rule at the position of rule #3 (top-most member), with its service cell holding the union of the members' service cells; every other cell and setting equals the members'.",
                "Disable rule #3 (never delete).", "Disable rule #11 (never delete).",
                "Rollback: re-enable rules #3 and #11, then disable the new rule.",
                "New rule starts without usage history; see disabled members 007 0008"));
        shape.put("carriedName", "synthetic-raw-rule-nine synthetic-raw-rule-five");
        shape.put("carriedComment", "synthetic-raw-comment-nine");
        shape.put("carriedDescription", "Merged from rules 007 0008");
        shape.put("carriedNote", "Vendor field limit not established (UNKNOWN); the full value is shown and never truncated.");
        return shape;
    }

    @Test
    void aMergeItemPrintsTheNewRuleStepsAndTheCarriedTextInTheOrderAndMergeShapeSections() {
        fx.mergeItem = true;
        fx.mergeShape = proposedShape();
        ReportDocument doc = build(proposal(), RAW);
        assertTrue(sectionIds(doc).contains("merge_shape"));
        List<String> row = ReportFixtures.rows(doc, "merge_shape").get(0);
        assertEquals("PROPOSED", row.get(1));
        assertEquals("synthetic-raw-rule-nine synthetic-raw-rule-five", row.get(3));
        assertEquals("synthetic-raw-comment-nine", row.get(4));
        assertEquals("Merged from rules 007 0008", row.get(5), "identifiers verbatim, leading zeros kept");
        assertTrue(row.get(6).contains("Vendor field limit not established (UNKNOWN)"));
        String after = ReportFixtures.rows(doc, "order_appendix").stream().filter(r -> r.get(4).equals("Merge")).findFirst().orElseThrow().get(6);
        assertTrue(after.startsWith("Add new rule at the position of rule #3 (top-most member)"), after);
        assertTrue(after.contains("Disable rule #11 (never delete)."));
        assertTrue(after.contains("Rollback: re-enable rules #3 and #11"));
        assertTrue(after.endsWith("see disabled members 007 0008"));
        assertFalse(after.contains("Removed; its"));
        assertTrue(csv(doc, ProjectionMode.RAW).contains("synthetic-raw-comment-nine"));
    }

    @Test
    void aNotEvaluableMergePrintsItsClosedReasonAndNoStepOrCarriedText() {
        fx.mergeItem = true;
        fx.mergeShape = Map.of("shapeStatus", "NOT_EVALUABLE", "shapeReason", "SETTING_DIFFERS");
        ReportDocument doc = build(proposal(), RAW);
        List<String> row = ReportFixtures.rows(doc, "merge_shape").get(0);
        assertEquals("NOT_EVALUABLE", row.get(1));
        assertEquals("SETTING_DIFFERS", row.get(2));
        assertEquals("-", row.get(3));
        String after = ReportFixtures.rows(doc, "order_appendix").stream().filter(r -> r.get(4).equals("Merge")).findFirst().orElseThrow().get(6);
        assertTrue(after.startsWith("Merge NOT_EVALUABLE (SETTING_DIFFERS)"), after);
        fx.mergeShape = null;
        String unknown = ReportFixtures.rows(build(proposal(), RAW), "order_appendix").stream().filter(r -> r.get(4).equals("Merge")).findFirst().orElseThrow().get(6);
        assertEquals("Merge shape UNKNOWN", unknown, "a missing shape is never printed as a proposed merge");
    }

    @Test
    void theMaskedMergeShapeWithholdsTheCarriedTextAndKeepsTheSteps() {
        fx.mergeItem = true;
        fx.mergeShape = proposedShape();
        ReportDocument built = build(proposal(), MASKED);
        List<String> row = ReportFixtures.rows(built, "merge_shape").get(0);
        assertEquals("PROPOSED", row.get(1));
        assertEquals("Withheld in AIView", row.get(3));
        assertEquals("Withheld in AIView", row.get(4));
        assertFalse(csv(built, ProjectionMode.MASKED).contains("synthetic-raw-comment-nine"));
    }

    @Test
    void passiveObservationBadgesAndSummaryRenderAcrossPdfCsvAndXlsxAndStripInternalMergePins() throws Exception {
        fx.observationState = "STALE_SNAPSHOT";
        fx.itemObservations = List.of("REMOVAL_OBSERVED", "DISABLE_OBSERVED", "REORDER_OBSERVED", "KEPT_INVALIDATED");
        fx.itemObservedAt = "2026-11-29T10:00:00Z";
        fx.extraItemOneEvidence = List.of("MERGE_SURV:SELF", "MERGE_SHA:" + "a".repeat(48), "MERGE_DIM:" + "b".repeat(48));

        ReportDocument rawDoc = build(proposal(), RAW);
        Map<String, String> header = fields(rawDoc, "header");
        assertEquals("STALE_SNAPSHOT", header.get("Observation state"));
        assertEquals("2026-11-29T10:00:00Z", header.get("Latest passive observation at (UTC)"));

        // Header Observation state cell and change_board column 14 cells are typed STATUS cells for badge rendering.
        ReportDocument.Table headerTable = rawDoc.sections().get(0).tables().get(0);
        assertTrue(headerTable.rows().stream()
                .filter(r -> "Observation state".equals(r.get(0).text()))
                .allMatch(r -> r.get(1).kind() == ReportDocument.CellKind.STATUS));
        ReportDocument.Section summarySection = rawDoc.sections().get(2);
        assertTrue(summarySection.kpis().stream()
                .anyMatch(k -> "Passive observation".equals(k.label()) && "STALE_SNAPSHOT".equals(k.value()) && "WARN".equals(k.tone())));
        assertEquals("1", optionRow(rawDoc, "items_by_observation", "REMOVAL_OBSERVED").get("Items"));
        assertEquals("1", optionRow(rawDoc, "items_by_observation", "DISABLE_OBSERVED").get("Items"));
        assertEquals("1", optionRow(rawDoc, "items_by_observation", "REORDER_OBSERVED").get("Items"));
        assertEquals("1", optionRow(rawDoc, "items_by_observation", "KEPT_INVALIDATED").get("Items"));
        assertEquals("0", optionRow(rawDoc, "items_by_observation", "PENDING").get("Items"));

        ReportDocument.Table boardTable = rawDoc.sections().get(3).tables().get(0);
        assertEquals("EXPIRED", boardTable.rows().get(0).get(7).text(), "internal MERGE_* pin tokens are stripped from Key evidence");
        assertEquals(List.of("REMOVAL_OBSERVED", "DISABLE_OBSERVED", "REORDER_OBSERVED", "KEPT_INVALIDATED"),
                boardTable.rows().stream().map(r -> r.get(14).text()).toList());
        assertTrue(boardTable.rows().stream().allMatch(r -> r.get(14).kind() == ReportDocument.CellKind.STATUS));

        // Verify all 3 file formats (PDF, CSV, XLSX) in MASKED mode carry the observation tokens and zero planted raw values.
        ReportDocument maskedProjected = project(build(proposal(), MASKED), ProjectionMode.MASKED);

        // 1. CSV golden structure & observation tokens
        String maskedCsv = new String(new CsvReportRenderer().render(maskedProjected), StandardCharsets.UTF_8);
        for (String expected : List.of(
                "\"Observation state\",\"STALE_SNAPSHOT\"",
                "\"Latest passive observation at (UTC)\",\"2026-11-29T10:00:00Z\"",
                "\"Figure\",\"Passive observation\",\"STALE_SNAPSHOT\",\"WARN\"",
                "\"Table\",\"Action and behavioural-effect summary - Passive observation summary\"",
                "\"REMOVAL_OBSERVED\",\"1\"",
                "\"DISABLE_OBSERVED\",\"1\"",
                "\"REORDER_OBSERVED\",\"1\"",
                "\"KEPT_INVALIDATED\",\"1\"")) {
            assertTrue(maskedCsv.contains(expected), "CSV missing expected golden line: " + expected);
        }
        assertFalse(maskedCsv.contains("MERGE_SHA:"));
        for (String raw : PolicyProposalReportFixture.RAW_VALUES) {
            assertFalse(maskedCsv.contains(raw), "CSV MASKED leaked " + raw);
        }

        // 2. PDF extracted text & byte-scan golden check
        byte[] pdfBytes = new PdfReportRenderer().render(maskedProjected);
        String pdfScan = ReportMaskingBytesTest.scan(ReportFormat.PDF, pdfBytes);
        for (String expected : List.of("STALE_SNAPSHOT", "Passive observation summary", "REMOVAL_OBSERVED",
                "DISABLE_OBSERVED", "REORDER_OBSERVED", "KEPT_INVALIDATED", "2026-11-29T10:00:00Z")) {
            assertTrue(pdfScan.contains(expected), "PDF text missing: " + expected);
        }
        assertFalse(pdfScan.contains("MERGE_SHA:"));
        for (String raw : PolicyProposalReportFixture.RAW_VALUES) {
            assertFalse(pdfScan.contains(raw), "PDF MASKED leaked " + raw);
        }

        // 3. XLSX sheets, frozen bold headers, autofilter, and observation cells
        byte[] xlsxBytes = new XlsxReportRenderer().render(maskedProjected);
        String xlsxScan = ReportMaskingBytesTest.scan(ReportFormat.XLSX, xlsxBytes);
        for (String raw : PolicyProposalReportFixture.RAW_VALUES) {
            assertFalse(xlsxScan.contains(raw), "XLSX MASKED leaked " + raw);
        }
        try (XSSFWorkbook wb = new XSSFWorkbook(new ByteArrayInputStream(xlsxBytes))) {
            XSSFSheet obsSheet = wb.getSheet("Passive observation summary");
            assertTrue(obsSheet != null, "Passive observation summary sheet exists");
            assertTrue(obsSheet.getRow(1).getCell(0).getCellStyle().getFont().getBold());
            assertEquals("A2:C10", obsSheet.getCTWorksheet().getAutoFilter().getRef());
            assertEquals("REMOVAL_OBSERVED", obsSheet.getRow(3).getCell(0).getStringCellValue());
            assertEquals("1", obsSheet.getRow(3).getCell(1).getStringCellValue());

            XSSFSheet changeBoard = wb.getSheet("Change board");
            assertEquals("REMOVAL_OBSERVED", changeBoard.getRow(2).getCell(14).getStringCellValue());
            assertEquals("DISABLE_OBSERVED", changeBoard.getRow(3).getCell(14).getStringCellValue());
            assertEquals("REORDER_OBSERVED", changeBoard.getRow(4).getCell(14).getStringCellValue());
            assertEquals("KEPT_INVALIDATED", changeBoard.getRow(5).getCell(14).getStringCellValue());
        }
    }

    @Test
    void s12MergePassiveObservationPrintsCreatedObservedAndDisableObservedInPol01WithoutRawLeakage() throws Exception {
        fx.mergeItem = true;
        fx.mergeShape = proposedShape();
        fx.observationState = "OBSERVED_COMPLETE";
        fx.itemObservations = List.of("REMOVAL_OBSERVED", "DISABLE_OBSERVED", "REORDER_OBSERVED", "KEPT_VALID", "MERGE_OBSERVED");
        fx.itemObservedAt = "2026-12-18T10:00:00Z";
        Map<String, Object> mergeObs = new java.util.LinkedHashMap<>();
        mergeObs.put("newRuleObservation", "CREATED_OBSERVED");
        mergeObs.put("createdRuleKey", "name:[\"Pre rules\", \"Pre rules\", \"synthetic-raw-created-rule\"]");
        mergeObs.put("createdRuleId", "r-created-99");
        mergeObs.put("createdRuleNumber", 3);
        mergeObs.put("driftReason", null);
        mergeObs.put("memberObservations", List.of(
                Map.of("ruleKey", "uuid:aaaa-9", "ruleId", "r-9", "number", 4, "memberObservation", "DISABLE_OBSERVED"),
                Map.of("ruleKey", "uuid:aaaa-5", "ruleId", "r-5", "number", 12, "memberObservation", "DISABLE_OBSERVED")));
        fx.mergeObservation = mergeObs;

        ReportDocument rawDoc = build(proposal(), RAW);
        List<String> obsRow = ReportFixtures.rows(rawDoc, "merge_observation").get(0);
        assertEquals("5", obsRow.get(0));
        assertEquals("CREATED_OBSERVED", obsRow.get(1));
        assertTrue(obsRow.get(2).contains("#3"), obsRow.get(2));
        assertEquals("-", obsRow.get(3));
        assertTrue(obsRow.get(4).contains("DISABLE_OBSERVED"), obsRow.get(4));

        ReportDocument maskedProjected = project(build(proposal(), MASKED), ProjectionMode.MASKED);
        String maskedCsv = new String(new CsvReportRenderer().render(maskedProjected), StandardCharsets.UTF_8);
        assertTrue(maskedCsv.contains("CREATED_OBSERVED"), maskedCsv);
        assertTrue(maskedCsv.contains("DISABLE_OBSERVED"), maskedCsv);
        assertFalse(maskedCsv.contains("synthetic-raw-created-rule"), "fallback createdRuleKey must be masked in MASKED POL-01");
        for (String raw : PolicyProposalReportFixture.RAW_VALUES) {
            assertFalse(maskedCsv.contains(raw), "CSV MASKED leaked " + raw);
        }

        byte[] pdfBytes = new PdfReportRenderer().render(maskedProjected);
        String pdfScan = ReportMaskingBytesTest.scan(ReportFormat.PDF, pdfBytes);
        assertTrue(pdfScan.contains("CREATED_OBSERVED"));
        assertFalse(pdfScan.contains("synthetic-raw-created-rule"));
    }
}

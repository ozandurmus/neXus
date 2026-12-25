package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.report.ReportRunStore;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.policy.CutoverAssessment;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * ACI step 1 CSV export: ACI-01 through Reports R1 (ACI segmentation design 4.7; PO decision record 2026-11-14). The
 * builder over a synthetic stored assessment, then the real {@link ReportService} (direct executor, encrypted file
 * store, in-memory run store with the V190 audit rows) for the view, rights, stored-file and refusal behaviour.
 * Synthetic names and documentation ranges only; raw values are planted so a masked file can be proven free of them.
 */
class CutoverImpactReportTest {

    private static final Instant NOW = Instant.parse("2026-11-29T12:00:00Z");
    private static final Pattern FORBIDDEN = Pattern.compile("\\b(safe|ready|pass|passed|healthy|symmetric)\\b", Pattern.CASE_INSENSITIVE);

    private static final String SECADMIN = "synthetic-secadmin";
    private static final String COMPLIANCE = "synthetic-compliance";
    private static final String VIEWER = "synthetic-viewer";
    private static final String AIVIEW = "synthetic-aiview";
    private static final String AIVIEW_SECADMIN = "synthetic-aiview-secadmin";
    private static final String OPERATOR = "synthetic-operator";
    private static final Map<String, Set<String>> ROLES = Map.of(
            SECADMIN, Set.of(RoleToken.SECURITY_ADMIN),
            COMPLIANCE, Set.of(RoleToken.COMPLIANCE_ADMIN),
            VIEWER, Set.of(RoleToken.VIEWER),
            AIVIEW, Set.of(RoleToken.REPLAY_VIEWER),
            AIVIEW_SECADMIN, Set.of(RoleToken.REPLAY_VIEWER, RoleToken.SECURITY_ADMIN),
            OPERATOR, Set.of(RoleToken.OPERATOR));

    @TempDir Path root;
    private ReportFixtures.Data data;
    private CutoverImpactFixture fx;
    private InMemoryReportRunStore runs;
    private ReportService service;

    @BeforeEach
    void setUp() {
        data = new ReportFixtures.Data();
        fx = data.cutover;
        runs = new InMemoryReportRunStore();
        FileArtefactStore store = ReportServiceTest.store(root);
        service = new ReportService(data, runs, store, ReportFixtures.masker(),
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

    private static ReportParameters params(String assessmentId) {
        return ReportParameters.parse(ReportTemplate.ACI_01, null, null, null, null, null, null, assessmentId, NOW);
    }

    private ReportDocument build(ReportBuilder.Caller caller) {
        return new CutoverImpactReportBuilder().build(new ReportBuilder.Context(ReportTemplate.ACI_01,
                params(CutoverImpactFixture.ASSESSMENT_ID), NOW, "synthetic-actor", caller), data);
    }

    private static final ReportBuilder.Caller RAW_ALL = new ReportBuilder.Caller(ProjectionMode.RAW, false, true, false, true);

    private static String csv(ReportDocument doc, ProjectionMode mode) {
        ReportDocument projected = ReportFixtures.masker().project(doc, mode);
        return new String(new CsvReportRenderer().render(projected), StandardCharsets.UTF_8);
    }

    private ReportDocument preview(String actor, boolean replayViewer, ProjectionMode mode) {
        return service.preview(actor, replayViewer, ReportTemplate.ACI_01, params(CutoverImpactFixture.ASSESSMENT_ID), mode);
    }

    private ReportRunStore.RunRow submit(String actor, boolean replayViewer, ProjectionMode mode) {
        return service.submit(actor, replayViewer, ReportTemplate.ACI_01, params(CutoverImpactFixture.ASSESSMENT_ID), mode,
                ReportFormat.CSV);
    }

    private String download(String actor, boolean replayViewer, UUID runId) throws Exception {
        try (InputStream in = service.download(actor, replayViewer, runId).stream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static void assertInOrder(String text, String... markers) {
        int from = -1;
        for (String marker : markers) {
            int at = text.indexOf(marker, from + 1);
            assertTrue(at > from, "'" + marker + "' is missing or out of order in the file");
            from = at;
        }
    }

    // ------------------------------------------------------------------ content

    @Test
    void theFileHasEverySectionInTheDocumentedOrderEachRowTypeInItsOwnLabelledBlock() {
        ReportDocument doc = build(RAW_ALL);
        assertEquals(List.of("assessment", "counts", "would_drop", "not_decided", "missing_rules", "would_allow", "not_evaluable", "limits"),
                doc.sections().stream().map(ReportDocument.Section::id).toList());
        assertEquals(List.of("header", "coverage", "evidence_age"),
                doc.sections().get(0).tables().stream().map(ReportDocument.Table::id).toList());
        String csv = csv(doc, ProjectionMode.RAW);
        assertInOrder(csv, "\"Table\",\"Assessment - Header\"", "\"Table\",\"Assessment - What this verdict covers, and what it does not\"",
                "\"Table\",\"Assessment - Evidence age at generation\"", "\"Table\",\"Counts per decision - Counts\"",
                "\"Table\",\"Would drop · 2 - Flows\"", "\"Table\",\"Not decided · ", "\"Table\",\"Missing rules · 1 - Missing-rule groups\"",
                "\"Table\",\"Would allow · 1 - Flows\"", "\"Table\",\"Not evaluable · 1 - Flows\"", "\"Section\",\"Limits of this assessment\"");
        assertTrue(csv.startsWith("\"Report\",\"ACI-01 Pre-cutover impact assessment\""));
        assertTrue(csv.contains("\"Parameter assessment_id\",\"" + CutoverImpactFixture.ASSESSMENT_ID + "\""));
        assertFalse(csv.contains("Parameter from"), "no date range is part of an ACI-01 run");
    }

    @Test
    void theHeaderCarriesTheAssessmentTheViewAndTheVerdictAsTheScreenWordsIt() {
        String csv = csv(build(RAW_ALL), ProjectionMode.RAW);
        for (String row : List.of(
                "\"Product version\",", "\"Generated at (UTC)\",\"2026-11-29T12:00:00Z\"", "\"Generated by\",\"synthetic-actor\"", "\"View\",\"Raw\"",
                "\"Assessment id\",\"" + CutoverImpactFixture.ASSESSMENT_ID + "\"", "\"Segment name\",\"" + CutoverImpactFixture.SEGMENT_NAME + "\"",
                "\"Segment revision (at assessment)\",\"3\"", "\"Target source\",\"Target: OPERATOR OVERRIDE\"",
                "\"Target firewall\",\"" + ReportFixtures.HOST_A + "\"", "\"Target vendor\",\"CP\"",
                "\"Target context\",\"Not stored with the assessment\"",
                "\"PAN zone pair (segment / peer)\",\"" + CutoverImpactFixture.ZONE_SEGMENT + " / " + CutoverImpactFixture.ZONE_PEER + "\"",
                "\"Engine version\",\"cutover-1\"", "\"Assessed at\",\"2026-11-29T10:00:00Z\"", "\"Status\",\"Complete\"",
                "\"Verdict\",\"Blockers found\"", "\"Verdict line\",\"" + fx.assessment.get("headline") + "\"", "\"Stale\",\"No\"")) {
            assertTrue(csv.contains(row), "header row missing: " + row);
        }
        // Evidence age is the age of the evidence at generation: offset timestamps are read, nothing is guessed.
        assertTrue(csv.contains("\"Assessment made\",\"2026-11-29T10:00:00Z\",\"2 h\""), csv);
        assertTrue(csv.contains("\"Target policy snapshot collected\",\"2026-11-29T08:00:00+00:00\",\"4 h\""));
        assertTrue(csv.contains("\"Old-path policy snapshot collected\",\"2026-11-28T08:00:00Z\",\"28 h\""));
        assertTrue(csv.contains("\"Logged period (age of its end)\",\"2026-11-01T00:00:00Z – 2026-11-08T00:00:00Z\",\"21 d\""));
        // Counts per decision, each saying what it counts.
        assertTrue(csv.contains("\"Would drop\",\"2\",\"distinct flows the target policy would drop\""));
        assertTrue(csv.contains("\"Logged connections\",\"90\""));
    }

    @Test
    void everyCoverageCodeIsPrintedWithItsSentenceAndCount() {
        String csv = csv(build(RAW_ALL), ProjectionMode.RAW);
        @SuppressWarnings("unchecked") List<Map<String, Object>> coverage = (List<Map<String, Object>>) fx.assessment.get("coverage");
        assertEquals(CutoverAssessment.COVERAGE, Set.copyOf(coverage.stream().map(c -> (String) c.get("code")).toList()));
        for (Map<String, Object> item : coverage) {
            String code = (String) item.get("code");
            String sentence = CutoverImpactWording.coverage(item);
            assertNotEquals(code, sentence, code + " has a sentence of its own");
            assertTrue(csv.contains("\"" + code + "\",\"" + sentence + "\","), "coverage row for " + code);
        }
        assertTrue(csv.contains("1,234 rows could not be read."), "counts read as the screen reads them");
        assertTrue(csv.contains("\"INVALID_ROWS\",\"1,234 rows could not be read.\",\"1234\""));
        assertEquals("UNKNOWN", CutoverImpactWording.coverage(Map.of()));
        assertEquals("SOMETHING_NEW", CutoverImpactWording.coverage(Map.of("code", "SOMETHING_NEW")), "an unknown code is shown, never dropped");
    }

    private static void assertNotEquals(String a, String b, String message) {
        assertFalse(a.equals(b), message);
    }

    @Test
    void everyDecisionReasonIsPrintedAsItsCodeAndItsSentence() {
        String csv = csv(build(RAW_ALL), ProjectionMode.RAW);
        for (String reason : CutoverAssessment.REASONS) {
            String sentence = CutoverImpactWording.reasonSentence(reason);
            if (reason.matches("[A-Z][A-Z0-9_]+")) assertNotNull(sentence, "the coded reason " + reason + " has a sentence");
            String expected = "\"" + reason + "\",\"" + (sentence == null ? reason : sentence) + "\"";
            assertTrue(csv.contains(expected), "reason row for " + reason);
        }
        assertTrue(csv.contains("\"VENDOR_POLICY_NOT_EVALUABLE\",\"A policy is stored for the target firewall, but the lookup does not evaluate"));
        assertEquals("UNKNOWN", CutoverImpactWording.reasonText(""));
        assertTrue(CutoverImpactWording.reasonText("ASSESSMENT_TIME_LIMIT").endsWith("(ASSESSMENT_TIME_LIMIT)"));
    }

    @Test
    void flagsAndTheConditionalRuleAreWordedAsTheScreenWordsThem() {
        String csv = csv(build(RAW_ALL), ProjectionMode.RAW);
        assertTrue(csv.contains("ALREADY_DROPPED_TODAY: Already dropped today: the log records this flow as dropped on the current path."));
        assertTrue(csv.contains("CONDITIONAL_RULE: Rule #3 " + CutoverImpactFixture.CONDITIONAL_RULE_NAME
                + " (accept) could match only if time, vpn hold; not decided. | OLD_PATH_ALLOWED: Old path: allowed."));
        assertTrue(csv.contains("OLD_PATH_DROPPED: Old path: dropped."));
        assertTrue(csv.contains("\"Would allow (first matching rule)\""), "the old-path decision reads as the screen words it");
    }

    @Test
    void aBlockWhoseStoredRowsAreFewerThanItsCountSaysHowManyAreNotStored() {
        fx.counts().put("WOULD_DROP", 5L);
        fx.counts().put("missingRuleGroups", 4L);
        ReportDocument doc = build(RAW_ALL);
        Map<String, List<String>> notes = new java.util.LinkedHashMap<>();
        for (var s : doc.sections()) notes.put(s.id(), s.notes());
        assertTrue(notes.get("would_drop").contains("Would drop: +3 more not stored"), notes.get("would_drop").toString());
        assertTrue(notes.get("missing_rules").contains("Missing rules: +3 more not stored"));
        for (String untouched : List.of("not_decided", "would_allow", "not_evaluable")) {
            assertTrue(notes.get(untouched).stream().noneMatch(n -> n.contains("more not stored")), untouched);
        }
        assertTrue(csv(doc, ProjectionMode.RAW).contains("\"Note\",\"Would drop: +3 more not stored\""));
    }

    @Test
    void theExpiredNoteNamesTheStoredRetentionDays() {
        fx.expired = true;
        fx.retentionDays = 30;
        var drop = build(RAW_ALL).sections().stream().filter(s -> s.id().equals("would_drop")).findFirst().orElseThrow();
        assertTrue(drop.notes().contains("Flow rows were removed after 30 days (retention); the verdict and counts are kept."), drop.notes().toString());
        assertFalse(drop.notes().contains(CutoverImpactReportBuilder.EXPIRED_NOTE));
    }

    @Test
    void anAssessmentPastRetentionSaysItsFlowRowsWereRemovedNeverNoFlows() {
        fx.expired = true;
        ReportDocument doc = build(RAW_ALL);
        var drop = doc.sections().stream().filter(s -> s.id().equals("would_drop")).findFirst().orElseThrow();
        assertTrue(drop.notes().contains(CutoverImpactReportBuilder.EXPIRED_NOTE));
        assertTrue(drop.notes().contains("Would drop: +2 more not stored"));
        assertTrue(drop.tables().get(0).rows().isEmpty());
        assertEquals("No flow is would drop in this assessment.", drop.tables().get(0).emptyText());
    }

    @Test
    void aStaleAssessmentSaysSoAndNoWordOfTheFileSaysSafeReadyPassHealthyOrSymmetric() {
        fx.assessment.put("stale", true);
        fx.assessment.put("staleReasons", List.of("SEGMENT_CHANGED", "TARGET_POLICY_CHANGED"));
        ReportDocument doc = build(RAW_ALL);
        assertEquals("STALE: the segment was edited after this assessment; a newer snapshot of the target policy is stored. "
                + "Run a new assessment before relying on it.", doc.notices().get(0));
        for (ReportBuilder.Caller caller : List.of(RAW_ALL, new ReportBuilder.Caller(ProjectionMode.MASKED, false, false, false, false),
                new ReportBuilder.Caller(ProjectionMode.MASKED, true, true, false, false))) {
            for (ProjectionMode mode : ProjectionMode.values()) {
                var matcher = FORBIDDEN.matcher(csv(build(caller), mode));
                assertFalse(matcher.find(), "a forbidden word in the " + mode + " file");
            }
        }
        for (String limit : CutoverImpactWording.LIMITS) assertFalse(FORBIDDEN.matcher(limit).find(), limit);
        assertTrue(CutoverImpactWording.LIMITS.get(0).contains("not proof"), "the limits state it is not proof");
    }

    @Test
    void theWordsMatchTheScreensWordsInCutoverWordingTs() throws Exception {
        Path ts = locate("ui2/frontend/src/product-modules/policy/cutover/cutoverWording.ts");
        org.junit.jupiter.api.Assumptions.assumeTrue(ts != null, "the frontend source is not next to this module");
        String source = Files.readString(ts, StandardCharsets.UTF_8);
        for (String sentence : CutoverImpactWording.REASON_SENTENCE.values()) assertTrue(source.contains(sentence), sentence);
        for (String code : CutoverAssessment.COVERAGE) {
            if (code.equals("LOG_RULE_COMPARISON")) {
                // The screen builds this sentence in a helper around three counts; the fixed words must be the same on both sides.
                Map<String, Object> compared = Map.of("code", code, "agreeRows", 1, "disagreeRows", 2, "unknownRows", 3);
                assertEquals("Log rule column compared with the old-path policy: 1 rows agree, 2 disagree, 3 cannot be compared. "
                        + "This assumes the export comes from the old-path firewall.", CutoverImpactWording.coverage(compared));
                for (String fixed : List.of("Log rule column compared with the old-path policy: ", " rows agree, ", " disagree, ",
                        " cannot be compared. This assumes the export comes from the old-path firewall.")) {
                    assertTrue(source.contains(fixed), "coverage " + code + ": " + fixed);
                }
                String unmatched = CutoverImpactWording.coverage(Map.of("code", code, "oldPath", false));
                assertTrue(source.contains(unmatched), "coverage " + code + ": " + unmatched);
                continue;
            }
            Map<String, Object> item = new java.util.LinkedHashMap<>(Map.of("code", code, "count", 1234, "periodStart", "P1", "periodEnd", "P2"));
            String sentence = CutoverImpactWording.coverage(item).replace("1,234", "${count(item)}")
                    .replace("P1", "${stamp(item.periodStart)}").replace("P2", "${stamp(item.periodEnd)}");
            assertTrue(source.contains(sentence), "coverage " + code + ": " + sentence);
        }
        for (String word : List.of("Blockers found", "Not decided", "No blockers in evaluated flows", "No evidence", "Would drop", "Not evaluable",
                "Would allow", "Target: computed path", "Target: OPERATOR OVERRIDE", "Segment → peer", "Peer → segment")) {
            assertTrue(source.contains("\"" + word + "\""), word);
        }
        for (String flag : List.of("ALREADY_DROPPED_TODAY", "OLD_PATH_ALLOWED", "OLD_PATH_DROPPED", "OLD_PATH_NOT_DECIDED")) {
            String sentence = CutoverImpactWording.flag(flag, null, List.of());
            assertTrue(source.contains("\"" + sentence + "\""), flag);
        }
        for (String reason : List.of("SEGMENT_CHANGED", "TARGET_POLICY_CHANGED", "OLD_POLICY_CHANGED", "POLICY_NOT_FOUND", "TOPOLOGY_CHANGED")) {
            assertTrue(source.contains("\"" + CutoverImpactWording.staleReason(reason) + "\""), reason);
        }
    }

    private static Path locate(String repoRelative) {
        for (Path p = Path.of("").toAbsolutePath(); p != null; p = p.getParent()) {
            Path candidate = p.resolve(repoRelative);
            if (Files.isRegularFile(candidate)) return candidate;
        }
        return null;
    }

    // ------------------------------------------------------------------ the caller's view

    @Test
    void aMaskedViewCarriesNoRawNameAddressZoneOrRuleNameAndTheAddressesAreTheScreensMaskedOnes() {
        // aiview (a replay viewer holding policy_read) and a MASKED request by an admin read the same masked view.
        for (ReportBuilder.Caller caller : List.of(new ReportBuilder.Caller(ProjectionMode.MASKED, true, true, false, false),
                new ReportBuilder.Caller(ProjectionMode.MASKED, false, true, false, true))) {
            String csv = csv(build(caller), ProjectionMode.MASKED);
            for (String raw : CutoverImpactFixture.RAW_VALUES) assertFalse(csv.contains(raw), "a masked file carries " + raw);
            assertFalse(csv.contains("\"View\",\"Raw\""));
            assertTrue(csv.contains("\"View\",\"Masked\""));
            assertTrue(csv.contains(fx.screenMaskedAddress(CutoverImpactFixture.SRC_1)), "the screen's masked address, not a second masker");
            assertTrue(csv.contains(fx.screenMaskedAddress(CutoverImpactFixture.DST_1)));
            assertTrue(csv.contains("FW-"), "the target firewall is a pseudonym");
            // Rule identity follows policy_read: with it, the screen's rule pseudonyms (the number as it is).
            assertTrue(csv.contains("\"7\",\"" + CutoverImpactFixture.RULE_UID + "\",\""), csv);
            assertFalse(csv.contains(CutoverImpactWording.RULE_WITHHELD));
        }
    }

    @Test
    void withoutPolicyReadNoRuleIdentityIsPrintedInAnyView() {
        for (ProjectionMode mode : ProjectionMode.values()) {
            ReportBuilder.Caller caller = new ReportBuilder.Caller(mode, false, false, false, mode == ProjectionMode.RAW);
            String csv = csv(build(caller), mode);
            assertFalse(csv.contains(CutoverImpactFixture.RULE_NAME), mode + ": the rule name");
            assertFalse(csv.contains(CutoverImpactFixture.RULE_UID), mode + ": the rule uid");
            assertFalse(csv.contains(CutoverImpactFixture.CONDITIONAL_RULE_NAME), mode + ": the conditional rule");
            assertFalse(csv.contains(CutoverImpactFixture.OLD_RULE_NAME), mode + ": the old-path rule");
            assertTrue(csv.contains("\"" + CutoverImpactWording.RULE_WITHHELD + "\",\"" + CutoverImpactWording.RULE_WITHHELD + "\",\""
                    + CutoverImpactWording.RULE_WITHHELD + "\""), mode + ": the three rule columns say why");
            assertTrue(csv.contains("Rule " + CutoverImpactWording.RULE_WITHHELD + " could match only if"));
        }
    }

    @Test
    void aRawViewCarriesTheRealValuesAndTheCsvGuardEscapesAFormulaStartingCell() {
        String csv = csv(build(RAW_ALL), ProjectionMode.RAW);
        for (String raw : List.of(CutoverImpactFixture.SEGMENT_NAME, CutoverImpactFixture.RULE_NAME, CutoverImpactFixture.SRC_1,
                CutoverImpactFixture.DST_1, ReportFixtures.HOST_A, CutoverImpactFixture.ZONE_PEER)) {
            assertTrue(csv.contains(raw), "a raw file carries " + raw + ", or the masked scans prove nothing");
        }
        assertTrue(csv.contains("\"'" + CutoverImpactFixture.FORMULA_RULE_NAME.replace("\"", "\"\"") + "\""), "the planted =HYPERLINK is escaped");
        assertFalse(csv.contains("\"" + CutoverImpactFixture.FORMULA_RULE_NAME.replace("\"", "\"\"")), "never a bare formula");
        for (String lead : List.of("=", "+", "-", "@")) {
            assertEquals("\"'" + lead + "x\"", CsvReportRenderer.cell(lead + "x"), lead + " leads a formula");
        }
    }

    // ------------------------------------------------------------------ through the report service

    @Test
    void aiviewGetsTheMaskedFileThroughTheServiceAndNeverARawOne() throws Exception {
        var row = submit(AIVIEW, true, ProjectionMode.MASKED);
        assertEquals("SUCCEEDED", row.state());
        assertEquals("ACI-01", row.templateId());
        assertEquals("CSV", row.format());
        String file = download(AIVIEW, true, row.runId());
        for (String raw : CutoverImpactFixture.RAW_VALUES) assertFalse(file.contains(raw), "aiview's stored file carries " + raw);
        assertTrue(file.contains(fx.screenMaskedAddress(CutoverImpactFixture.SRC_1)));
        assertTrue(file.contains("\"Projection\",\"MASKED"), file.substring(0, 200));
        var refused = assertThrows(ReportService.Refusal.class, () -> submit(AIVIEW, true, ProjectionMode.RAW));
        assertEquals("RAW_VIEW_REFUSED", refused.code());
        var refusedBoth = assertThrows(ReportService.Refusal.class, () -> submit(AIVIEW_SECADMIN, true, ProjectionMode.RAW));
        assertEquals("RAW_VIEW_REFUSED", refusedBoth.code(), "a replay viewer bound to an admin role never gets RAW");
        // aiview never reads a RAW run another session made.
        var raw = submit(SECADMIN, false, ProjectionMode.RAW);
        var hidden = assertThrows(ReportService.Refusal.class, () -> service.download(AIVIEW, true, raw.runId()));
        assertEquals("RAW_VIEW_REFUSED", hidden.code());
    }

    @Test
    void rawNeedsReportRawViewAndAMaskedRoleGetsMaskedBytesWithoutRuleIdentity() throws Exception {
        var raw = submit(SECADMIN, false, ProjectionMode.RAW);
        String rawFile = download(SECADMIN, false, raw.runId());
        assertTrue(rawFile.contains(CutoverImpactFixture.SEGMENT_NAME) && rawFile.contains(CutoverImpactFixture.RULE_NAME));
        assertTrue(rawFile.contains("\"Projection\",\"RAW"));

        // The compliance admin reads assessments and, since module structure step 2 (contract section 4.4), policy
        // read-only, but holds no report_raw_view: RAW is refused, and its masked file keeps the rule identity (policy_read)
        // while every raw name stays masked.
        var refused = assertThrows(ReportService.Refusal.class, () -> submit(COMPLIANCE, false, ProjectionMode.RAW));
        assertEquals("RAW_VIEW_REFUSED", refused.code());
        var masked = submit(COMPLIANCE, false, ProjectionMode.MASKED);
        String file = download(COMPLIANCE, false, masked.runId());
        for (String value : CutoverImpactFixture.RAW_VALUES) assertFalse(file.contains(value), "a masked role's file carries " + value);
        assertTrue(file.contains(CutoverImpactFixture.RULE_UID));
        assertFalse(file.contains(CutoverImpactWording.RULE_WITHHELD));
        var hidden = assertThrows(ReportService.Refusal.class, () -> service.download(COMPLIANCE, false, raw.runId()));
        assertEquals("RAW_VIEW_REFUSED", hidden.code());
        // The viewer holds cutover_assessment_read and policy_read (section 4.4): a masked file, with rule identity.
        String viewerFile = download(VIEWER, false, submit(VIEWER, false, ProjectionMode.MASKED).runId());
        for (String value : CutoverImpactFixture.RAW_VALUES) assertFalse(viewerFile.contains(value), "the viewer's file carries " + value);
        assertFalse(viewerFile.contains(CutoverImpactWording.RULE_WITHHELD));
    }

    @Test
    void aCallerWithoutTheAssessmentReadIsRefusedByNameAndNothingIsStored() {
        var refused = assertThrows(ReportService.Refusal.class, () -> submit(OPERATOR, false, ProjectionMode.MASKED));
        assertEquals("DOMAIN_READ_REQUIRED", refused.code());
        assertTrue(refused.getMessage().contains(ActionRegistry.CUTOVER_ASSESSMENT_READ));
        assertEquals(List.of(ActionRegistry.CUTOVER_ASSESSMENT_READ), service.missingDomainReads(OPERATOR, ReportTemplate.ACI_01));
        assertTrue(runs.rows.isEmpty());
        var preview = assertThrows(ReportService.Refusal.class, () -> preview(OPERATOR, false, ProjectionMode.MASKED));
        assertEquals("DOMAIN_READ_REQUIRED", preview.code());
        assertEquals(List.of(ActionRegistry.CUTOVER_ASSESSMENT_READ), ReportTemplate.ACI_01.domainReadActions());
    }

    @Test
    void anUnknownAssessmentIsRefusedByNameBeforeAnyRunExistsAndPdfIsNotGenerated() {
        var unknown = assertThrows(ReportService.Refusal.class, () -> service.submit(SECADMIN, false, ReportTemplate.ACI_01,
                params(CutoverImpactFixture.UNKNOWN_ID), ProjectionMode.MASKED, ReportFormat.CSV));
        assertEquals(404, unknown.status());
        assertEquals("ASSESSMENT_NOT_FOUND", unknown.code());
        assertTrue(runs.rows.isEmpty(), "no run row for an unknown assessment");
        var preview = assertThrows(ReportService.Refusal.class, () -> service.preview(SECADMIN, false, ReportTemplate.ACI_01,
                params(CutoverImpactFixture.UNKNOWN_ID), ProjectionMode.MASKED));
        assertEquals("ASSESSMENT_NOT_FOUND", preview.code());
        for (ReportFormat format : List.of(ReportFormat.PDF, ReportFormat.XLSX)) {
            var refused = assertThrows(ReportService.Refusal.class, () -> service.submit(SECADMIN, false, ReportTemplate.ACI_01,
                    params(CutoverImpactFixture.ASSESSMENT_ID), ProjectionMode.MASKED, format));
            assertEquals("INVALID_FORMAT", refused.code(), format.name());
            assertTrue(refused.getMessage().contains("CSV") && !refused.getMessage().contains("PDF"));
        }
        assertEquals(List.of(ReportFormat.CSV), ReportTemplate.ACI_01.fileFormatsOrdered());
    }

    @Test
    void anAbsentCutoverSourceFailsTheRunClosedNeverAsNoFlows() {
        // A report data without a cutover source: the interface default fails closed.
        ReportData withoutSource = new ReportData() {
            @Override public List<com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> devices() { return List.of(); }
            @Override public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.ComplianceRow> complianceEvaluations() { return List.of(); }
            @Override public Map<String, Instant> newestInventory() { return Map.of(); }
            @Override public Map<String, Instant> newestConfiguration() { return Map.of(); }
            @Override public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.BackupRow> latestBackups(Instant from, Instant to) { return List.of(); }
            @Override public List<com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.DeviationRow> sizeDeviations(Instant from, Instant to) { return List.of(); }
            @Override public List<HaUnit> haUnits(String actor) { return List.of(); }
        };
        var absent = new ReportService(withoutSource, runs, ReportServiceTest.store(root), ReportFixtures.masker(), new ReportExecutor(Runnable::run, 2, Duration.ofSeconds(1)),
                new ReportAccess(rbac(), new ActionRegistry()), Clock.fixed(NOW, ZoneOffset.UTC));
        var refused = assertThrows(ReportService.Refusal.class, () -> absent.submit(SECADMIN, false, ReportTemplate.ACI_01,
                params(CutoverImpactFixture.ASSESSMENT_ID), ProjectionMode.MASKED, ReportFormat.CSV));
        assertEquals("ASSESSMENTS_UNAVAILABLE", refused.code());
    }

    @Test
    void theStoredFileSha256EqualsTheManifestHashOfItsAuditRowBeforeAnyByteIsStreamed() throws Exception {
        var row = submit(SECADMIN, false, ProjectionMode.RAW);
        assertEquals("SUCCEEDED", row.state());
        var manifest = runs.artefacts.get(row.artefactId());
        var generate = runs.audit.stream().filter(a -> a.runId().equals(row.runId())
                && ReportRunStore.ACTION_GENERATE.equals(a.action())).toList();
        assertEquals(1, generate.size(), "one generate audit row");
        assertEquals(manifest.artefactId(), generate.get(0).artefactId(), "the audit row names the stored file");
        assertEquals("ACI-01", generate.get(0).templateId());
        assertEquals("RAW", generate.get(0).projection());
        assertTrue(generate.get(0).parametersJson().contains(CutoverImpactFixture.ASSESSMENT_ID), "the audited parameters name the assessment");
        int before = runs.audit.size();
        byte[] bytes;
        try (InputStream in = service.download(SECADMIN, false, row.runId()).stream()) {
            assertEquals(before + 1, runs.audit.size(), "the download audit row exists before the first byte is read");
            bytes = in.readAllBytes();
        }
        assertEquals(manifest.plaintextSha256(), sha256(bytes), "stored file sha256 = manifest hash");
        assertEquals(bytes.length, row.plaintextBytes().longValue());
        assertTrue(runs.events.contains("audit-download"));
    }

    // ------------------------------------------------------------------ parameters

    @Test
    void parametersTakeExactlyOneWellFormedAssessmentIdAndRefuseTheRest() {
        var p = params(CutoverImpactFixture.ASSESSMENT_ID);
        assertEquals(Map.of("assessment_id", CutoverImpactFixture.ASSESSMENT_ID), p.asMap());
        assertEquals("ASSESSMENT_ID_REQUIRED", assertThrows(ReportParameters.Invalid.class, () -> params(null)).code());
        assertEquals("INVALID_ASSESSMENT_ID", assertThrows(ReportParameters.Invalid.class, () -> params("Not-An-Id")).code());
        assertEquals("INVALID_ASSESSMENT_ID", assertThrows(ReportParameters.Invalid.class,
                () -> params("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA")).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(ReportTemplate.ACI_01,
                "2026-11-01", null, null, null, null, null, CutoverImpactFixture.ASSESSMENT_ID, NOW)).code());
        assertEquals("INVALID_FRAMEWORK", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(ReportTemplate.ACI_01,
                null, null, "CIS", null, null, null, CutoverImpactFixture.ASSESSMENT_ID, NOW)).code());
        assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(ReportTemplate.ACI_01,
                null, null, null, "pol-1", null, null, CutoverImpactFixture.ASSESSMENT_ID, NOW)).code());
        for (ReportTemplate other : ReportTemplate.values()) {
            if (other == ReportTemplate.ACI_01) continue;
            assertEquals("INVALID_PARAMETER", assertThrows(ReportParameters.Invalid.class, () -> ReportParameters.parse(other, null, null, null,
                    null, null, null, CutoverImpactFixture.ASSESSMENT_ID, NOW)).code(), other.id());
        }
        assertNull(ReportParameters.parse(ReportTemplate.RPT_01, null, null, null, NOW).assessmentId());
        assertTrue(ReportTemplate.ACI_01.assessmentParameter());
        assertFalse(ReportTemplate.RPT_01.assessmentParameter());
    }

    @Test
    void v285AdmitsEveryCatalogueTemplateIdExpandSafe() throws Exception {
        String sql;
        try (InputStream in = getClass().getResourceAsStream("/db/migration/V285__reports_cutover_assessment.sql")) {
            assertNotNull(in, "V285 is on the classpath");
            sql = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        for (ReportTemplate t : ReportTemplate.values()) {
            // ADM-01 joined the CHECK in V287 (AdminAccountsReportTest).
            // ACC-01 joined the CHECK in V429 (AccessPathReportBuilderTest).
            if (t == ReportTemplate.ADM_01 || t == ReportTemplate.LIC_01 || t == ReportTemplate.POL_01
                    || t == ReportTemplate.ACC_01
                    || t == ReportTemplate.EXP_01 || t == ReportTemplate.SRC_01) continue;
            assertTrue(sql.contains("'" + t.id() + "'"), "report_run.template_id admits " + t.id());
        }
        assertTrue(sql.contains("ADD CONSTRAINT chk_report_run_template_id"));
        assertTrue(sql.contains(") NOT VALID;"), "added NOT VALID (expand-safe)");
        assertTrue(sql.contains("VALIDATE CONSTRAINT chk_report_run_template_id"));
        assertFalse(sql.contains("barrier-release"), "not a barrier release");
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("CREATE TABLE"), "no new table");
        assertFalse(sql.toUpperCase(java.util.Locale.ROOT).contains("ADD COLUMN"), "no new column");
    }
}

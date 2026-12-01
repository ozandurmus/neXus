package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.parser.PdfTextExtractor;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.BackupRow;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.ComplianceRow;
import com.securityexpert.nexus.ui2.persistence.report.JooqReportReadRepository.DeviationRow;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository.Revision;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository.ResolvedFinding;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceFixture;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvidenceReport;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.NotEvaluatedPolicy;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.PolicyCoverage;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredZoneDefinitionGap;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixSummaryView;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Zone matrix delivery step AFD-6 (ZONE_MATRIX_CONTRACT.md Amendment 2026-11-30, A.2, A.3, A.4 item 8.2, A.5 step 6):
 * the evidence report states the four Cisco ASA / FortiGate limitations, lists the ASA / FortiGate policy sources in its
 * scope, and shows their identity text only as pseudonyms in the masked view. Drives the real {@link ReportService}
 * over the real zone matrix services; the stored summary is extended with synthetic ASA / FortiGate rows. Synthetic
 * names only.
 */
class ZoneMatrixEvidenceReportAsaFgtTest {

    private static final Instant NOW = Instant.parse("2026-11-25T08:00:00Z");
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SECADMIN = "synthetic-secadmin";
    private static final String AIVIEW = "synthetic-aiview";

    /** A.3, verbatim from the contract file (the sentences wrap over two lines there). */
    private static final List<String> A3_SENTENCES = List.of(
            "ASA and FortiGate results are read from the stored running configuration of the unit; they are configured "
                    + "intent, not observed traffic or install state.",
            "ASA access rules match real addresses; an ACE written with a translated address is not modelled.",
            "Security-level and same-security checks that run before ACLs are not evaluated.",
            "FortiGate policy order and VIP semantics follow the cited sources; where a source does not state them the "
                    + "finding says UNKNOWN.");

    private static final String ASA_ACL = "FW-TANGO-04-OUTSIDE";
    private static final String ASA_SOURCE = "fw-tango-04-asa.planted.example";
    private static final String FGT_VDOM = "FW-TANGO-04-VDOM-DMZ";
    private static final String FGT_POLICY = "FW-JULIET-06-POLICY";
    private static final String FGT_SOURCE = "fw-juliet-06-fgt.planted.example";
    private static final String ASA_NAMEIF = "FW-TANGO-04-NAMEIF-INSIDE";
    private static final String ASA_ACE = "FW-TANGO-04-ACE-PLANTED";
    private static final String NE_ASA = "FW-ROMEO-02-NOTEVAL-ASA";
    private static final String NE_FGT = "FW-ROMEO-02-NOTEVAL-FGT";
    private static final String NE_OTHER = "FW-ROMEO-02-NOTEVAL-OTHER";
    private static final List<String> PLANTED = List.of(ASA_ACL, ASA_SOURCE, FGT_VDOM, FGT_POLICY, FGT_SOURCE,
            ASA_NAMEIF, ASA_ACE, NE_ASA, NE_FGT, NE_OTHER);
    private static final List<String> LEADS = List.of("=", "+", "-", "@");

    @TempDir Path root;
    private InMemoryReportRunStore runs;
    private FileArtefactStore store;
    private ZoneMatrixEvidenceFixture zm;
    private ReportService service;

    @BeforeEach
    void setUp() {
        runs = new InMemoryReportRunStore();
        store = ReportServiceTest.store(root);
        zm = new ZoneMatrixEvidenceFixture(NOW);
        var source = new AsaFgtSource(ZoneMatrixEvidenceReportBuilder.Source.of(zm.matrixService(), zm.runService(),
                zm.versions()));
        service = new ReportService(new ZoneMatrixOnlyData(source), runs, store, ReportFixtures.masker(),
                new ReportExecutor(Runnable::run, 2, Duration.ofSeconds(1)), new ReportAccess(rbac(), new ActionRegistry()),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @AfterEach
    void tearDown() {
        zm.close();
    }

    private static RbacEvaluator rbac() {
        RbacEvaluator rbac = mock(RbacEvaluator.class);
        var permitted = new RbacEvaluator.Decision(AuthzOutcome.PERMITTED, Optional.of("test"), Optional.empty(), Optional.empty());
        var denied = new RbacEvaluator.Decision(AuthzOutcome.DENIED, Optional.of("test"), Optional.empty(), Optional.empty());
        Map<String, Set<String>> roles = Map.of(SECADMIN, Set.of(RoleToken.SECURITY_ADMIN),
                AIVIEW, Set.of(RoleToken.REPLAY_VIEWER));
        when(rbac.evaluateAny(anyString(), anySet(), any())).thenAnswer(call -> {
            Set<?> wanted = call.getArgument(1);
            return roles.getOrDefault(call.getArgument(0), Set.of()).stream().anyMatch(wanted::contains) ? permitted : denied;
        });
        return rbac;
    }

    /** The production source whose stored summary also carries ASA / FortiGate rows (evaluated and not evaluated). */
    private static final class AsaFgtSource implements ZoneMatrixEvidenceReportBuilder.Source {
        private final ZoneMatrixEvidenceReportBuilder.Source delegate;

        AsaFgtSource(ZoneMatrixEvidenceReportBuilder.Source delegate) {
            this.delegate = delegate;
        }

        @Override
        public StoredSummary storedSummary() {
            StoredSummary real = delegate.storedSummary();
            PolicyCoverage t = real.policies().get(0);
            List<PolicyCoverage> policies = new ArrayList<>(real.policies());
            // ASA, snapshot 2 h old: CURRENT, with the security-level coverage item.
            policies.add(new PolicyCoverage("P-ASA", ASA_ACL, "ASA", "src-asa", ASA_SOURCE, "ctr-asa", null,
                    NOW.minus(Duration.ofHours(2)).toString(), 9, t.staleness(), "INCOMPLETE",
                    List.of(ZoneMatrixEvaluator.COVERAGE_ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED), 0,
                    t.latestCompleteRun(), t.latestRun()));
            // FortiGate, snapshot 30 h old: STALE (the 24 h interim threshold).
            policies.add(new PolicyCoverage("P-FGT", FGT_POLICY, "FGT", "src-fgt", FGT_SOURCE, "ctr-fgt", FGT_VDOM,
                    NOW.minus(Duration.ofHours(30)).toString(), 9, t.staleness(), "INCOMPLETE",
                    List.of(ZoneMatrixEvaluator.COVERAGE_FGT_POLICY_TABLES_NOT_ANALYSED), 0,
                    t.latestCompleteRun(), t.latestRun()));
            List<NotEvaluatedPolicy> notEvaluated = new ArrayList<>(real.notEvaluated());
            notEvaluated.add(new NotEvaluatedPolicy("N-ASA", NE_ASA, "ASA", "src-n-asa", ASA_SOURCE,
                    ZoneMatrixEvaluator.VENDOR_NOT_EVALUATED_IN_PHASE_REASON));
            notEvaluated.add(new NotEvaluatedPolicy("N-FGT", NE_FGT, "FGT", "src-n-fgt", FGT_SOURCE,
                    ZoneMatrixEvaluator.VENDOR_NOT_EVALUATED_IN_PHASE_REASON));
            notEvaluated.add(new NotEvaluatedPolicy("N-OTHER", NE_OTHER, "OTHER", "src-n-other", null,
                    ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON));
            // Formula-shaped names (ZM-28): one not-evaluated entry per leading character.
            for (String lead : LEADS) {
                notEvaluated.add(new NotEvaluatedPolicy("N-F" + lead, lead + "formula-asa", "ASA", "src-f", null,
                        ZoneMatrixEvaluator.VENDOR_NOT_EVALUATED_IN_PHASE_REASON));
            }
            List<StoredZoneDefinitionGap> gaps = new ArrayList<>(real.zoneDefinitionGaps());
            var found = real.findings().get(0);
            gaps.add(new StoredZoneDefinitionGap("P-ASA", found.runId(), found.versionId(), found.versionNumber(),
                    new ZoneMatrixRunRepository.ZoneDefinitionGap("ace-1", 4, ASA_ACE, ASA_NAMEIF + " in", List.of())));
            return new StoredSummary(real.evaluatedAt(), real.stalenessThreshold(), real.activeVersion(), policies,
                    notEvaluated, real.findings(), real.headline(), real.resolvedByVersionChangeLast7Days(),
                    real.resolvedByVersionChangeByVersion(), real.cellCounts(), gaps);
        }

        @Override
        public List<ResolvedFinding> resolvedInPeriod(Instant from, Instant to) {
            return delegate.resolvedInPeriod(from, to);
        }

        @Override
        public ZoneMatrixSummaryView.Labels labels(boolean masked, boolean policyRead) {
            return delegate.labels(masked, policyRead);
        }

        @Override
        public List<Revision> revisions(String versionId) {
            return delegate.revisions(versionId);
        }

        @Override
        public List<ZoneMatrixContent.Zone> auditedBlocks(String actor, String versionId) {
            return delegate.auditedBlocks(actor, versionId);
        }
    }

    private static final class ZoneMatrixOnlyData implements ReportData {
        private final ZoneMatrixEvidenceReportBuilder.Source zoneMatrix;

        ZoneMatrixOnlyData(ZoneMatrixEvidenceReportBuilder.Source zoneMatrix) {
            this.zoneMatrix = zoneMatrix;
        }

        @Override public List<DeviceSummaryRecord> devices() { return List.of(); }
        @Override public List<ComplianceRow> complianceEvaluations() { return List.of(); }
        @Override public Map<String, Instant> newestInventory() { return Map.of(); }
        @Override public Map<String, Instant> newestConfiguration() { return Map.of(); }
        @Override public List<BackupRow> latestBackups(Instant from, Instant to) { return List.of(); }
        @Override public List<DeviationRow> sizeDeviations(Instant from, Instant to) { return List.of(); }
        @Override public List<HaUnit> haUnits(String actor) { return List.of(); }
        @Override public ZoneMatrixEvidenceReportBuilder.Source zoneMatrixEvidence() { return zoneMatrix; }
    }

    // ------------------------------------------------------------------ helpers

    private static ReportParameters params() {
        return ReportParameters.parse(ReportTemplate.ZM_01, null, null, null, null, null, null, NOW);
    }

    private ReportDocument preview(String actor, boolean replayViewer, ProjectionMode mode) {
        return service.preview(actor, replayViewer, ReportTemplate.ZM_01, params(), mode);
    }

    private byte[] file(String actor, boolean replayViewer, ProjectionMode mode, ReportFormat format) throws Exception {
        var row = service.submit(actor, replayViewer, ReportTemplate.ZM_01, params(), mode, format);
        assertEquals("SUCCEEDED", row.state());
        try (InputStream in = service.download(actor, replayViewer, row.runId()).stream()) {
            return in.readAllBytes();
        }
    }

    private static String csv(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /** Extracted PDF text only (a decoded page, not the raw streams), whitespace removed because a PDF wraps lines. */
    private static String pdfText(byte[] bytes) throws Exception {
        PdfReader reader = new PdfReader(bytes);
        try {
            PdfTextExtractor extractor = new PdfTextExtractor(reader);
            StringBuilder out = new StringBuilder();
            for (int page = 1; page <= reader.getNumberOfPages(); page++) out.append(extractor.getTextFromPage(page)).append('\n');
            return squeeze(out.toString());
        } finally {
            reader.close();
        }
    }

    private static String squeeze(String text) {
        return text.replaceAll("\\s+", "");
    }

    private static int occurrences(String haystack, String needle) {
        int count = 0;
        for (int at = haystack.indexOf(needle); at >= 0; at = haystack.indexOf(needle, at + needle.length())) count++;
        return count;
    }

    private static String json(ReportDocument doc) throws Exception {
        return JSON.writeValueAsString(ReportJson.toMap(doc));
    }

    // ------------------------------------------------------------------ A.3 sentences

    @Test
    void theFourA3SentencesAreFixedAndStatedOnceEachInCsvAndPdfAfterTheLimitationsText() throws Exception {
        assertEquals(A3_SENTENCES, ZoneMatrixEvidenceReport.ASA_FORTIGATE_LIMITATION_SENTENCES);
        for (ProjectionMode mode : List.of(ProjectionMode.RAW, ProjectionMode.MASKED)) {
            String actor = mode == ProjectionMode.RAW ? SECADMIN : AIVIEW;
            boolean replay = mode == ProjectionMode.MASKED;
            String csv = csv(file(actor, replay, mode, ReportFormat.CSV));
            String pdf = pdfText(file(actor, replay, mode, ReportFormat.PDF));
            for (String sentence : A3_SENTENCES) {
                assertEquals(1, occurrences(csv, sentence), mode + " CSV: " + sentence);
                assertEquals(1, occurrences(pdf, squeeze(sentence)), mode + " PDF: " + sentence);
            }
            assertTrue(csv.indexOf(A3_SENTENCES.get(0)) > csv.indexOf(ZoneMatrixEvidenceReport.LIMITATIONS_TEXT),
                    "the A.3 sentences follow the existing limitations text");
            assertEquals(1, occurrences(csv, ZoneMatrixEvidenceReport.LIMITATIONS_TEXT));
        }
    }

    // ------------------------------------------------------------------ scope rows

    @Test
    void asaAndFortiGatePoliciesAreListedInScopeEvaluatedAndNotEvaluatedWithTheA2Reasons() throws Exception {
        ReportDocument doc = preview(SECADMIN, false, ProjectionMode.RAW);
        List<List<String>> policies = ReportFixtures.rows(doc, "scope-policies");
        List<String> asa = policies.stream().filter(r -> r.get(0).startsWith(ASA_ACL)).findFirst().orElseThrow();
        assertEquals("ASA", asa.get(1));
        assertEquals(ASA_SOURCE, asa.get(2));
        assertEquals("2026-11-25T06:00:00Z", asa.get(3), "the snapshot time is the stored artefact collection time");
        assertEquals("CURRENT", asa.get(6));
        assertEquals("INCOMPLETE", asa.get(7));
        assertTrue(asa.get(9).contains("ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED"), asa.get(9));
        List<String> fgt = policies.stream().filter(r -> r.get(0).startsWith(FGT_POLICY)).findFirst().orElseThrow();
        assertEquals("FGT", fgt.get(1));
        assertTrue(fgt.get(0).contains(FGT_VDOM), "the VDOM is shown as the container: " + fgt.get(0));
        assertTrue(fgt.get(6).startsWith("STALE ("), fgt.get(6));
        assertTrue(fgt.get(9).contains("FGT_POLICY_TABLES_NOT_ANALYSED"), fgt.get(9));

        List<List<String>> notEvaluated = ReportFixtures.rows(doc, "scope-not-evaluated");
        for (String name : List.of(NE_ASA, NE_FGT)) {
            List<String> row = notEvaluated.stream().filter(r -> r.get(0).startsWith(name)).findFirst().orElseThrow();
            assertEquals(ZoneMatrixEvaluator.VENDOR_NOT_EVALUATED_IN_PHASE_REASON, row.get(2));
            assertEquals("VENDOR_NOT_EVALUATED_IN_PHASE", row.get(3));
        }
        List<String> other = notEvaluated.stream().filter(r -> r.get(0).startsWith(NE_OTHER)).findFirst().orElseThrow();
        assertEquals(ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON, other.get(2));
        assertEquals("POLICY_NOT_COLLECTED", other.get(3));
        assertTrue(notEvaluated.stream().noneMatch(r -> r.get(3).isBlank()), "never an empty code cell");
    }

    @Test
    void theCsvAndPdfScopeCarryTheAsaAndFortiGateRowsAndTheirReasons() throws Exception {
        String csv = csv(file(SECADMIN, false, ProjectionMode.RAW, ReportFormat.CSV));
        String pdf = pdfText(file(SECADMIN, false, ProjectionMode.RAW, ReportFormat.PDF));
        assertTrue(csv.contains(ASA_ACL));
        assertTrue(csv.contains("VENDOR_NOT_EVALUATED_IN_PHASE"));
        assertTrue(csv.contains("POLICY_NOT_COLLECTED"));
        assertTrue(csv.contains("ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED"));
        assertTrue(pdf.contains(squeeze(ZoneMatrixEvaluator.VENDOR_NOT_EVALUATED_IN_PHASE_REASON)));
        assertTrue(pdf.contains(squeeze(ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON)));
    }

    // ------------------------------------------------------------------ masking

    @Test
    void aMaskedViewNeverShowsAnAclInterfaceVdomPolicyOrSourceNameAndTheRawViewShowsThem() throws Exception {
        ReportDocument masked = preview(AIVIEW, true, ProjectionMode.MASKED);
        String maskedJson = json(masked);
        String maskedCsv = csv(file(AIVIEW, true, ProjectionMode.MASKED, ReportFormat.CSV));
        String maskedPdf = ReportMaskingBytesTest.scan(ReportFormat.PDF, file(AIVIEW, true, ProjectionMode.MASKED, ReportFormat.PDF));
        for (String text : List.of(maskedJson, maskedCsv, squeeze(maskedPdf), maskedPdf)) {
            for (String name : PLANTED) {
                assertFalse(text.contains(name), "a masked view leaks " + name);
                assertFalse(text.contains(squeeze(name)), "a masked view leaks " + name);
            }
        }
        // The scope rows are still there, under pseudonyms.
        assertTrue(ReportFixtures.rows(masked, "scope-policies").stream().anyMatch(r -> "ASA".equals(r.get(1))));
        assertTrue(ReportFixtures.rows(masked, "scope-policies").stream().anyMatch(r -> "FGT".equals(r.get(1))));
        assertTrue(ReportFixtures.rows(masked, "scope-not-evaluated").stream()
                .anyMatch(r -> r.get(3).equals("VENDOR_NOT_EVALUATED_IN_PHASE")));

        // Non-vacuity: the raw files of a security_admin carry the same names.
        String rawCsv = csv(file(SECADMIN, false, ProjectionMode.RAW, ReportFormat.CSV));
        for (String name : PLANTED) {
            assertTrue(rawCsv.contains(name), "the raw CSV must carry " + name + ", or the masked check proves nothing");
        }
        String rawPdf = pdfText(file(SECADMIN, false, ProjectionMode.RAW, ReportFormat.PDF));
        for (String name : List.of(ASA_ACL, FGT_VDOM, NE_ASA)) {
            assertTrue(rawPdf.contains(squeeze(name)), "the raw PDF must carry " + name);
        }
    }

    // ------------------------------------------------------------------ CSV formula guard

    @Test
    void theCsvFormulaGuardStillEscapesACellStartingWithAFormulaLead() throws Exception {
        String csv = csv(file(SECADMIN, false, ProjectionMode.RAW, ReportFormat.CSV));
        for (String lead : LEADS) {
            String subject = lead + "formula-asa on UNKNOWN";
            String guarded = CsvReportRenderer.cell(subject.replace(" on UNKNOWN", ""));
            assertTrue(guarded.startsWith("\"'" + lead), guarded);
            assertTrue(csv.contains("\"'" + lead + "formula-asa"), "the guard prefixes the cell starting with " + lead);
            assertFalse(csv.contains("\n\"" + lead + "formula-asa"), "never a bare formula cell: " + lead);
        }
    }
}

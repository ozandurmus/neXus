package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.ProvisionalTemplate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateDayRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateFindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateWindowRow;

/**
 * The fleet rare-events reads (design section 9) of {@link JooqLogTemplateRepository} on PostgreSQL. The fixture and the
 * expected values are the same, literally, as {@code InMemoryLogTemplateRepositoryFleetReadsTest} in the service tests, so the
 * SQL and the in-memory double cannot drift apart. Synthetic ids and vocabulary forms only.
 */
class LogRareTemplateReadsRepositoryTest {
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";
    private static final String T1 = "t" + "1".repeat(31);
    private static final String T2 = "t" + "2".repeat(31);
    private static final String P1 = "p" + "3".repeat(31);
    private static final LocalDate D10 = LocalDate.of(2026, 11, 10);
    private static final LocalDate D11 = LocalDate.of(2026, 11, 11);
    private static final LocalDate D12 = LocalDate.of(2026, 11, 12);
    private static final LocalDate D13 = LocalDate.of(2026, 11, 13);

    private static CountRow count(String template, String device, LocalDate day, int hour, int lines) {
        String id = String.format("%032x", Math.abs((template + device + day + hour).hashCode()));
        return new CountRow(id, "chunk-" + device + "-" + day, V, device, SRC, template, template.startsWith("p"), day.atTime(hour, 0), 0.3,
                null, lines, day.atTime(hour, 5), day.atTime(hour, 10), List.of(new Pointer("chunk-" + device + "-" + day, 10, 20)));
    }

    private static void index(JooqLogTemplateRepository repo, String device, LocalDate day, List<CountRow> rows,
            List<ProvisionalTemplate> provisional) {
        repo.replaceChunkCounts(new TemplateIndexState("chunk-" + device + "-" + day, V, "logmask-v8", "norm-v1", device, SRC,
                "job-" + day, day, "INDEXED", 10, 10, 0, 0), rows, provisional);
    }

    private static FindingRow finding(String id, String device, String template, LocalDate day, double score, String state) {
        LayerB b = new LayerB(template, "kernel: <*> link is down", V, "norm-v1", List.of("NEW_ON_DEVICE"), 0.5, 0.5, score, null, null,
                null, null, null);
        return new FindingRow(id, device, SRC, "layer-b-statistics", "p2-1", "NEW_ON_DEVICE", "tpl." + SRC, template, day, day.atTime(3, 0),
                day.atTime(3, 5), "ATTENTION", "B_NEW_ON_DEVICE_FLEET_COMMON", 0.3, "PROVISIONAL", 5, 5, 20, 14, 0, 20, 0, false, false,
                List.of(), "0000000000000000", "EVALUATED", List.of(new Pointer("c", 1, 2)), "logmask-v8", "markers-p1-1", "p2-config-1",
                state, null, null, null, null, b);
    }

    @Test
    void theFleetReadsAnswerWhatTheInMemoryDoubleAnswers() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_rare_template_reads")) {
            fixture.runFlyway();
            var repo = new JooqLogTemplateRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repo.saveDraft("actor-synthetic", new CatalogRow(V, "DRAFT", null, "{}", "a".repeat(64), 2, "{}", Instant.now(), null),
                    List.of(new TemplateRow(V, T1, SRC, "kernel: <*> link is down", "kernel: <*> link is down", 4, null, 0.3, "UNCLASSED",
                            "PROVISIONAL", 100, 2, 3, null),
                            new TemplateRow(V, T2, SRC, "service <*> restarted", "service <*> restarted", 3, null, 0.3, "UNCLASSED",
                                    "PROVISIONAL", 40, 1, 3, D10)),
                    List.of(), List.of());
            assertTrue(repo.freeze("actor-synthetic", V, null, "{}").isPresent());
            index(repo, "dev-1", D10, List.of(count(T1, "dev-1", D10, 3, 5)), List.of());
            index(repo, "dev-1", D11, List.of(count(T1, "dev-1", D11, 3, 7)), List.of());
            index(repo, "dev-1", D12, List.of(count(P1, "dev-1", D12, 4, 2)),
                    List.of(new ProvisionalTemplate(P1, SRC, "update service failed code <NUM>", D12)));
            index(repo, "dev-2", D11, List.of(count(T1, "dev-2", D11, 5, 3)), List.of());
            index(repo, "dev-3", D12, List.of(count(T2, "dev-3", D12, 6, 4)), List.of());
            repo.upsertLayerBFinding(finding("a".repeat(32), "dev-1", T1, D11, 40.0, "OPEN"));
            repo.upsertLayerBFinding(finding("b".repeat(32), "dev-2", T1, D11, 12.5, "ACKNOWLEDGED"));
            repo.upsertLayerBFinding(finding("c".repeat(32), "dev-3", T2, D13, 99.0, "OPEN"));

            assertEquals(List.of(
                    new TemplateWindowRow(SRC, P1, true, 0.3, null, 1, 2, D12, D12),
                    new TemplateWindowRow(SRC, T1, false, 0.3, null, 2, 15, D10, D11),
                    new TemplateWindowRow(SRC, T2, false, 0.3, null, 1, 4, D12, D12)),
                    repo.templateWindowStats(V, SRC, D10, D13, 2));
            assertEquals(List.of(P1, T2), repo.templateWindowStats(V, SRC, D10, D13, 1).stream().map(TemplateWindowRow::templateId).toList());
            assertEquals(List.of(T1), repo.templateWindowStats(V, SRC, D10, D12, 2).stream().map(TemplateWindowRow::templateId).toList(),
                    "the window end is exclusive");
            assertEquals(List.of(), repo.templateWindowStats(V, "pan_system", D10, D13, 9));

            assertEquals(List.of(new TemplateDayRow(T1, D10, 1, 5), new TemplateDayRow(T1, D11, 2, 10)),
                    repo.templateDayStats(V, SRC, List.of(T1), D10, D13));
            assertEquals(List.of(), repo.templateDayStats(V, SRC, List.of(), D10, D13));

            assertEquals(List.of(D10, D11, D12), repo.fleetIndexedDays(V, SRC, D10, D13));
            assertEquals(List.of(D11, D12), repo.fleetIndexedDays(V, SRC, D11, D13));
            assertEquals(List.of(), repo.fleetIndexedDays(V, SRC, D13, D13.plusDays(3)));

            Map<String, ProvisionalTemplate> provisional = repo.provisionalTemplates(List.of(P1, T1));
            assertEquals(Map.of(P1, new ProvisionalTemplate(P1, SRC, "update service failed code <NUM>", D12)), provisional);

            assertEquals(Map.of(T1, 40.0), repo.templateMaxScores(List.of(T1, T2), D10, D13), "T2's finding lies outside the window");
            assertEquals(Map.of(T1, 40.0, T2, 99.0), repo.templateMaxScores(List.of(T1, T2), D10, D13.plusDays(1)));
            assertEquals(List.of(new TemplateFindingRow("a".repeat(32), "dev-1", "ATTENTION", 40.0, "OPEN", D11),
                    new TemplateFindingRow("b".repeat(32), "dev-2", "ATTENTION", 12.5, "ACKNOWLEDGED", D11)),
                    repo.templateFindings(T1, D10, D13, 10));
            assertEquals(1, repo.templateFindings(T1, D10, D13, 1).size());
        }
    }
}

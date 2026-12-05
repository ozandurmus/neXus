package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateExamplePointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;

/**
 * "Show an example" (design sections 8.3 and 9): {@code templateExamplePointers} of {@link JooqLogTemplateRepository} on
 * PostgreSQL: window edges, the cap, the newest pointer per device, the order and the rows that store no pointer. The fixture and
 * the expected values are the same, literally, as {@code InMemoryLogTemplateRepositoryExamplePointersTest} in the service tests.
 * Synthetic ids only; no text is ever read.
 */
class LogTemplateExamplePointersRepositoryTest {
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";
    private static final String T1 = "t" + "1".repeat(31);
    private static final String T2 = "t" + "2".repeat(31);
    private static final LocalDate D10 = LocalDate.of(2026, 11, 10);
    private static final LocalDate D11 = LocalDate.of(2026, 11, 11);
    private static final LocalDate D12 = LocalDate.of(2026, 11, 12);
    private static final LocalDate D13 = LocalDate.of(2026, 11, 13);

    private static CountRow count(String template, String device, LocalDate day, int hour, String source, List<Pointer> pointers) {
        String id = String.format("%032x", Math.abs((template + device + day + hour + source).hashCode()));
        return new CountRow(id, "chunk-" + device + "-" + day, V, device, source, template, false, day.atTime(hour, 0), 0.3, null, 2,
                day.atTime(hour, 5), day.atTime(hour, 10), pointers);
    }

    private static void index(JooqLogTemplateRepository repo, String device, LocalDate day, CountRow... rows) {
        repo.replaceChunkCounts(new TemplateIndexState("chunk-" + device + "-" + day, V, "logmask-v8", "norm-v1", device, SRC,
                "job-" + day, day, "INDEXED", 10, 10, 0, 0), List.of(rows), List.of());
    }

    private static List<Pointer> p(String chunk, long offset) {
        return List.of(new Pointer(chunk, offset, 40), new Pointer(chunk, offset + 100, 41));
    }

    private static TemplateExamplePointer ex(String device, LocalDate day, String chunk, long offset) {
        return new TemplateExamplePointer(device, SRC, day, new Pointer(chunk, offset, 40));
    }

    @Test
    void theNewestPointerPerDeviceInTheWindowCappedAndOrdered() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_template_example_pointers")) {
            fixture.runFlyway();
            var repo = new JooqLogTemplateRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repo.saveDraft("actor-synthetic", new CatalogRow(V, "DRAFT", null, "{}", "a".repeat(64), 2, "{}", Instant.now(), null),
                    List.of(new TemplateRow(V, T1, SRC, "kernel: <*> link is down", "kernel: <*> link is down", 4, null, 0.3, "UNCLASSED",
                            "PROVISIONAL", 100, 2, 6, null),
                            new TemplateRow(V, T2, SRC, "service <*> restarted", "service <*> restarted", 3, null, 0.3, "UNCLASSED",
                                    "PROVISIONAL", 40, 1, 6, null)),
                    List.of(), List.of());
            assertTrue(repo.freeze("actor-synthetic", V, null, "{}").isPresent());
            // dev-1: an older and a newer day (the newer one wins); dev-2 and dev-6 share one bucket; dev-3 is the newest
            index(repo, "dev-1", D10, count(T1, "dev-1", D10, 3, SRC, p("old-1", 1)));
            index(repo, "dev-1", D11, count(T1, "dev-1", D11, 3, SRC, p("new-1", 2)));
            index(repo, "dev-2", D11, count(T1, "dev-2", D11, 5, SRC, p("two", 3)));
            index(repo, "dev-6", D11, count(T1, "dev-6", D11, 5, SRC, p("six", 4)));
            index(repo, "dev-3", D12, count(T1, "dev-3", D12, 6, SRC, p("three", 5)));
            // outside the window, no stored pointer, another template
            index(repo, "dev-4", D13, count(T1, "dev-4", D13, 2, SRC, p("late", 6)));
            index(repo, "dev-5", D12, count(T1, "dev-5", D12, 7, SRC, List.of()));
            index(repo, "dev-7", D12, count(T2, "dev-7", D12, 7, SRC, p("other-template", 7)));

            assertEquals(List.of(ex("dev-3", D12, "three", 5), ex("dev-2", D11, "two", 3), ex("dev-6", D11, "six", 4),
                    ex("dev-1", D11, "new-1", 2)), repo.templateExamplePointers(V, SRC, T1, D10, D13, 10),
                    "newest day first, then newest time, then device id; one row per device; the device-4 row (day D13) is outside "
                            + "the exclusive end and the pointer-less device-5 row is skipped");
            assertEquals(List.of("dev-3", "dev-2"), repo.templateExamplePointers(V, SRC, T1, D10, D13, 2).stream()
                    .map(TemplateExamplePointer::deviceId).toList(), "the cap keeps the newest");
            assertEquals(List.of("dev-2", "dev-6", "dev-1"), repo.templateExamplePointers(V, SRC, T1, D10, D12, 10).stream()
                    .map(TemplateExamplePointer::deviceId).toList(), "the window end is exclusive");
            assertEquals(List.of("dev-3", "dev-2", "dev-6", "dev-1"), repo.templateExamplePointers(V, SRC, T1, D11, D13, 10).stream()
                    .map(TemplateExamplePointer::deviceId).toList(), "the window start is inclusive");
            assertEquals(List.of("dev-4", "dev-3"), repo.templateExamplePointers(V, SRC, T1, D12, D13.plusDays(1), 10).stream()
                    .map(TemplateExamplePointer::deviceId).toList(), "a one-day window at the newest end");
            assertEquals(List.of(), repo.templateExamplePointers(V, SRC, T1, D10, D13, 0));
            assertEquals(List.of(), repo.templateExamplePointers(V, "pan_system", T1, D10, D13, 10), "another source has no row");
            assertEquals(List.of(), repo.templateExamplePointers("cat-2", SRC, T1, D10, D13, 10), "another catalog version has no row");
            assertEquals(List.of(ex("dev-7", D12, "other-template", 7)), repo.templateExamplePointers(V, SRC, T2, D10, D13, 10));
        }
    }
}

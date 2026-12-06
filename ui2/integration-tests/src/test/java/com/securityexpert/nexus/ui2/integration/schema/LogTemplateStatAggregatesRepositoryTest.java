package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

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
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.DeviceStatRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateStatAggregate;

/**
 * The grouped baseline read behind the catalog rows (design section 9: lines per day, chronic share): per template the devices with
 * a stat row, the chronic ones (usable days at least the minimum and presence share at least the threshold, both passed in), and
 * the sums of lines and usable days, in one query. The fixture and the expected values are the same, literally, as
 * {@code InMemoryLogTemplateRepositoryStatAggregatesTest} in the service tests. Synthetic ids only; counts only.
 */
class LogTemplateStatAggregatesRepositoryTest {
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";
    private static final String V2 = "cat-2";
    static final String TA = "t" + "a".repeat(31);
    static final String TB = "t" + "b".repeat(31);
    static final String TC = "t" + "c".repeat(31);
    private static final LocalDate DAY = LocalDate.of(2026, 11, 20);

    private static DeviceStatRow stat(String version, String device, String template, long lines, int usableDays, double share) {
        return new DeviceStatRow(version, device, SRC, template, "ALL", DAY, DAY, lines, (int) Math.round(usableDays * share), usableDays,
                share, 0.1, 5, 1, 24);
    }

    private static TemplateRow template(String version, String id, String text) {
        return new TemplateRow(version, id, SRC, text, text, 4, null, 0.3, "UNCLASSED", "PROVISIONAL", 100, 2, 6, null);
    }

    /** The fixture rows of {@code V}; shared literally with the in-memory twin. */
    static List<DeviceStatRow> rows(String version) {
        return List.of(
                // TA: dev-1 chronic; dev-2 exactly on both thresholds (7 days, 0.8); dev-3 present daily but 6 usable days; dev-4 0.7999
                stat(version, "dev-1", TA, 600, 10, 1.0), stat(version, "dev-2", TA, 70, 7, 0.8), stat(version, "dev-3", TA, 30, 6, 1.0),
                stat(version, "dev-4", TA, 5, 10, 0.7999),
                // TB: only non-chronic rows
                stat(version, "dev-1", TB, 3, 10, 0.1), stat(version, "dev-2", TB, 9, 12, 0.25));
    }

    static void assertAggregates(Map<String, TemplateStatAggregate> out) {
        assertEquals(new TemplateStatAggregate(TA, 4, 2, 705, 33), out.get(TA), "chronic: dev-1 and dev-2 (both thresholds inclusive)");
        assertEquals(new TemplateStatAggregate(TB, 2, 0, 12, 22), out.get(TB), "no chronic device is 0 chronic of 2, not absent");
        assertNull(out.get(TC), "a template with no stat row is absent, the caller words it as no baseline");
        assertEquals(2, out.size());
    }

    @Test
    void groupedAggregatesPerTemplateOfOneVersion() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_template_stat_aggregates")) {
            fixture.runFlyway();
            var repo = new JooqLogTemplateRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            List<TemplateRow> templates = List.of(template(V, TA, "kernel: <*> link is down"), template(V, TB, "service <*> restarted"),
                    template(V, TC, "sshd: login failed for <*>"));
            repo.saveDraft("actor-synthetic", new CatalogRow(V, "DRAFT", null, "{}", "a".repeat(64), 3, "{}", Instant.now(), null),
                    templates, List.of(), rows(V));
            // another version's baselines never leak in
            repo.saveDraft("actor-synthetic", new CatalogRow(V2, "DRAFT", null, "{}", "b".repeat(64), 1, "{}", Instant.now(), null),
                    List.of(template(V2, TA, "kernel: <*> link is down")), List.of(), List.of(stat(V2, "dev-9", TA, 999, 20, 1.0)));

            assertAggregates(repo.templateStatAggregates(V, 7, 0.8));
            assertEquals(new TemplateStatAggregate(TA, 1, 1, 999, 20), repo.templateStatAggregates(V2, 7, 0.8).get(TA));
            assertEquals(Map.of(), repo.templateStatAggregates("cat-3", 7, 0.8));
            // the thresholds are the caller's: a stricter pair moves the count
            assertEquals(1, repo.templateStatAggregates(V, 10, 0.8).get(TA).chronicDevices());
            assertEquals(3, repo.templateStatAggregates(V, 6, 0.8).get(TA).chronicDevices());
        }
    }
}

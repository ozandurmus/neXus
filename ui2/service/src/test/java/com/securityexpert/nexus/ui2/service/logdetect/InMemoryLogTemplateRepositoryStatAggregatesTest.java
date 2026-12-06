package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.DeviceStatRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateStatAggregate;

/** The in-memory twin of the PostgreSQL test {@code LogTemplateStatAggregatesRepositoryTest}: the same fixture, the same expected values. */
class InMemoryLogTemplateRepositoryStatAggregatesTest {
    private static final String SRC = "cp_messages";
    private static final String V = "cat-1";
    private static final String TA = "t" + "a".repeat(31);
    private static final String TB = "t" + "b".repeat(31);
    private static final String TC = "t" + "c".repeat(31);
    private static final LocalDate DAY = LocalDate.of(2026, 11, 20);

    private static DeviceStatRow stat(String device, String template, long lines, int usableDays, double share) {
        return new DeviceStatRow(V, device, SRC, template, "ALL", DAY, DAY, lines, (int) Math.round(usableDays * share), usableDays,
                share, 0.1, 5, 1, 24);
    }

    private static TemplateRow template(String id, String text) {
        return new TemplateRow(V, id, SRC, text, text, 4, null, 0.3, "UNCLASSED", "PROVISIONAL", 100, 2, 6, null);
    }

    @Test
    void groupedAggregatesPerTemplateOfOneVersion() {
        InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(new InMemoryLogDetectionRepository());
        repo.saveDraft("actor-synthetic", new CatalogRow(V, "DRAFT", null, "{}", "a".repeat(64), 3, "{}", Instant.now(), null),
                List.of(template(TA, "kernel: <*> link is down"), template(TB, "service <*> restarted"),
                        template(TC, "sshd: login failed for <*>")),
                List.of(), List.of(stat("dev-1", TA, 600, 10, 1.0), stat("dev-2", TA, 70, 7, 0.8), stat("dev-3", TA, 30, 6, 1.0),
                        stat("dev-4", TA, 5, 10, 0.7999), stat("dev-1", TB, 3, 10, 0.1), stat("dev-2", TB, 9, 12, 0.25)));
        Map<String, TemplateStatAggregate> out = repo.templateStatAggregates(V, 7, 0.8);
        assertEquals(new TemplateStatAggregate(TA, 4, 2, 705, 33), out.get(TA), "chronic: dev-1 and dev-2 (both thresholds inclusive)");
        assertEquals(new TemplateStatAggregate(TB, 2, 0, 12, 22), out.get(TB), "no chronic device is 0 chronic of 2, not absent");
        assertNull(out.get(TC), "a template with no stat row is absent");
        assertEquals(2, out.size());
        assertEquals(Map.of(), repo.templateStatAggregates("cat-3", 7, 0.8));
        assertEquals(1, repo.templateStatAggregates(V, 10, 0.8).get(TA).chronicDevices());
        assertEquals(3, repo.templateStatAggregates(V, 6, 0.8).get(TA).chronicDevices());
    }
}

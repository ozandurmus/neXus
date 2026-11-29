package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.EventRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.IndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;

/**
 * {@code peerDayCount} / {@code peerTemplateDayCount} on PostgreSQL: the peer's lines of one marker (or template of one
 * catalog) on its device-local day, summed over every key, with the peer's index flag and its coverage state words. Counters
 * and state words only; synthetic ids.
 */
class LogPeerDayRepositoryTest {
    private static final String SRC = "cp_messages";
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String V = "cat-1";
    private static final String T1 = "t" + "1".repeat(31);

    private static EventRow event(String id, String chunk, String device, String marker, String key, String bucket, int count) {
        return new EventRow(id, chunk, device, SRC, marker, key, LocalDateTime.parse(bucket), 0.8, count, LocalDateTime.parse(bucket),
                LocalDateTime.parse(bucket).plusMinutes(5), List.of(new Pointer(chunk, 0, 10)));
    }

    @Test
    void theMarkerCountSumsOverKeysAndTheDeviceLocalDayAndNeverCrossesDevicesOrMarkers() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_peer_day")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            repository.replaceChunkIndex(new IndexState("p1", "logmask-v8", "markers-p1-1", "dev-peer", SRC, "job-p1", DAY, "INDEXED", 100, 40, 0),
                    List.of(event("e1", "p1", "dev-peer", "hw.edac.ce", "slot-a", "2026-11-24T00:00:00", 10),
                            event("e2", "p1", "dev-peer", "hw.edac.ce", "slot-b", "2026-11-24T23:00:00", 5),
                            event("e3", "p1", "dev-peer", "hw.edac.ce", "slot-a", "2026-11-25T00:00:00", 99),
                            event("e4", "p1", "dev-peer", "hw.mce", "", "2026-11-24T02:00:00", 7)));
            repository.replaceChunkIndex(new IndexState("s1", "logmask-v8", "markers-p1-1", "dev-self", SRC, "job-s1", DAY, "INDEXED", 100, 40, 0),
                    List.of(event("e5", "s1", "dev-self", "hw.edac.ce", "slot-a", "2026-11-24T01:00:00", 1000)));
            repository.upsertCoverage(new CoverageRow("dev-peer", SRC, "job-p1", DAY, "EVALUATED", "OK", 30));

            var counted = repository.peerDayCount("dev-peer", SRC, "hw.edac.ce", DAY);
            assertEquals(15, counted.lines(), "both keys of the day, nothing of the next day, nothing of another device or marker");
            assertEquals(2, counted.countRows());
            assertTrue(counted.indexed());
            assertEquals(List.of("EVALUATED"), counted.coverageStates());

            var none = repository.peerDayCount("dev-peer", SRC, "kern.oops", DAY);
            assertEquals(0, none.lines());
            assertEquals(0, none.countRows());
            assertTrue(none.indexed(), "the day was indexed: a zero is a measured zero when the coverage allows it");
            assertEquals(List.of("EVALUATED"), none.coverageStates());
        }
    }

    @Test
    void aPeerNothingWasIndexedForHasNoFlagAndNoCoverageAndAnUnevaluatedWindowKeepsItsState() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_peer_day_unknown")) {
            fixture.runFlyway();
            var repository = new JooqLogDetectionRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            var nothing = repository.peerDayCount("dev-peer", SRC, "hw.edac.ce", DAY);
            assertEquals(0, nothing.lines());
            assertFalse(nothing.indexed());
            assertEquals(List.of(), nothing.coverageStates());

            repository.upsertCoverage(new CoverageRow("dev-peer", SRC, "job-g", DAY, "GAP", "ROTATED_AWAY", 3));
            repository.upsertCoverage(new CoverageRow("dev-peer", SRC, "job-h", DAY.minusDays(1), "EVALUATED", "OK", 3));
            var gap = repository.peerDayCount("dev-peer", SRC, "hw.edac.ce", DAY);
            assertEquals(List.of("GAP"), gap.coverageStates(), "only the windows of that day and source");
        }
    }

    @Test
    void theTemplateCountIsThePeersLinesOfThatTemplateUnderThatCatalogOnly() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_peer_day_template")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var detection = new JooqLogDetectionRepository(tx);
            var templates = new JooqLogTemplateRepository(tx);
            templates.saveDraft("actor-synthetic", new CatalogRow(V, "DRAFT", null, "{}", "a".repeat(64), 1, "{}", Instant.now(), null),
                    List.of(new TemplateRow(V, T1, SRC, "kernel: <*> link is down", "kernel: <*> link is down", 4, null, 0.3, "UNCLASSED",
                            "PROVISIONAL", 100, 2, 3, null)),
                    List.of(), List.of());
            assertTrue(templates.freeze("actor-synthetic", V, null, "{}").isPresent());
            templates.replaceChunkCounts(new TemplateIndexState("chunk-p", V, "logmask-v8", "norm-v1", "dev-peer", SRC, "job-p", DAY, "INDEXED",
                    10, 10, 0, 0), List.of(
                            new CountRow("1".repeat(32), "chunk-p", V, "dev-peer", SRC, T1, false, DAY.atTime(3, 0), 0.3, null, 6, DAY.atTime(3, 0),
                                    DAY.atTime(3, 5), List.of(new Pointer("chunk-p", 1, 2))),
                            new CountRow("2".repeat(32), "chunk-p", V, "dev-peer", SRC, T1, false, DAY.atTime(9, 0), 0.3, null, 4, DAY.atTime(9, 0),
                                    DAY.atTime(9, 5), List.of(new Pointer("chunk-p", 3, 4)))),
                    List.of());
            detection.upsertCoverage(new CoverageRow("dev-peer", SRC, "job-p", DAY, "BASELINE_LEARNING", "HISTORY_UNDER_14_DAYS", 8));

            var counted = detection.peerTemplateDayCount("dev-peer", SRC, T1, V, DAY);
            assertEquals(10, counted.lines());
            assertEquals(2, counted.countRows());
            assertEquals(List.of("BASELINE_LEARNING"), counted.coverageStates());
            assertEquals(0, detection.peerTemplateDayCount("dev-peer", SRC, T1, "cat-2", DAY).countRows(), "another catalog version is not compared");
            assertEquals(0, detection.peerTemplateDayCount("dev-other", SRC, T1, V, DAY).countRows());
        }
    }
}

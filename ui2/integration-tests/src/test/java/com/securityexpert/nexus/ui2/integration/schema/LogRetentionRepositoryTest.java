package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogRetentionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.EventRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.IndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogRetentionRepository;
import com.securityexpert.nexus.ui2.service.logdetect.LogRetentionService;

/**
 * The retention pass of the log detection engine on PostgreSQL (design 8.5, V300): evidence rows older than 30 days roll up to
 * days with equal sums, nothing newer is touched, findings, actions, coverage and roll-ups go at 180 days while an OPEN finding
 * stays, the pass is idempotent, a failed batch leaves the earlier batches whole, and a rolled day is not counted twice by a
 * re-index. Synthetic values only; the clock is fixed so every boundary is exact.
 */
class LogRetentionRepositoryTest {
    private static final String DEV = "dev-synthetic";
    private static final String SRC = "cp_messages";
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 24);
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private record Env(Ui2PostgresFixture fixture, JooqLogDetectionRepository detection, JooqLogRetentionRepository retention,
            LogRetentionService service) {
    }

    private static Env env(String name) throws Exception {
        var fixture = Ui2PostgresFixture.create(name);
        fixture.runFlyway();
        var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        var detection = new JooqLogDetectionRepository(tx);
        var retention = new JooqLogRetentionRepository(tx);
        detection.writeSettings("actor-synthetic", true, null);
        return new Env(fixture, detection, retention, new LogRetentionService(retention, detection, CLOCK));
    }

    /** Two rows of 3 and 4 lines of one marker and key on a device-local day: 7 lines, plus one row of another marker. */
    private static void seedDay(JooqLogDetectionRepository detection, LocalDate day) {
        String chunk = "c-" + day;
        detection.replaceChunkIndex(new IndexState(chunk, "logmask-v8", "markers-p1-1", DEV, SRC, "job-" + day, day, "INDEXED", 20, 9, 0),
                List.of(event(chunk + "-1", chunk, "hw.edac.ce", "SLOT#1", day.atTime(1, 0), 3),
                        event(chunk + "-2", chunk, "hw.edac.ce", "SLOT#1", day.atTime(2, 0), 4),
                        event(chunk + "-3", chunk, "kern.boot", "", day.atTime(5, 0), 1)));
    }

    private static EventRow event(String id, String chunk, String marker, String key, LocalDateTime bucket, int count) {
        return new EventRow(id, chunk, DEV, SRC, marker, key, bucket, 0.8, count, bucket.plusMinutes(1), bucket.plusMinutes(9),
                List.of(new Pointer(chunk, 120, 160)));
    }

    private static FindingRow finding(String id, String marker, LocalDate day) {
        return new FindingRow(id, DEV, SRC, "layer-a-severity", "p1-1", "MARKER", marker, "", day, day.atTime(0, 30), day.atTime(4, 54),
                "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false, false, List.of(),
                "0123456789abcdef", "EVALUATED", List.of(new Pointer("c-" + day, 120, 160)), "logmask-v8", "markers-p1-1",
                "p1-config-1", "OPEN", null, null, null, null);
    }

    private static long count(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static void exec(Connection db, String sql) throws SQLException {
        try (var st = db.createStatement()) {
            st.execute(sql);
        }
    }

    private static void audited(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try {
            Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
            exec(db, sql);
            db.commit();
        } catch (SQLException failure) {
            db.rollback();
            throw failure;
        } finally {
            db.setAutoCommit(true);
        }
    }

    @Test
    void rollsUpOnlyRowsOlderThanThirtyDaysWithEqualSumsAndIsIdempotent() throws Exception {
        var e = env("log_retention_roll");
        try (var closing = e.fixture()) {
            for (int age : new int[] {45, 31, 30, 29, 1}) seedDay(e.detection(), TODAY.minusDays(age));
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(40, count(db, "select sum(line_count) from log_event_count"));
                List<String> keptIds = new ArrayList<>();
                try (var st = db.createStatement(); ResultSet rs = st.executeQuery(
                        "select event_id from log_event_count where bucket_start >= timestamp '" + TODAY.minusDays(30) + " 00:00:00' order by 1")) {
                    while (rs.next()) keptIds.add(rs.getString(1));
                }
                assertEquals(9, keptIds.size(), "30, 29 and 1 day old rows are inside the 30-day window");

                var first = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals("COMPLETE", first.status());
                assertEquals(6L, first.removed().get("log_event_count"), "the 45 and 31 day old days: three rows each");

                // nothing newer is touched: the same nine rows remain, unchanged
                List<String> after = new ArrayList<>();
                try (var st = db.createStatement(); ResultSet rs = st.executeQuery("select event_id from log_event_count order by 1")) {
                    while (rs.next()) after.add(rs.getString(1));
                }
                assertEquals(keptIds, after);
                // the roll-up holds exactly what the rolled rows held (7 lines of one key and 1 boot line per day)
                assertEquals(2 * 7, count(db, "select coalesce(sum(line_count), 0) from log_event_count_daily where marker_id = 'hw.edac.ce'"));
                assertEquals(2, count(db, "select coalesce(sum(line_count), 0) from log_event_count_daily where marker_id = 'kern.boot'"));
                assertEquals(6, count(db, "select sum(source_rows) from log_event_count_daily"));
                assertEquals(4, count(db, "select count(*) from log_event_count_daily"));
                assertEquals(40, count(db, "select (select sum(line_count) from log_event_count) + (select sum(line_count) from log_event_count_daily)"),
                        "raw plus rolled lines equal what was seeded");
                assertEquals(1, count(db, "select count(*) from log_event_count_daily where day = date '" + TODAY.minusDays(31)
                        + "' and marker_id = 'hw.edac.ce' and line_count = 7 and source_rows = 2 and first_line_time = timestamp '"
                        + TODAY.minusDays(31) + " 01:01:00' and last_line_time = timestamp '" + TODAY.minusDays(31) + " 02:09:00'"));

                // idempotent: a second pass removes nothing and leaves the daily rows as they are
                var second = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals(0L, second.removed().get("log_event_count"));
                assertEquals(6, count(db, "select sum(source_rows) from log_event_count_daily"));
                assertEquals(9, count(db, "select count(*) from log_event_count"));

                // what the read says (counts only)
                var states = e.retention().states();
                assertEquals(LogRetentionRepository.TABLES, states.stream().map(LogRetentionRepository.TableState::table).toList());
                var raw = states.get(0);
                assertEquals(9, raw.rows());
                assertEquals(TODAY.minusDays(30), raw.oldestDay());
                assertEquals(0L, raw.rowsRemoved(), "the last pass removed nothing");
                assertEquals(NOW, raw.lastPassAt());
                assertEquals(TODAY.minusDays(45), states.get(1).oldestDay());
            }
        }
    }

    @Test
    void findingsActionsCoverageAndRollupsExpireAtOneHundredEightyDaysAndAnOpenOrYoungFindingStays() throws Exception {
        var e = env("log_retention_expire");
        try (var closing = e.fixture()) {
            String oldAcked = "a".repeat(32);
            String oldOpen = "b".repeat(32);
            String youngAcked = "c".repeat(32);
            String boundaryAcked = "d".repeat(32);
            e.detection().upsertFinding(finding(oldAcked, "hw.mce", TODAY.minusDays(181)));
            e.detection().upsertFinding(finding(oldOpen, "hw.edac.ue", TODAY.minusDays(181)));
            e.detection().upsertFinding(finding(youngAcked, "kern.oops", TODAY.minusDays(179)));
            e.detection().upsertFinding(finding(boundaryAcked, "kern.panic", TODAY.minusDays(180)));
            for (String id : new String[] {oldAcked, youngAcked, boundaryAcked}) e.detection().acknowledge("actor-synthetic", id, "known");
            try (var db = e.fixture().migrateConnection()) {
                // an orphan action 200 days old, and an old action of the finding that is kept
                audited(db, "insert into log_finding_action(action_id, finding_id, action, actor, created_at) values "
                        + "('orphan-old', '" + "9".repeat(32) + "', 'ACKNOWLEDGE', 'actor-synthetic', timestamptz '" + NOW.minus(Duration.ofDays(200)) + "')");
                audited(db, "insert into log_finding_action(action_id, finding_id, action, actor, created_at) values "
                        + "('open-old', '" + oldOpen + "', 'REOPEN', 'system:log-detection', timestamptz '" + NOW.minus(Duration.ofDays(200)) + "')");
                audited(db, "insert into log_finding_action(action_id, finding_id, action, actor, created_at) values "
                        + "('orphan-young', '" + "8".repeat(32) + "', 'ACKNOWLEDGE', 'actor-synthetic', timestamptz '" + NOW.minus(Duration.ofDays(10)) + "')");
                exec(db, "insert into log_coverage(device_id, source_key, job_id, window_day, state, reason) values "
                        + "('" + DEV + "', '" + SRC + "', 'job-old', date '" + TODAY.minusDays(181) + "', 'EVALUATED', 'ALL_LAYERS'), "
                        + "('" + DEV + "', '" + SRC + "', 'job-young', date '" + TODAY.minusDays(179) + "', 'EVALUATED', 'ALL_LAYERS'), "
                        + "('" + DEV + "', '" + SRC + "', 'job-edge', date '" + TODAY.minusDays(180) + "', 'EVALUATED', 'ALL_LAYERS')");
                exec(db, "insert into log_event_count_daily(device_id, source_key, marker_id, key_token, day, line_count, source_rows, "
                        + "first_line_time, last_line_time) values "
                        + "('" + DEV + "', '" + SRC + "', 'hw.mce', '', date '" + TODAY.minusDays(181) + "', 5, 1, timestamp '"
                        + TODAY.minusDays(181) + " 01:00:00', timestamp '" + TODAY.minusDays(181) + " 01:05:00'), "
                        + "('" + DEV + "', '" + SRC + "', 'hw.mce', '', date '" + TODAY.minusDays(179) + "', 6, 1, timestamp '"
                        + TODAY.minusDays(179) + " 01:00:00', timestamp '" + TODAY.minusDays(179) + " 01:05:00')");

                var pass = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals("COMPLETE", pass.status());
                assertEquals(1L, pass.removed().get("log_finding"), "only the old acknowledged finding goes");
                assertEquals(1L + 1L, pass.removed().get("log_finding_action"), "its acknowledgement and the orphan older than 180 days");
                assertEquals(1L, pass.removed().get("log_coverage"));
                assertEquals(1L, pass.removed().get("log_event_count_daily"));

                assertEquals(0, count(db, "select count(*) from log_finding where finding_id = '" + oldAcked + "'"));
                assertEquals(1, count(db, "select count(*) from log_finding where finding_id = '" + oldOpen + "'"), "a finding that is still OPEN is never removed");
                assertEquals(1, count(db, "select count(*) from log_finding where finding_id = '" + youngAcked + "'"));
                assertEquals(1, count(db, "select count(*) from log_finding where finding_id = '" + boundaryAcked + "'"), "180 days old is inside the window");
                assertEquals(1, count(db, "select count(*) from log_finding_action where action_id = 'open-old'"), "an action of a kept finding stays");
                assertEquals(1, count(db, "select count(*) from log_finding_action where action_id = 'orphan-young'"));
                assertEquals(0, count(db, "select count(*) from log_finding_action where action_id = 'orphan-old'"));
                assertEquals(0, count(db, "select count(*) from log_finding_action where finding_id = '" + oldAcked + "'"));
                assertEquals(2, count(db, "select count(*) from log_coverage"));
                assertEquals(1, count(db, "select count(*) from log_event_count_daily"));

                // every removed action row is on the audit ledger with the system actor
                assertEquals(2, count(db, "select count(*) from audit_log where table_name = 'log_finding_action' and operation = 'DELETE' "
                        + "and actor_fingerprint = 'system:log-retention' and action_id = 'log_retention_prune'"));

                var second = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals(0L, second.removed().get("log_finding"));
                assertEquals(0L, second.removed().get("log_finding_action"));
                assertEquals(0L, second.removed().get("log_coverage"));
                assertEquals(3, count(db, "select count(*) from log_finding"));
            }
        }
    }

    @Test
    void aStoredFortyFiveAndThreeHundredSixtyFiveDaysAreHonouredByTheRealRepositoryAndAnOpenFindingStays() throws Exception {
        var e = env("log_retention_stored_ages");
        try (var closing = e.fixture()) {
            e.detection().writeRetention("actor-synthetic", new LogDetectionRepository.Retention(45, 365));
            for (int age : new int[] {50, 40}) seedDay(e.detection(), TODAY.minusDays(age));
            String oldAcked = "a".repeat(32);
            String oldOpen = "b".repeat(32);
            String youngAcked = "c".repeat(32);
            e.detection().upsertFinding(finding(oldAcked, "hw.mce", TODAY.minusDays(366)));
            e.detection().upsertFinding(finding(oldOpen, "hw.edac.ue", TODAY.minusDays(400)));
            e.detection().upsertFinding(finding(youngAcked, "kern.oops", TODAY.minusDays(300)));
            for (String id : new String[] {oldAcked, youngAcked}) e.detection().acknowledge("actor-synthetic", id, "known");
            try (var db = e.fixture().migrateConnection()) {
                var pass = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals("COMPLETE", pass.status());
                assertEquals(3L, pass.removed().get("log_event_count"), "only the day 50 days old (three rows) is past 45 days");
                assertEquals(3, count(db, "select count(*) from log_event_count"), "the day 40 days old stays as evidence");
                assertEquals(1L, pass.removed().get("log_finding"), "only the acknowledged finding past 365 days goes");
                assertEquals(0, count(db, "select count(*) from log_finding where finding_id = '" + oldAcked + "'"));
                assertEquals(1, count(db, "select count(*) from log_finding where finding_id = '" + oldOpen + "'"), "an OPEN finding is kept whatever its age");
                assertEquals(1, count(db, "select count(*) from log_finding where finding_id = '" + youngAcked + "'"),
                        "300 days old is kept under 365 (it would have gone under the default 180)");
                assertEquals("Kept: findings 365 days, event counts 45 days then daily",
                        e.service().read().body().get("kept"));
                // lowering to the shortest ages takes effect at the next pass
                e.detection().writeRetention("actor-synthetic", new LogDetectionRepository.Retention(14, 90));
                var next = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals(3L, next.removed().get("log_event_count"));
                assertEquals(0, count(db, "select count(*) from log_event_count"));
                assertEquals(1L, next.removed().get("log_finding"), "the finding 300 days old is past 90 days");
                assertEquals(1, count(db, "select count(*) from log_finding where finding_id = '" + oldOpen + "'"));
            }
        }
    }

    /** Delegates, but a batch of the roll-up is cut to two rows and the third roll-up batch fails. */
    private static final class FailingThirdBatch implements LogRetentionRepository {
        private final LogRetentionRepository delegate;
        int rollCalls;

        FailingThirdBatch(LogRetentionRepository delegate) {
            this.delegate = delegate;
        }

        @Override
        public Rolled rollUpEventCounts(LocalDate beforeDay, int maxRows) {
            rollCalls++;
            if (rollCalls == 3) throw new IllegalStateException("synthetic batch failure");
            return delegate.rollUpEventCounts(beforeDay, 2);
        }

        @Override
        public int deleteDailyBefore(String actor, LocalDate beforeDay, int maxRows) {
            return delegate.deleteDailyBefore(actor, beforeDay, maxRows);
        }

        @Override
        public FindingsRemoved deleteFindingsBefore(String actor, LocalDate beforeDay, int maxFindings) {
            return delegate.deleteFindingsBefore(actor, beforeDay, maxFindings);
        }

        @Override
        public int deleteOrphanActionsBefore(String actor, Instant before, int maxRows) {
            return delegate.deleteOrphanActionsBefore(actor, before, maxRows);
        }

        @Override
        public int deleteCoverageBefore(String actor, LocalDate beforeDay, int maxRows) {
            return delegate.deleteCoverageBefore(actor, beforeDay, maxRows);
        }

        @Override
        public void recordPass(String table, Instant at, long removed, long rolled, String outcome) {
            delegate.recordPass(table, at, removed, rolled, outcome);
        }

        @Override
        public List<TableState> states() {
            return delegate.states();
        }
    }

    @Test
    void aFailureInOneBatchLeavesThePreviousBatchesConsistentAndTheNextPassFinishes() throws Exception {
        var e = env("log_retention_failure");
        try (var closing = e.fixture()) {
            for (int age : new int[] {60, 50, 40, 35}) seedDay(e.detection(), TODAY.minusDays(age)); // 12 old rows, 4 days
            try (var db = e.fixture().migrateConnection()) {
                long total = count(db, "select sum(line_count) from log_event_count");
                var failing = new FailingThirdBatch(e.retention());
                var service = new LogRetentionService(failing, e.detection(), CLOCK);
                var pass = service.runOnce(Duration.ofMinutes(5));
                assertEquals("FAILED", pass.status());
                assertEquals("FAILED", pass.outcomes().get("log_event_count"));
                assertEquals(4L, pass.removed().get("log_event_count"), "two committed batches of two rows");
                assertEquals("COMPLETE", pass.outcomes().get("log_coverage"), "the other steps still ran");
                // consistent after the failure: every line is either still raw or in the roll-up, exactly once
                assertEquals(8, count(db, "select count(*) from log_event_count"));
                assertEquals(4, count(db, "select sum(source_rows) from log_event_count_daily"));
                assertEquals(total, count(db, "select (select sum(line_count) from log_event_count) + (select sum(line_count) from log_event_count_daily)"));
                assertEquals("FAILED", e.retention().states().get(0).lastOutcome());

                // the next pass (no failure) rolls the rest; the totals are still the seeded totals
                var next = e.service().runOnce(Duration.ofMinutes(5));
                assertEquals("COMPLETE", next.status());
                assertEquals(0, count(db, "select count(*) from log_event_count"));
                assertEquals(12, count(db, "select sum(source_rows) from log_event_count_daily"));
                assertEquals(total, count(db, "select sum(line_count) from log_event_count_daily"));
            }
        }
    }

    @Test
    void aRolledDayIsFrozenAgainstAReindexAndTheDailyTableAnswersThePeerReadOfThatDay() throws Exception {
        var e = env("log_retention_reindex");
        try (var closing = e.fixture()) {
            LocalDate old = TODAY.minusDays(40);
            seedDay(e.detection(), old);
            assertEquals(7, e.detection().peerDayCount(DEV, SRC, "hw.edac.ce", old).lines());
            e.service().runOnce(Duration.ofMinutes(5));
            var peer = e.detection().peerDayCount(DEV, SRC, "hw.edac.ce", old);
            assertEquals(7, peer.lines(), "the rolled day is read from the daily table, not as zero");
            assertEquals(1, peer.countRows());
            // a new masking or marker version re-indexes the old chunk: the rolled day's rows are not written a second time
            seedDay(e.detection(), old);
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(0, count(db, "select count(*) from log_event_count where bucket_start < date '" + old.plusDays(1) + "'"));
            }
            e.service().runOnce(Duration.ofMinutes(5));
            assertEquals(7, e.detection().peerDayCount(DEV, SRC, "hw.edac.ce", old).lines(), "counted once");
        }
    }

    @Test
    void aReindexOfAPartlyRolledDayKeepsTheRawRowsAndLosesNoCount() throws Exception {
        var e = env("log_retention_partial_reindex");
        try (var closing = e.fixture()) {
            LocalDate old = TODAY.minusDays(40);
            seedDay(e.detection(), old);
            // one batch of one row ends in the middle of the day: a daily row exists while raw rows remain
            e.retention().rollUpEventCounts(TODAY.minusDays(30), 1);
            assertEquals(7, e.detection().peerDayCount(DEV, SRC, "hw.edac.ce", old).lines());
            seedDay(e.detection(), old);
            try (var db = e.fixture().migrateConnection()) {
                assertEquals(2, count(db, "select count(*) from log_event_count where bucket_start < date '" + old.plusDays(1) + "'"),
                        "the not yet rolled rows are neither deleted nor written twice");
            }
            assertEquals(7, e.detection().peerDayCount(DEV, SRC, "hw.edac.ce", old).lines(), "no count lost after the re-index");
            e.service().runOnce(Duration.ofMinutes(5));
            assertEquals(7, e.detection().peerDayCount(DEV, SRC, "hw.edac.ce", old).lines(), "counted once after the day is rolled");
        }
    }

    @Test
    void evidenceFactsSeeRawRowsRollUpsAndPrunedChunks() throws Exception {
        var e = env("log_retention_facts");
        try (var closing = e.fixture()) {
            LocalDate fresh = TODAY.minusDays(2);
            LocalDate old = TODAY.minusDays(40);
            seedDay(e.detection(), fresh);
            seedDay(e.detection(), old);
            e.service().runOnce(Duration.ofMinutes(5));
            var freshFinding = findingWithKey("e".repeat(32), "hw.edac.ce", "SLOT#1", fresh);
            var oldFinding = findingWithKey("f".repeat(32), "hw.edac.ce", "SLOT#1", old);
            var facts = e.detection().evidenceFacts(List.of(freshFinding, oldFinding));
            assertEquals(2, facts.get(freshFinding.findingId()).rawRows());
            assertEquals(0, facts.get(freshFinding.findingId()).rolledRows());
            assertEquals(0, facts.get(oldFinding.findingId()).rawRows());
            assertEquals(1, facts.get(oldFinding.findingId()).rolledRows());
            assertEquals(1, facts.get(oldFinding.findingId()).pointers());
            assertEquals(0, facts.get(oldFinding.findingId()).liveChunks(), "no stored chunk behind the pointer");
            assertNull(e.detection().evidenceFacts(List.of()).get("x"));
        }
    }

    private static FindingRow findingWithKey(String id, String marker, String key, LocalDate day) {
        var f = finding(id, marker, day);
        return new FindingRow(f.findingId(), f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), marker, key, day,
                f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), f.severityWeight(), f.provenance(), f.eventCount(),
                f.peakBucketCount(), f.historyDays(), f.baselineDays(), f.presenceDays(), f.cohortDevices(), f.prevalenceDevices(),
                f.chronic(), f.fleetBackground(), f.labels(), f.incidentGroup(), f.coverageState(), f.pointers(), f.maskingRuleSet(),
                f.markerListVersion(), f.configVersion(), f.reviewState(), null, null, null, null);
    }

    @Test
    void theRetentionMigrationRunsTwiceInsideOneRolledBackTransactionAndHoldsNoLineColumn() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_retention_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V300__log_event_count_daily.sql"));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
                assertThrows(SQLException.class, () -> exec(db, "insert into log_event_count_daily(device_id, source_key, marker_id, key_token, day, "
                        + "line_count, source_rows, first_line_time, last_line_time) values ('d', 's', 'hw.mce', 'a b raw line', date '2026-11-01', 1, 1, "
                        + "timestamp '2026-11-01 00:00:00', timestamp '2026-11-01 00:00:00')"), "a key token with a space cannot be stored");
            }
        }
    }
}

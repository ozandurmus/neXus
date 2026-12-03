package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DailyRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DeleteOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Upload;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UploadOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.ValueSetRow;

/**
 * Deleting one uploaded day (amendment 6.3, step L8) on PostgreSQL 16 through the real repository and the V286 tables: only that upload's
 * registry row, daily rows, value sets and its day's coverage words go; the other uploads of the day, the other days and the folded
 * cumulative rows stay; a sealed upload and a foreign id change nothing; the delete is audited with the actor; and a DAY_OVERLAP is resolved
 * by deleting the old upload. The days are relative to the {@code today} the test passes in, never the wall clock. Synthetic values only.
 */
class RouLedgerDeleteUploadPostgresTest {
    private static final String ACTOR = "actor-synthetic-delete";
    private static final String RULE_A = "pan|policy-synthetic-delete|uuid-rule-a";
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 2);
    private static final LocalDate DAY = TODAY.minusDays(3);

    private static Ui2PostgresFixture fixture;
    private static JooqRouLedgerRepository repo;
    private static int sequence;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("rou_ledger_delete");
        repo = new JooqRouLedgerRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static synchronized String scope() {
        return "scope-delete-" + (++sequence);
    }

    private static Upload upload(String id, String scope, LocalDate day, List<String> gateways, int digest) {
        return new Upload(id + "-" + scope, scope, day, gateways, "S1", null, null, "UTC", String.format("%064x", digest), null, 10, 8, 1, 1, Map.of());
    }

    private static List<DailyRow> rows(LocalDate day, long count) {
        Instant first = Instant.parse(day + "T01:00:00Z"), last = Instant.parse(day + "T02:00:00Z");
        return List.of(new DailyRow(RULE_A, Dimension.RULE, "", count, first, last), new DailyRow(RULE_A, Dimension.SOURCE, "obj-src-1", count, first, last));
    }

    private static List<ValueSetRow> valueSets() {
        return List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 0, true, null));
    }

    private static long count(String sql) {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static long uploads(String scope) { return count("select count(*) from rou_ledger_upload where scope = '" + scope + "'"); }
    private static long daily(String scope) { return count("select count(*) from rou_ledger_daily d join rou_ledger_upload u on u.upload_id = d.upload_id where u.scope = '" + scope + "'"); }
    private static long valueSetRows(String scope) { return count("select count(*) from rou_ledger_value_set where scope = '" + scope + "'"); }
    private static long coverageRows(String scope) { return count("select count(*) from rou_ledger_coverage where scope = '" + scope + "'"); }

    private static void coverage(String scope, LocalDate day) {
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
    }

    @Test
    void deleteRemovesOnlyThatUploadsRowsAndTheCoverageOfItsDay() {
        String scope = scope();
        var gw1 = upload("up-a", scope, DAY, List.of("dev-gw-1"), 1);
        var gw2 = upload("up-b", scope, DAY, List.of("dev-gw-2"), 2);
        var otherDay = upload("up-c", scope, DAY.minusDays(1), List.of("dev-gw-1"), 3);
        for (var u : List.of(gw1, gw2, otherDay)) {
            assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, u, rows(u.day(), 5), valueSets(), TODAY).outcome());
        }
        coverage(scope, DAY);
        coverage(scope, DAY.minusDays(1));
        assertEquals(3, uploads(scope)); assertEquals(6, daily(scope)); assertEquals(3, valueSetRows(scope)); assertEquals(2, coverageRows(scope));

        assertEquals(DeleteOutcome.DELETED, repo.deleteUpload(ACTOR, scope, gw1.uploadId(), TODAY));

        assertEquals(2, uploads(scope)); assertEquals(4, daily(scope)); assertEquals(2, valueSetRows(scope));
        assertEquals(0, count("select count(*) from rou_ledger_upload where upload_id = '" + gw1.uploadId() + "'"));
        assertEquals(0, count("select count(*) from rou_ledger_daily where upload_id = '" + gw1.uploadId() + "'"));
        assertEquals(0, count("select count(*) from rou_ledger_value_set where upload_id = '" + gw1.uploadId() + "'"));
        // The other upload of the day and the other day stay; only the deleted upload's day loses its coverage words.
        assertEquals(1, count("select count(*) from rou_ledger_upload where upload_id = '" + gw2.uploadId() + "'"));
        assertEquals(1, count("select count(*) from rou_ledger_upload where upload_id = '" + otherDay.uploadId() + "'"));
        assertEquals(1, coverageRows(scope));
        assertEquals(1, count("select count(*) from rou_ledger_coverage where scope = '" + scope + "' and day = date '" + DAY.minusDays(1) + "'"));
        // The usage the ledger reads is the remaining uploads' sum: the deleted counts are gone, nothing is added.
        assertEquals(10, repo.usage(scope, RULE_A).stream().filter(r -> r.dimension() == Dimension.RULE).findFirst().orElseThrow().flowCount());
    }

    @Test
    void theSupersededOldUploadStaysGoneAndAForeignOrUnknownIdIsNotFound() {
        String scope = scope(), other = scope();
        var first = upload("up-a", scope, DAY, List.of("dev-gw-1"), 1);
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, first, rows(DAY, 5), valueSets(), TODAY).outcome());
        var second = upload("up-b", scope, DAY, List.of("dev-gw-1"), 2);
        assertEquals(UploadOutcome.SUPERSEDED, repo.putUpload(ACTOR, second, rows(DAY, 9), valueSets(), TODAY).outcome());
        assertEquals(DeleteOutcome.NOT_FOUND, repo.deleteUpload(ACTOR, scope, first.uploadId(), TODAY));
        assertEquals(DeleteOutcome.NOT_FOUND, repo.deleteUpload(ACTOR, other, second.uploadId(), TODAY), "an upload of another scope is not found");
        assertEquals(DeleteOutcome.NOT_FOUND, repo.deleteUpload(ACTOR, scope, "no-such-upload-id", TODAY));
        assertEquals(1, uploads(scope)); assertEquals(2, daily(scope));
    }

    @Test
    void aSealedUploadIsRefusedAndNothingChanges() {
        String scope = scope();
        var old = upload("up-a", scope, DAY, List.of("dev-gw-1"), 1);
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, old, rows(DAY, 5), valueSets(), TODAY).outcome());
        coverage(scope, DAY);
        // Past the correction window by date, before any fold: refused.
        assertEquals(DeleteOutcome.DAY_SEALED, repo.deleteUpload(ACTOR, scope, old.uploadId(), DAY.plusDays(40)));
        assertEquals(1, uploads(scope)); assertEquals(2, daily(scope)); assertEquals(1, valueSetRows(scope)); assertEquals(1, coverageRows(scope));
        // After the fold: the registry row is SEALED and its daily rows are folded into the cumulative rows, which stay.
        repo.fold(ACTOR, DAY.plusDays(40), scope);
        long cumulative = count("select coalesce(sum(flow_count), 0) from rou_ledger_cumulative where scope = '" + scope + "' and dimension = 'RULE'");
        assertEquals(5, cumulative);
        assertEquals(DeleteOutcome.DAY_SEALED, repo.deleteUpload(ACTOR, scope, old.uploadId(), DAY.plusDays(40)));
        assertEquals(1, uploads(scope));
        assertEquals("SEALED", sealedStatus(old.uploadId()));
        assertEquals(5, count("select coalesce(sum(flow_count), 0) from rou_ledger_cumulative where scope = '" + scope + "' and dimension = 'RULE'"));
        assertEquals(1, coverageRows(scope));
    }

    private static String sealedStatus(String uploadId) {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement();
                ResultSet rs = st.executeQuery("select status from rou_ledger_upload where upload_id = '" + uploadId + "'")) {
            rs.next();
            return rs.getString(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void aDayOverlapIsResolvedByDeletingTheOldUpload() {
        String scope = scope();
        var old = upload("up-a", scope, DAY, List.of("dev-gw-1"), 1);
        var union = upload("up-b", scope, DAY, List.of("dev-gw-1", "dev-gw-2"), 2);
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, old, rows(DAY, 5), valueSets(), TODAY).outcome());
        assertEquals(UploadOutcome.DAY_OVERLAP, repo.putUpload(ACTOR, union, rows(DAY, 9), valueSets(), TODAY).outcome());
        assertEquals(DeleteOutcome.DELETED, repo.deleteUpload(ACTOR, scope, old.uploadId(), TODAY));
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, union, rows(DAY, 9), valueSets(), TODAY).outcome());
        assertEquals(1, uploads(scope));
        assertEquals(9, repo.usage(scope, RULE_A).stream().filter(r -> r.dimension() == Dimension.RULE).findFirst().orElseThrow().flowCount());
    }

    @Test
    void theDeleteIsAuditedWithTheActorAndCarriesNoKeyOrValue() throws SQLException {
        String scope = scope();
        var u = upload("up-a", scope, DAY, List.of("dev-gw-1"), 1);
        repo.putUpload(ACTOR, u, rows(DAY, 5), valueSets(), TODAY);
        coverage(scope, DAY);
        repo.deleteUpload("actor-synthetic-deleter", scope, u.uploadId(), TODAY);
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(
                "select operation, actor_fingerprint, action_id, coalesce(before_state::text, '') || coalesce(after_state::text, '') from audit_log "
                    + "where table_name = 'rou_ledger_upload' and row_pk = '" + u.uploadId() + "' order by audit_id")) {
            assertTrue(rs.next()); assertEquals("INSERT", rs.getString(1)); assertEquals(ACTOR, rs.getString(2));
            assertTrue(rs.next()); assertEquals("DELETE", rs.getString(1));
            assertEquals("actor-synthetic-deleter", rs.getString(2));
            assertEquals("policy_offline_write", rs.getString(3));
            String state = rs.getString(4);
            for (String raw : List.of("dev-gw-1", RULE_A, "obj-src-1")) assertFalse(state.contains(raw), "an audit row must not carry [" + raw + "]");
            assertFalse(rs.next());
        }
        // The cascaded daily rows and the removed coverage words are audited as counts in statement-level DELETE rows of the same actor.
        assertTrue(count("select count(*) from audit_log where table_name = 'rou_ledger_daily' and operation = 'DELETE' and actor_fingerprint = 'actor-synthetic-deleter'") >= 1);
        assertTrue(count("select count(*) from audit_log where table_name = 'rou_ledger_coverage' and operation = 'DELETE' and actor_fingerprint = 'actor-synthetic-deleter'") >= 1);
    }
}

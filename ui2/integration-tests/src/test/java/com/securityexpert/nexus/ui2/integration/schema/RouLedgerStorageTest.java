package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.ObservedValueSetSealer;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DailyRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Upload;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UploadOutcome;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.UsageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.ValueSetRow;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;

/**
 * The usage ledger's storage (V286; amendment FROZEN 2026-11-30, sections 6.3, 10, 11; ROU-L1 and the storage side of
 * ROU-L2) on PostgreSQL 16: the CHECKs refuse each forbidden JSONB key, a supersede replaces a day exactly, the fold equals a
 * single upload, retention deletes at 90 and 400 days and nothing earlier, audit rows carry no values and PUBLIC cannot
 * execute the trigger functions. Synthetic values only.
 */
class RouLedgerStorageTest {
    private static final String ACTOR = "actor-synthetic-1";
    private static final String SCOPE = "policy-synthetic-1";
    private static final String RULE_A = "cp|policy-synthetic-1|layer-1|uid-rule-a";
    private static final String RULE_B = "cp|policy-synthetic-1|layer-1|uid-rule-b";
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 30);
    private static final Instant NOW = Instant.parse("2026-11-30T12:00:00Z");
    private static final List<String> FORBIDDEN_KEYS = List.of("rows", "raw", "file", "csv", "mapping", "headers");

    private static Ui2PostgresFixture fixture;
    private static JooqRouLedgerRepository repo;
    private static int sequence;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("rou_ledger_storage");
        repo = new JooqRouLedgerRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    // ------------------------------------------------------------------------------------------------ helpers

    private static synchronized String scope() {
        return "scope-" + (++sequence);
    }

    private static String hex(int n) {
        return String.format("%064x", n);
    }

    private static Upload upload(String id, String scope, LocalDate day, List<String> gateways, String variant, int digest) {
        return new Upload(id + "-" + scope, scope, day, gateways, variant, null, "q-v1", "UTC", hex(digest), null, 10, 8, 1, 1,
                Map.of("DAY_MISMATCH", 0L));
    }

    private static Upload upload(String scope, LocalDate day, int digest) {
        return upload("up-" + digest, scope, day, List.of("dev-gw-1", "dev-gw-2"), "S1", digest);
    }

    private static DailyRow rule(String key, long count, String first, String last) {
        return new DailyRow(key, Dimension.RULE, "", count, Instant.parse(first), Instant.parse(last));
    }

    private static DailyRow object(String key, Dimension d, String id, long count, String first, String last) {
        return new DailyRow(key, d, id, count, Instant.parse(first), Instant.parse(last));
    }

    private static List<DailyRow> rowsOne(LocalDate day) {
        String d = day.toString();
        return List.of(rule(RULE_A, 100, d + "T00:10:00Z", d + "T20:00:00Z"),
                object(RULE_A, Dimension.SOURCE, "obj-src-1", 60, d + "T00:10:00Z", d + "T18:00:00Z"),
                object(RULE_A, Dimension.SOURCE, "obj-src-2", 40, d + "T02:00:00Z", d + "T20:00:00Z"),
                object(RULE_A, Dimension.SERVICE, "obj-svc-1", 100, d + "T00:10:00Z", d + "T20:00:00Z"));
    }

    private static List<DailyRow> rowsTwo(LocalDate day) {
        String d = day.toString();
        return List.of(rule(RULE_A, 7, d + "T05:00:00Z", d + "T06:00:00Z"),
                object(RULE_A, Dimension.SOURCE, "obj-src-1", 7, d + "T05:00:00Z", d + "T06:00:00Z"),
                object(RULE_B, Dimension.DESTINATION, "obj-dst-9", 3, d + "T01:00:00Z", d + "T02:00:00Z"));
    }

    /** SQL on the application connection inside one transaction, with or without the audit context, always rolled back. */
    private static void directWrite(boolean withContext, String sql, String expectedState, String expectedMessage) throws SQLException {
        try (Connection db = fixture.appConnection()) {
            db.setAutoCommit(false);
            try (Statement st = db.createStatement()) {
                if (withContext) {
                    st.execute("select set_config('app.actor_fingerprint', '" + ACTOR + "', true), set_config('app.action_id', 'policy_offline_write', true)");
                }
                SQLException failure = assertThrows(SQLException.class, () -> st.execute(sql));
                if (expectedState != null) assertEquals(expectedState, failure.getSQLState(), failure.getMessage());
                if (expectedMessage != null) assertTrue(failure.getMessage().contains(expectedMessage), failure.getMessage());
            } finally {
                db.rollback();
            }
        }
    }

    private static long count(String sql) {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static UsageRow find(List<UsageRow> rows, String rule, Dimension d, String object) {
        return rows.stream().filter(r -> r.ruleKey().equals(rule) && r.dimension() == d && r.objectId().equals(object)).findFirst().orElseThrow();
    }

    private static ObservedValueSetSealer sealer() {
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        return new ObservedValueSetSealer(ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
    }

    private static void eachForbiddenKey(Consumer<String> check) {
        FORBIDDEN_KEYS.forEach(check);
    }

    // ------------------------------------------------------------------------------------------------ ROU-L1

    @Test
    void checkConstraintRefusesEachForbiddenJsonbKey() throws Exception {
        eachForbiddenKey(key -> {
            try {
                directWrite(true, "insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                        + "attributed_count, unattributable_count, not_in_snapshot_count, invalid_by_reason) values ('upload-chk-1', 's', "
                        + "date '2026-11-01', array['g'], 'S1', repeat('a', 64), '" + ACTOR + "', 1, 1, 0, 0, '{\"" + key + "\": 1}'::jsonb)",
                        "23514", "rou_ledger_upload_invalid_by_reason_check");
            } catch (SQLException e) {
                throw new AssertionError(e);
            }
        });
        // The same shape without a forbidden key is accepted by the CHECK (the row is rolled back, only the key differs).
        try (Connection db = fixture.appConnection(); Statement st = db.createStatement()) {
            db.setAutoCommit(false);
            st.execute("select set_config('app.actor_fingerprint', '" + ACTOR + "', true), set_config('app.action_id', 'policy_offline_write', true)");
            st.execute("insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                    + "attributed_count, unattributable_count, not_in_snapshot_count, invalid_by_reason) values ('upload-chk-2', 's', "
                    + "date '2026-11-01', array['g'], 'S1', repeat('a', 64), '" + ACTOR + "', 1, 1, 0, 0, '{\"DAY_MISMATCH\": 1}'::jsonb)");
            db.rollback();
        }
        // A non-object JSONB is refused too.
        directWrite(true, "insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                + "attributed_count, unattributable_count, not_in_snapshot_count, invalid_by_reason) values ('upload-chk-3', 's', "
                + "date '2026-11-01', array['g'], 'S1', repeat('a', 64), '" + ACTOR + "', 1, 1, 0, 0, '[\"rows\"]'::jsonb)", "23514", null);
        // The repository path refuses a forbidden reason key as well.
        assertThrows(RuntimeException.class, () -> repo.putUpload(ACTOR, new Upload("up-forbidden", scope(), TODAY, List.of("dev-gw-1"), "S1", null,
                null, "UTC", hex(1), null, 1, 1, 0, 0, Map.of("csv", 1L)), List.of(), List.of(), TODAY));
    }

    @Test
    void noLedgerTableHasAColumnThatCouldHoldARowOrAFile() throws Exception {
        List<String> columns = new ArrayList<>();
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(
                "select table_name || '.' || column_name || ':' || data_type from information_schema.columns where table_schema = 'public' "
                        + "and table_name like 'rou_ledger_%' and (data_type in ('jsonb', 'json', 'bytea') or column_name ~ '(raw|row|file|csv|mapping|header)s?$')")) {
            while (rs.next()) columns.add(rs.getString(1));
        }
        // The only non-scalar columns: the invalid-reason counts (JSONB, CHECKed) and the sealed value set (ciphertext, wrapped key).
        // rou_ledger_settings.max_rows is a bigint whose name ends in "rows": the upload limit in rows (a CHECKed number, V342), not a row.
        assertEquals(List.of("rou_ledger_settings.max_rows:bigint", "rou_ledger_upload.invalid_by_reason:jsonb",
                "rou_ledger_value_set.sealed_payload:bytea", "rou_ledger_value_set.wrapped_data_key:bytea"),
                columns.stream().sorted().toList());
    }

    @Test
    void writesOutsideTheAuditedActionAreRefused() throws Exception {
        String scope = scope();
        repo.putUpload(ACTOR, upload(scope, TODAY, 11), rowsOne(TODAY), List.of(), TODAY);
        for (String sql : List.of(
                "insert into rou_ledger_coverage(scope, rule_key, day, coverage_word) values ('s', 'r', date '2026-11-01', 'COVERED')",
                "insert into rou_ledger_rule(scope, rule_key, added_on) values ('s', 'r', date '2026-11-01')",
                "insert into rou_ledger_cumulative(scope, rule_key, dimension, object_id) values ('s', 'r', 'RULE', '')",
                "delete from rou_ledger_daily",
                "update rou_ledger_upload set status = 'SEALED'",
                "insert into rou_ledger_gateway_alias(alias_id, scope, log_value, device_id, confirmed_by) values ('alias-nocontext', 's', 'v', 'd', 'a')")) {
            directWrite(false, sql, null, "audit_context_missing");
        }
        // The right context, the wrong action, is refused as well.
        try (Connection db = fixture.appConnection(); Statement st = db.createStatement()) {
            db.setAutoCommit(false);
            st.execute("select set_config('app.actor_fingerprint', '" + ACTOR + "', true), set_config('app.action_id', 'some_other_action', true)");
            SQLException failure = assertThrows(SQLException.class, () -> st.execute("delete from rou_ledger_daily"));
            assertTrue(failure.getMessage().contains("audit_context_missing"));
            db.rollback();
        }
    }

    @Test
    void gatewaySetMustBeCanonicalAndAnOverlapIsRefusedByTheDatabaseToo() throws Exception {
        directWrite(true, "insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                + "attributed_count, unattributable_count, not_in_snapshot_count) values ('upload-canon-1', 's', date '2026-11-01', "
                + "array['b', 'a'], 'S1', repeat('a', 64), '" + ACTOR + "', 1, 1, 0, 0)", null, "rou_ledger_gateway_set_not_canonical");
        directWrite(true, "insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                + "attributed_count, unattributable_count, not_in_snapshot_count) values ('upload-canon-2', 's', date '2026-11-01', "
                + "array['a', 'a'], 'S1', repeat('a', 64), '" + ACTOR + "', 1, 1, 0, 0)", null, "rou_ledger_gateway_set_not_canonical");
        directWrite(true, "insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                + "attributed_count, unattributable_count, not_in_snapshot_count) values ('upload-canon-3', 's', date '2026-11-01', "
                + "array[null]::text[], 'S1', repeat('a', 64), '" + ACTOR + "', 1, 1, 0, 0)", "23514", null);
        // The uploader of a registry row must be the audited actor.
        directWrite(true, "insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, digest_sha256, uploader, row_count, "
                + "attributed_count, unattributable_count, not_in_snapshot_count) values ('upload-canon-4', 's', date '2026-11-01', "
                + "array['a'], 'S1', repeat('a', 64), 'someone-else', 1, 1, 0, 0)", null, "rou_ledger_upload_actor_mismatch");
    }

    // ------------------------------------------------------------------------------------------------ ROU-L2 storage side

    @Test
    void supersedeReplacesTheDayExactlyAndTheFoldEqualsASingleUpload() {
        LocalDate day = TODAY.minusDays(30);
        LocalDate later = TODAY.plusDays(10); // the day is then 40 days old: sealed
        String twice = scope();
        String once = scope();

        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, upload(twice, day, 21), rowsOne(day), List.of(), TODAY).outcome());
        // The identical digest changes nothing.
        var same = repo.putUpload(ACTOR, upload("up-again", twice, day, List.of("dev-gw-1", "dev-gw-2"), "S1", 21), rowsOne(day), List.of(), TODAY);
        assertEquals(UploadOutcome.ALREADY_INGESTED, same.outcome());
        assertEquals("up-21-" + twice, same.uploadId());
        assertEquals(1, repo.uploadsOfDay(twice, day).size());
        assertEquals(100, find(repo.usage(twice, RULE_A), RULE_A, Dimension.RULE, "").flowCount());
        // Another digest for the same day, gateway set and variant supersedes: the old rows are gone, not added to.
        assertEquals(UploadOutcome.SUPERSEDED, repo.putUpload(ACTOR, upload(twice, day, 22), rowsTwo(day), List.of(), TODAY).outcome());
        assertEquals(1, repo.uploadsOfDay(twice, day).size());
        assertEquals("up-22-" + twice, repo.uploadsOfDay(twice, day).get(0).uploadId());
        List<UsageRow> live = repo.usage(twice, null);
        assertEquals(7, find(live, RULE_A, Dimension.RULE, "").flowCount());
        assertTrue(live.stream().noneMatch(r -> r.objectId().equals("obj-src-2") || r.objectId().equals("obj-svc-1")));

        // A scope that only ever received the second upload.
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, upload(once, day, 22), rowsTwo(day), List.of(), TODAY).outcome());

        assertEquals(1, repo.fold(ACTOR, later, twice).uploadsSealed());
        assertEquals(1, repo.fold(ACTOR, later, once).uploadsSealed());
        assertEquals(strip(repo.usage(once, null)), strip(repo.usage(twice, null)));
        assertEquals(3, repo.usage(twice, null).size());
        UsageRow rule = find(repo.usage(twice, null), RULE_A, Dimension.RULE, "");
        assertEquals(7, rule.flowCount());
        assertEquals(1, rule.daysSeen());
        assertEquals(Instant.parse(day + "T05:00:00Z"), rule.firstSeen());
        assertEquals(Instant.parse(day + "T06:00:00Z"), rule.lastSeen());
    }

    /** A usage list without the upload-dependent parts, for equality of two scopes. */
    private static List<List<Object>> strip(List<UsageRow> rows) {
        return rows.stream().map(r -> List.<Object>of(r.ruleKey(), r.dimension(), r.objectId(), r.firstSeen(), r.lastSeen(), r.flowCount(),
                r.daysSeen(), String.valueOf(r.memberSince()))).toList();
    }

    @Test
    void overlapIsRefusedDisjointSetsCoexistAndASealedDayIsRefused() {
        String scope = scope();
        LocalDate day = TODAY.minusDays(5);
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, upload("a", scope, day, List.of("dev-b", "dev-a"), "S1", 31), rowsOne(day), List.of(), TODAY).outcome());
        // The set is a set: the same ids in another order are the same set (superseded, not overlapping).
        assertEquals(UploadOutcome.ALREADY_INGESTED, repo.putUpload(ACTOR, upload("b", scope, day, List.of("dev-a", "dev-b", "dev-a"), "S1", 31), rowsOne(day), List.of(), TODAY).outcome());
        // A different set that shares one gateway: DAY_OVERLAP, nothing written.
        assertEquals(UploadOutcome.DAY_OVERLAP, repo.putUpload(ACTOR, upload("c", scope, day, List.of("dev-a", "dev-c"), "S1", 32), rowsTwo(day), List.of(), TODAY).outcome());
        // The same set under the other variant would double count each gateway-day: refused.
        assertEquals(UploadOutcome.DAY_OVERLAP, repo.putUpload(ACTOR, upload("d", scope, day, List.of("dev-a", "dev-b"), "S2", 33), rowsTwo(day), List.of(), TODAY).outcome());
        assertEquals(1, repo.uploadsOfDay(scope, day).size());
        assertEquals(100, find(repo.usage(scope, null), RULE_A, Dimension.RULE, "").flowCount());
        // A disjoint set of the same day is a second upload; both count.
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, upload("e", scope, day, List.of("dev-c"), "S1", 34), rowsTwo(day), List.of(), TODAY).outcome());
        assertEquals(2, repo.uploadsOfDay(scope, day).size());
        assertEquals(107, find(repo.usage(scope, null), RULE_A, Dimension.RULE, "").flowCount());
        assertEquals(1, find(repo.usage(scope, null), RULE_A, Dimension.RULE, "").daysSeen(), "two uploads of one day are one day seen");
    }

    /** The gateway day calendar read: registry rows from a day on, newest day first, with the gateway sets and no row of another scope. */
    @Test
    void uploadsSinceListsTheRegistryRowsFromADayOnWithTheirGatewaySets() {
        String scope = scope(), other = scope();
        LocalDate d1 = TODAY.minusDays(3), d2 = TODAY.minusDays(2), old = TODAY.minusDays(10);
        repo.putUpload(ACTOR, upload("a", scope, d1, List.of("dev-b", "dev-a"), "S1", 51), List.of(), List.of(), TODAY);
        repo.putUpload(ACTOR, upload("b", scope, d2, List.of("dev-a"), "S1", 52), List.of(), List.of(), TODAY);
        repo.putUpload(ACTOR, upload("c", scope, d2, List.of("dev-c"), "S1", 53), List.of(), List.of(), TODAY);
        repo.putUpload(ACTOR, upload("d", scope, old, List.of("dev-a"), "S1", 54), List.of(), List.of(), TODAY);
        repo.putUpload(ACTOR, upload("e", other, d1, List.of("dev-z"), "S1", 55), List.of(), List.of(), TODAY);
        var since = repo.uploadsSince(scope, TODAY.minusDays(5));
        assertEquals(3, since.size());
        assertEquals(List.of(d2, d2, d1), since.stream().map(RouLedgerRepository.StoredUpload::day).toList());
        assertEquals(List.of("dev-a", "dev-b"), since.get(2).gatewaySet());
        assertEquals(10, since.get(2).rowCount());
        assertEquals(1, since.get(2).unattributableCount());
        assertEquals(4, repo.uploadsSince(scope, old).size());
        assertTrue(repo.uploadsSince(scope, TODAY).isEmpty());
        assertEquals(1, repo.uploadsSince(other, old).size());
    }

    @Test
    void theSealBoundaryIsThirtyFiveDays() {
        String scope = scope();
        assertEquals(UploadOutcome.ACCEPTED, repo.putUpload(ACTOR, upload("x", scope, TODAY.minusDays(35), List.of("dev-1"), "S1", 41), List.of(), List.of(), TODAY).outcome());
        assertEquals(UploadOutcome.DAY_SEALED, repo.putUpload(ACTOR, upload("y", scope, TODAY.minusDays(36), List.of("dev-1"), "S1", 42), List.of(), List.of(), TODAY).outcome());
        assertFalse(RouLedgerRepository.isSealed(TODAY.minusDays(35), TODAY));
        assertTrue(RouLedgerRepository.isSealed(TODAY.minusDays(36), TODAY));
        assertTrue(repo.uploadsOfDay(scope, TODAY.minusDays(36)).isEmpty());
    }

    @Test
    void foldTouchesOnlySealedDaysIsIdempotentAndKeepsLiveDaysInTheMergedRead() {
        String scope = scope();
        LocalDate old1 = TODAY.minusDays(34), old2 = TODAY.minusDays(33), fresh = TODAY.minusDays(2);
        repo.putUpload(ACTOR, upload("o1", scope, old1, List.of("dev-1"), "S1", 51), rowsOne(old1), List.of(), TODAY);
        repo.putUpload(ACTOR, upload("o2", scope, old2, List.of("dev-1"), "S1", 52), rowsOne(old2), List.of(), TODAY);
        repo.putUpload(ACTOR, upload("f1", scope, fresh, List.of("dev-1"), "S1", 53), rowsTwo(fresh), List.of(), TODAY);
        repo.recordMember(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-3", old1.minusDays(10)); // a member never seen
        List<UsageRow> before = repo.usage(scope, null);

        // Nothing is sealed yet.
        var none = repo.fold(ACTOR, TODAY, scope);
        assertEquals(0, none.uploadsSealed());
        assertEquals(before, repo.usage(scope, null));

        // Four days later the two old days are past the window, the fresh one is not.
        LocalDate later = TODAY.plusDays(4);
        var folded = repo.fold(ACTOR, later, scope);
        assertEquals(2, folded.uploadsSealed());
        assertEquals(8, folded.dailyRowsDeleted());
        assertEquals(before, repo.usage(scope, null), "cumulative = folded + live daily rows: the merged read does not change at the fold");
        UsageRow rule = find(repo.usage(scope, null), RULE_A, Dimension.RULE, "");
        assertEquals(207, rule.flowCount());
        assertEquals(3, rule.daysSeen());
        UsageRow src1 = find(repo.usage(scope, null), RULE_A, Dimension.SOURCE, "obj-src-1");
        assertEquals(60 + 60 + 7, src1.flowCount());
        UsageRow never = find(repo.usage(scope, null), RULE_A, Dimension.SOURCE, "obj-src-3");
        assertEquals(0, never.flowCount());
        assertEquals(old1.minusDays(10), never.memberSince());
        assertEquals(null, never.firstSeen());
        assertEquals(null, find(repo.usage(scope, null), RULE_A, Dimension.SOURCE, "obj-src-2").memberSince(), "an unrecorded member has an UNKNOWN memberSince, never the first traffic day");
        assertEquals(1, count("select count(*) from rou_ledger_upload where scope = '" + scope + "' and status = 'LIVE'"));
        assertEquals(2, count("select count(*) from rou_ledger_upload where scope = '" + scope + "' and status = 'SEALED'"));
        assertEquals(3, count("select count(*) from rou_ledger_daily d join rou_ledger_upload u using (upload_id) where u.scope = '" + scope + "'"));

        // A second pass changes nothing; an upload to a sealed day is refused.
        var again = repo.fold(ACTOR, later, scope);
        assertEquals(0, again.uploadsSealed());
        assertEquals(before, repo.usage(scope, null));
        assertEquals(UploadOutcome.DAY_SEALED, repo.putUpload(ACTOR, upload("o1b", scope, old1, List.of("dev-1"), "S1", 54), rowsTwo(old1), List.of(), later).outcome());
        // A day sealed in the database (status SEALED) is refused even when a clock mistake would say otherwise.
        assertEquals(UploadOutcome.DAY_SEALED, repo.putUpload(ACTOR, upload("o1c", scope, old1, List.of("dev-1"), "S1", 55), rowsTwo(old1), List.of(), old1).outcome());
        assertEquals("SEALED", repo.uploadsOfDay(scope, old1).get(0).status());
    }

    @Test
    void aReAddedMemberRestartsMemberSinceAndKeepsItsHistory() {
        String scope = scope();
        LocalDate day = TODAY.minusDays(3);
        repo.recordMember(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-1", TODAY.minusDays(60));
        repo.putUpload(ACTOR, upload("m1", scope, day, List.of("dev-1"), "S1", 61), rowsOne(day), List.of(), TODAY);
        repo.fold(ACTOR, TODAY.plusDays(40), scope);
        UsageRow before = find(repo.usage(scope, RULE_A), RULE_A, Dimension.SOURCE, "obj-src-1");
        assertEquals(TODAY.minusDays(60), before.memberSince());
        repo.markMemberRemoved(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-1", TODAY.plusDays(41));
        UsageRow removed = find(repo.usage(scope, RULE_A), RULE_A, Dimension.SOURCE, "obj-src-1");
        assertTrue(removed.memberRemoved());
        assertEquals(TODAY.plusDays(41), removed.removedOn());
        assertEquals(before.lastSeen(), removed.lastSeen());
        repo.recordMember(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-1", TODAY.plusDays(50));
        UsageRow readded = find(repo.usage(scope, RULE_A), RULE_A, Dimension.SOURCE, "obj-src-1");
        assertFalse(readded.memberRemoved());
        assertEquals(TODAY.plusDays(50), readded.memberSince());
        assertEquals(before.lastSeen(), readded.lastSeen());
        assertEquals(before.flowCount(), readded.flowCount());
        // Recording a member that is still active changes nothing (memberSince is the first day it was in the rule).
        repo.recordMember(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-1", TODAY.plusDays(60));
        assertEquals(TODAY.plusDays(50), find(repo.usage(scope, RULE_A), RULE_A, Dimension.SOURCE, "obj-src-1").memberSince());
    }

    @Test
    void liveTrafficNeverSuppliesOrRewindsMemberSince() {
        String scope = scope();
        LocalDate day = TODAY.minusDays(2);
        repo.recordMember(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-1", TODAY.minusDays(1));
        repo.putUpload(ACTOR, upload("m2", scope, day, List.of("dev-1"), "S1", 62), rowsOne(day), List.of(), TODAY);
        // Live (unfolded) traffic from before memberSince must not rewind a restarted memberSince.
        assertEquals(TODAY.minusDays(1), find(repo.usage(scope, RULE_A), RULE_A, Dimension.SOURCE, "obj-src-1").memberSince());
    }

    // ------------------------------------------------------------------------------------------------ retention (section 11)

    @Test
    void retentionDeletesValueSetsAtNinetyDaysAndNothingEarlier() {
        ObservedValueSetSealer sealer = sealer();
        String scope = scope();
        Instant young = NOW.minus(Duration.ofDays(89)).minus(Duration.ofHours(23));
        Instant exact = NOW.minus(Duration.ofDays(90));
        Instant old = NOW.minus(Duration.ofDays(91));
        for (var entry : List.of(Map.entry("v-young", young), Map.entry("v-exact", exact), Map.entry("v-old", old))) {
            Upload u = new Upload(entry.getKey() + "-" + scope, scope, TODAY, List.of(entry.getKey()), "S1", null, null, "UTC", hex(entry.getKey().hashCode() & 0xffff),
                    entry.getValue(), 1, 1, 0, 0, Map.of());
            repo.putUpload(ACTOR, u, List.of(), List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 2, false, sealer.seal("198.51.100.0/24,203.0.113.7".getBytes(StandardCharsets.UTF_8)))), TODAY);
        }
        assertEquals(3, repo.valueSets(scope, RULE_A).size());
        var result = repo.retain(ACTOR, NOW, TODAY, 90, 400, scope);
        assertEquals(2, result.valueSets());
        var left = repo.valueSets(scope, RULE_A);
        assertEquals(1, left.size());
        assertEquals("v-young-" + scope, left.get(0).uploadId());
        assertEquals("198.51.100.0/24,203.0.113.7", new String(sealer.open(left.get(0).sealed()), StandardCharsets.UTF_8));
        // The registry row of an upload whose value set was deleted stays: only the tuple-derived data goes.
        assertEquals(3, count("select count(*) from rou_ledger_upload where scope = '" + scope + "'"));
        // A second pass finds nothing more.
        assertEquals(0, repo.retain(ACTOR, NOW, TODAY, 90, 400, scope).valueSets());
    }

    @Test
    void valueSetsAreStoredOnlyAsCiphertextAndDeleteOnDemandWorks() throws Exception {
        ObservedValueSetSealer sealer = sealer();
        String scope = scope();
        String marker = "198.51.100.77-synthetic-marker";
        repo.putUpload(ACTOR, upload(scope, TODAY, 71), List.of(), List.of(
                new ValueSetRow(RULE_A, Cell.DESTINATION, 1, false, sealer.seal(marker.getBytes(StandardCharsets.UTF_8))),
                new ValueSetRow(RULE_A, Cell.SERVICE, 0, true, null)), TODAY);
        assertEquals(0, count("select count(*) from rou_ledger_value_set where scope = '" + scope + "' and position('198.51.100.77'::bytea in sealed_payload) > 0"));
        assertEquals(0, count("select count(*) from rou_ledger_value_set where scope = '" + scope + "' and position('synthetic-marker'::bytea in sealed_payload) > 0"));
        var sets = repo.valueSets(scope, RULE_A);
        assertEquals(2, sets.size());
        var sealed = sets.stream().filter(s -> s.cell() == Cell.DESTINATION).findFirst().orElseThrow();
        assertEquals(marker, new String(sealer.open(sealed.sealed()), StandardCharsets.UTF_8));
        var diverse = sets.stream().filter(s -> s.cell() == Cell.SERVICE).findFirst().orElseThrow();
        assertTrue(diverse.tooDiverse());
        assertEquals(null, diverse.sealed());
        // A set over the cap carries no payload; a set without the cap flag must carry one.
        assertThrows(IllegalArgumentException.class, () -> new JooqRouLedgerRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)))
                .putUpload(ACTOR, upload(scope(), TODAY, 72), List.of(), List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 1, false, null)), TODAY));
        assertEquals(2, repo.deleteValueSets(ACTOR, scope));
        assertTrue(repo.valueSets(scope, RULE_A).isEmpty());
        assertEquals(1, repo.uploadsOfDay(scope, TODAY).size());
    }

    @Test
    void retentionDeletesRemovedMembersAndRulesAtFourHundredDaysAndNothingEarlier() {
        String scope = scope();
        LocalDate day = LocalDate.of(2025, 1, 10);
        LocalDate removal = LocalDate.of(2025, 2, 1);
        // Two rules, both with history, coverage and a sealed registry row; one member removed on the same day.
        repo.recordRule(ACTOR, scope, RULE_A, false, day);
        repo.recordRule(ACTOR, scope, RULE_B, true, day);
        repo.putUpload(ACTOR, upload("r1", scope, day, List.of("dev-1"), "S1", 81), rowsOne(day), List.of(), day);
        repo.putUpload(ACTOR, new Upload("r2-" + scope, scope, day, List.of("dev-2"), "S1", null, null, "UTC", hex(82), null, 5, 5, 0, 0, Map.of()),
                List.of(rule(RULE_B, 3, day + "T01:00:00Z", day + "T02:00:00Z"), object(RULE_B, Dimension.SOURCE, "obj-src-9", 3, day + "T01:00:00Z", day + "T02:00:00Z")), List.of(), day);
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE),
                new CoverageRow(RULE_B, day, CoverageWord.PARTIAL_GATEWAYS, 1, SnapshotBasis.SNAPSHOT_NEAREST)));
        repo.fold(ACTOR, day.plusDays(40), scope);
        repo.markMemberRemoved(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-2", removal);
        repo.markRuleRemoved(ACTOR, scope, RULE_B, removal);
        long registry = count("select count(*) from rou_ledger_upload where scope = '" + scope + "'");
        assertEquals(2, registry);

        // 399 days after the removal: nothing goes (the value-set clock is far enough not to matter here).
        var early = repo.retain(ACTOR, NOW, removal.plusDays(399), 90, 400, scope);
        assertEquals(0, early.cumulativeRows());
        assertEquals(0, early.coverageRows());
        assertEquals(0, early.ruleRows());
        assertEquals(registry, count("select count(*) from rou_ledger_upload where scope = '" + scope + "'"));
        assertEquals(2, repo.coverage(scope, RULE_A).size() + repo.coverage(scope, RULE_B).size());
        assertEquals(1, repo.usage(scope, RULE_B).stream().filter(r -> r.objectId().equals("obj-src-9")).count());

        // Exactly 400 days after: the removed member and the removed rule go with their history; the live rule stays.
        var onTime = repo.retain(ACTOR, NOW, removal.plusDays(400), 90, 400, scope);
        assertEquals(1 + 2, onTime.cumulativeRows(), "the removed member and the two rows of the removed rule");
        assertEquals(1, onTime.coverageRows());
        assertEquals(1, onTime.ruleRows());
        assertTrue(repo.usage(scope, RULE_B).isEmpty());
        assertTrue(repo.coverage(scope, RULE_B).isEmpty());
        assertEquals(1, repo.coverage(scope, RULE_A).size());
        assertEquals(1, repo.usage(scope, RULE_A).stream().filter(r -> r.objectId().equals("obj-src-1")).count());
        assertTrue(repo.usage(scope, RULE_A).stream().noneMatch(r -> r.objectId().equals("obj-src-2")));
        // The registry rows are kept while a coverage row of the day exists (the live rule still rests on that day) ...
        assertEquals(registry, count("select count(*) from rou_ledger_upload where scope = '" + scope + "'"));
        // ... and go once nothing rests on them and the day is past the removal window.
        repo.replaceCoverage(ACTOR, scope, day, List.of());
        var last = repo.retain(ACTOR, NOW, day.plusDays(400), 90, 400, scope);
        assertEquals(registry, last.uploads());
        assertEquals(0, count("select count(*) from rou_ledger_upload where scope = '" + scope + "'"));
    }

    @Test
    void aRegistryRowOnADayLessThanFourHundredDaysOldIsNeverDeleted() {
        String scope = scope();
        LocalDate day = LocalDate.of(2025, 3, 1);
        repo.putUpload(ACTOR, upload("g1", scope, day, List.of("dev-1"), "S1", 91), rowsOne(day), List.of(), day);
        repo.fold(ACTOR, day.plusDays(40), scope);
        assertEquals(0, repo.retain(ACTOR, NOW, day.plusDays(399), 90, 400, scope).uploads());
        assertEquals(1, repo.retain(ACTOR, NOW, day.plusDays(400), 90, 400, scope).uploads());
    }

    // ---- retention windows are parameters (rou_ledger_settings: value_set_retention_days, removal_retention_days)

    /** One sealed value set of {@code RULE_A} created {@code ageHours} hours before {@link #NOW}. */
    private void valueSetAged(String scope, String name, long ageHours) {
        ObservedValueSetSealer sealer = sealer();
        Upload u = new Upload(name + "-" + scope, scope, TODAY, List.of(name), "S1", null, null, "UTC", hex(name.hashCode() & 0xffff),
                NOW.minus(Duration.ofHours(ageHours)), 1, 1, 0, 0, Map.of());
        repo.putUpload(ACTOR, u, List.of(), List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 2, false, sealer.seal("198.51.100.0/24".getBytes(StandardCharsets.UTF_8)))), TODAY);
    }

    @Test
    void theValueSetWindowIsAParameterAndDeletesExactlyTheRowsOlderThanIt() {
        for (int[] window : new int[][] {{90, 1}, {30, 2}, {7, 3}}) {
            String scope = scope();
            valueSetAged(scope, "v-10", 10 * 24L);
            valueSetAged(scope, "v-31", 31 * 24L);
            valueSetAged(scope, "v-91", 91 * 24L);
            var result = repo.retain(ACTOR, NOW, TODAY, window[0], 400, scope);
            assertEquals(window[1], result.valueSets(), "window " + window[0] + " days");
            assertEquals(3 - window[1], repo.valueSets(scope, RULE_A).size(), "window " + window[0] + " days");
        }
    }

    @Test
    void aValueSetWindowOfOneDayDeletesYesterdaysSetsButNeverTheCumulativeOrCoverageRowsOfALiveRule() {
        String scope = scope();
        LocalDate day = TODAY.minusDays(40);
        repo.recordRule(ACTOR, scope, RULE_A, false, day);
        repo.putUpload(ACTOR, upload("w1", scope, day, List.of("dev-1"), "S1", 2201), rowsOne(day), List.of(), day);
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        repo.fold(ACTOR, TODAY, scope);
        valueSetAged(scope, "v-25h", 25);
        valueSetAged(scope, "v-12h", 12);
        long cumulative = count("select count(*) from rou_ledger_cumulative where scope = '" + scope + "'");
        long coverage = count("select count(*) from rou_ledger_coverage where scope = '" + scope + "'");
        assertTrue(cumulative > 0 && coverage > 0);
        var result = repo.retain(ACTOR, NOW, TODAY, 1, 400, scope);
        assertEquals(1, result.valueSets());
        assertEquals(0, result.cumulativeRows());
        assertEquals(0, result.coverageRows());
        assertEquals("v-12h-" + scope, repo.valueSets(scope, RULE_A).get(0).uploadId());
        assertEquals(cumulative, count("select count(*) from rou_ledger_cumulative where scope = '" + scope + "'"));
        assertEquals(coverage, count("select count(*) from rou_ledger_coverage where scope = '" + scope + "'"));
    }

    @Test
    void theRemovalWindowIsAParameterAndDeletesExactlyTheMembersRemovedLongEnoughAgo() {
        for (int[] window : new int[][] {{400, 1}, {100, 2}}) {
            String scope = scope();
            for (int ago : new int[] {99, 101, 401}) {
                repo.recordMember(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-" + ago, TODAY.minusDays(500));
                repo.markMemberRemoved(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-" + ago, TODAY.minusDays(ago));
            }
            var result = repo.retain(ACTOR, NOW, TODAY, 90, window[0], scope);
            assertEquals(window[1], result.cumulativeRows(), "removal window " + window[0] + " days");
            assertEquals(3 - window[1], count("select count(*) from rou_ledger_cumulative where scope = '" + scope + "'"));
            assertEquals(1, count("select count(*) from rou_ledger_cumulative where scope = '" + scope + "' and object_id = 'obj-99'"),
                "a member removed 99 days ago is below both windows");
        }
    }

    @Test
    void aWindowBelowOneDayIsRefusedAndDeletesNothing() {
        String scope = scope();
        valueSetAged(scope, "v-91", 91 * 24L);
        assertThrows(IllegalArgumentException.class, () -> repo.retain(ACTOR, NOW, TODAY, 0, 400, scope));
        assertThrows(IllegalArgumentException.class, () -> repo.retain(ACTOR, NOW, TODAY, 90, 0, scope));
        assertEquals(1, repo.valueSets(scope, RULE_A).size());
    }

    @Test
    void deleteScopeRemovesEverythingTheLedgerHoldsForOneScopeOnly() {
        String scope = scope(), other = scope();
        for (String s : List.of(scope, other)) {
            repo.recordRule(ACTOR, s, RULE_A, false, TODAY);
            repo.putUpload(ACTOR, upload(s, TODAY, 101), rowsOne(TODAY), List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 0, true, null)), TODAY);
            repo.replaceCoverage(ACTOR, s, TODAY, List.of(new CoverageRow(RULE_A, TODAY, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
            repo.putAlias(ACTOR, new GatewayAlias("alias-" + s + "-1", s, "gw-log-1", "dev-gw-1", ACTOR, null));
        }
        repo.deleteScope(ACTOR, scope);
        assertTrue(repo.usage(scope, null).isEmpty());
        assertTrue(repo.coverage(scope, RULE_A).isEmpty());
        assertTrue(repo.aliases(scope).isEmpty());
        assertTrue(repo.uploadsOfDay(scope, TODAY).isEmpty());
        assertFalse(repo.usage(other, null).isEmpty());
        assertEquals(1, repo.coverage(other, RULE_A).size());
        assertEquals(1, repo.aliases(other).size());
    }

    // ------------------------------------------------------------------------------------------------ coverage

    @Test
    void aNullRuleKeyReadsTheCoverageOfEveryRuleOfTheScopeAndOnlyThatScope() {
        String scope = scope(), other = scope();
        LocalDate day = TODAY.minusDays(1);
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_B, day, CoverageWord.NOT_LOGGED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE),
                new CoverageRow(RULE_A, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        repo.replaceCoverage(ACTOR, scope, day.minusDays(1), List.of(new CoverageRow(RULE_A, day.minusDays(1), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        repo.replaceCoverage(ACTOR, other, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.PARTIAL_GATEWAYS, 1, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        var all = repo.coverage(scope, null);
        assertEquals(3, all.size(), "one read, every rule of the scope, none of another scope");
        assertEquals(List.of(RULE_A, RULE_A, RULE_B).stream().sorted().toList(), all.stream().map(CoverageRow::ruleKey).toList(), "ordered by rule key, then day");
        assertEquals(repo.coverage(scope, RULE_A), all.stream().filter(r -> r.ruleKey().equals(RULE_A)).toList(), "the rows of one rule are the per-rule read");
    }

    @Test
    void replaceCoverageReplacesTheDayExactly() {
        String scope = scope();
        LocalDate day = TODAY.minusDays(1);
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE),
                new CoverageRow(RULE_B, day, CoverageWord.NOT_LOGGED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.PARTIAL_GATEWAYS, 2, SnapshotBasis.SNAPSHOT_NEAREST)));
        assertEquals(List.of(new CoverageRow(RULE_A, day, CoverageWord.PARTIAL_GATEWAYS, 2, SnapshotBasis.SNAPSHOT_NEAREST)), repo.coverage(scope, RULE_A));
        assertTrue(repo.coverage(scope, RULE_B).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> repo.replaceCoverage(ACTOR, scope, day, List.of(
                new CoverageRow(RULE_A, day.minusDays(1), CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE))));
    }

    // ------------------------------------------------------------------------------------------------ gateway alias (D7)

    @Test
    void aliasLookupIsExactEqualityWithNoNormalization() throws Exception {
        String scope = scope();
        repo.putAlias(ACTOR, new GatewayAlias("alias-" + scope + "-1", scope, "GW-Edge-01.example.invalid", "dev-1", ACTOR, null));
        assertEquals(Optional.of("dev-1"), repo.resolveAlias(scope, "GW-Edge-01.example.invalid"));
        for (String near : List.of("gw-edge-01.example.invalid", " GW-Edge-01.example.invalid", "GW-Edge-01.example.invalid ",
                "GW-Edge-01.example.invalid.", "GW-EDGE-01.EXAMPLE.INVALID")) {
            assertEquals(Optional.empty(), repo.resolveAlias(scope, near), "[" + near + "]");
        }
        assertEquals(Optional.empty(), repo.resolveAlias(scope(), "GW-Edge-01.example.invalid"), "an alias holds in its own scope only");
        // The same stored value cannot be confirmed twice in one scope; an alias is never edited in place.
        assertThrows(RuntimeException.class, () -> repo.putAlias(ACTOR, new GatewayAlias("alias-" + scope + "-2", scope, "GW-Edge-01.example.invalid", "dev-2", ACTOR, null)));
        directWrite(true, "update rou_ledger_gateway_alias set device_id = 'dev-9' where scope = '" + scope + "'", null, "rou_ledger_gateway_alias_immutable");
        // A near value is a different alias; both resolve separately.
        repo.putAlias(ACTOR, new GatewayAlias("alias-" + scope + "-3", scope, "gw-edge-01.example.invalid", "dev-3", ACTOR, null));
        assertEquals(Optional.of("dev-3"), repo.resolveAlias(scope, "gw-edge-01.example.invalid"));
        assertEquals(Optional.of("dev-1"), repo.resolveAlias(scope, "GW-Edge-01.example.invalid"));
        assertEquals(2, repo.aliases(scope).size());
        assertTrue(repo.deleteAlias(ACTOR, "alias-" + scope + "-3"));
        assertFalse(repo.deleteAlias(ACTOR, "alias-" + scope + "-3"));
        assertEquals(Optional.empty(), repo.resolveAlias(scope, "gw-edge-01.example.invalid"));
    }

    // ------------------------------------------------------------------------------------------------ audit

    @Test
    void auditRowsOnTheRegistryAndTheAliasTableCarryNoValues() throws Exception {
        String scope = "scope-audit-marker-" + scope();
        String gateway = "dev-audit-gateway-marker";
        String logValue = "log-value-audit-marker.example.invalid";
        String device = "dev-audit-device-marker";
        String digest = hex(0xabc);
        repo.putUpload(ACTOR, new Upload("up-audit-1", scope, TODAY, List.of(gateway), "S1", null, "query-label-marker", "UTC", digest, null,
                10, 8, 1, 1, Map.of("DAY_MISMATCH", 2L)), rowsOne(TODAY), List.of(), TODAY);
        repo.putUpload(ACTOR, new Upload("up-audit-2", scope, TODAY, List.of(gateway), "S1", null, "query-label-marker", "UTC", hex(0xabd), null,
                10, 8, 1, 1, Map.of()), rowsTwo(TODAY), List.of(), TODAY); // supersede: a DELETE and an INSERT
        repo.fold(ACTOR, TODAY.plusDays(40), scope); // the status change
        repo.putAlias(ACTOR, new GatewayAlias("alias-audit-1", scope, logValue, device, ACTOR, null));
        repo.deleteAlias(ACTOR, "alias-audit-1");

        List<String> states = new ArrayList<>();
        List<String> operations = new ArrayList<>();
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(
                "select table_name, operation, coalesce(before_state::text, '') || ' ' || coalesce(after_state::text, '') || ' ' || row_pk "
                        + "from audit_log where table_name in ('rou_ledger_upload', 'rou_ledger_gateway_alias') and row_pk in "
                        + "('up-audit-1', 'up-audit-2', 'alias-audit-1') order by audit_id")) {
            while (rs.next()) {
                operations.add(rs.getString(1) + ":" + rs.getString(2));
                states.add(rs.getString(3));
            }
        }
        assertEquals(List.of("rou_ledger_upload:INSERT", "rou_ledger_upload:DELETE", "rou_ledger_upload:INSERT", "rou_ledger_upload:UPDATE",
                "rou_ledger_gateway_alias:INSERT", "rou_ledger_gateway_alias:DELETE"), operations);
        for (String state : states) {
            for (String value : List.of(scope, gateway, logValue, device, digest, hex(0xabd), "query-label-marker", "DAY_MISMATCH", "obj-src", RULE_A, ACTOR)) {
                assertFalse(state.contains(value), "an audit row must not carry [" + value + "]: " + state);
            }
            assertTrue(state.contains("up-audit-") || state.contains("alias-audit-1"), state);
        }
    }

    // ------------------------------------------------------------------------------------------------ delete audit (G1231 review)

    private static final List<String> DATA_TABLES = List.of("rou_ledger_daily", "rou_ledger_cumulative", "rou_ledger_coverage",
            "rou_ledger_rule", "rou_ledger_value_set");

    /** The DELETE audit rows of one scope, as "table:rows" (summed per table), read from audit_log. */
    private static Map<String, Long> deleteAudit(String scope) throws SQLException {
        Map<String, Long> sums = new java.util.TreeMap<>();
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(
                "select table_name, row_pk, operation, actor_fingerprint, action_id, before_state::text, coalesce(after_state::text, ''), "
                        + "(before_state->>'rows')::bigint from audit_log where table_name in ('rou_ledger_daily', 'rou_ledger_cumulative', "
                        + "'rou_ledger_coverage', 'rou_ledger_rule', 'rou_ledger_value_set') and (row_pk = '" + scope + "' or row_pk like '%-" + scope + "') "
                        + "order by audit_id")) {
            while (rs.next()) {
                assertEquals("DELETE", rs.getString(3));
                assertEquals(ACTOR, rs.getString(4));
                assertEquals("policy_offline_write", rs.getString(5));
                String before = rs.getString(6);
                assertEquals("", rs.getString(7), "a delete audit row has no after state");
                for (String value : List.of(RULE_A, RULE_B, "obj-src", "obj-dst", "obj-svc", "marker")) {
                    assertFalse(before.contains(value), "a delete audit row must not carry [" + value + "]: " + before);
                }
                assertTrue(before.contains("\"rows\""), before);
                sums.merge(rs.getString(1), rs.getLong(8), Long::sum);
            }
        }
        return sums;
    }

    @Test
    void countValueSetsIsReadOnlyAndDeleteOnDemandLeavesTheDailyRowsAlone() throws Exception {
        ObservedValueSetSealer sealer = sealer();
        String scope = scope(), other = scope();
        repo.putUpload(ACTOR, upload(scope, TODAY, 121), rowsOne(TODAY), List.of(
                new ValueSetRow(RULE_A, Cell.DESTINATION, 1, false, sealer.seal("203.0.113.9-marker".getBytes(StandardCharsets.UTF_8))),
                new ValueSetRow(RULE_A, Cell.SERVICE, 0, true, null)), TODAY);
        assertEquals(0, repo.countValueSets(other));
        assertEquals(2, repo.countValueSets(scope));
        assertEquals(2, repo.countValueSets(scope), "counting changes nothing");
        assertEquals(Map.of(), deleteAudit(scope), "counting writes no audit row");
        long dailyBefore = count("select count(*) from rou_ledger_daily d join rou_ledger_upload u using (upload_id) where u.scope = '" + scope + "'");
        assertTrue(dailyBefore > 0);
        assertEquals(2, repo.deleteValueSets(ACTOR, scope));
        assertEquals(0, repo.countValueSets(scope));
        assertEquals(dailyBefore, count("select count(*) from rou_ledger_daily d join rou_ledger_upload u using (upload_id) where u.scope = '" + scope + "'"));
        assertEquals(1, repo.uploadsOfDay(scope, TODAY).size());
    }

    @Test
    void deleteValueSetsOnDemandWritesOneCountOnlyAuditRowForTheScope() throws Exception {
        ObservedValueSetSealer sealer = sealer();
        String scope = scope();
        repo.putUpload(ACTOR, upload(scope, TODAY, 111), List.of(), List.of(
                new ValueSetRow(RULE_A, Cell.DESTINATION, 1, false, sealer.seal("203.0.113.9-marker".getBytes(StandardCharsets.UTF_8))),
                new ValueSetRow(RULE_A, Cell.SERVICE, 0, true, null)), TODAY);
        assertEquals(Map.of(), deleteAudit(scope));
        assertEquals(2, repo.deleteValueSets(ACTOR, scope));
        assertEquals(Map.of("rou_ledger_value_set", 2L), deleteAudit(scope));
        assertEquals(1, count("select count(*) from audit_log where table_name = 'rou_ledger_value_set' and row_pk = '" + scope + "'"));
        // Nothing left: a second delete removes no row and writes no audit row.
        assertEquals(0, repo.deleteValueSets(ACTOR, scope));
        assertEquals(Map.of("rou_ledger_value_set", 2L), deleteAudit(scope));
    }

    @Test
    void deleteScopeAuditsEveryTableItEmptiesWithTheRowCounts() throws Exception {
        String scope = scope();
        repo.recordRule(ACTOR, scope, RULE_A, false, TODAY);
        repo.putUpload(ACTOR, upload(scope, TODAY, 112), rowsOne(TODAY), List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 0, true, null)), TODAY);
        repo.replaceCoverage(ACTOR, scope, TODAY, List.of(new CoverageRow(RULE_A, TODAY, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        repo.fold(ACTOR, TODAY.plusDays(40), scope);
        repo.putUpload(ACTOR, upload("again", scope, TODAY.plusDays(60), List.of("dev-gw-1"), "S1", 113), rowsTwo(TODAY.plusDays(60)), List.of(), TODAY.plusDays(60));
        long cumulative = count("select count(*) from rou_ledger_cumulative where scope = '" + scope + "'");
        long daily = count("select count(*) from rou_ledger_daily where upload_id like '%-" + scope + "'");
        assertTrue(cumulative > 0 && daily > 0);
        Map<String, Long> before = deleteAudit(scope); // the supersede-free fold above already deleted the first daily rows
        long dailyAlreadyAudited = before.getOrDefault("rou_ledger_daily", 0L);
        repo.deleteScope(ACTOR, scope);
        Map<String, Long> audit = deleteAudit(scope);
        assertEquals(cumulative, audit.get("rou_ledger_cumulative"));
        assertEquals(1L, audit.get("rou_ledger_coverage"));
        assertEquals(1L, audit.get("rou_ledger_rule"));
        assertEquals(1L, audit.get("rou_ledger_value_set"));
        assertEquals(dailyAlreadyAudited + daily, audit.get("rou_ledger_daily"), "the cascade from the registry delete is audited too");
        assertEquals(0, count("select count(*) from rou_ledger_daily where upload_id like '%-" + scope + "'"));
    }

    @Test
    void retentionAuditsEachPurgeWithTheCountsItReturns() throws Exception {
        String scope = scope();
        LocalDate day = LocalDate.of(2025, 1, 10);
        LocalDate removal = LocalDate.of(2025, 2, 1);
        repo.recordRule(ACTOR, scope, RULE_A, false, day);
        repo.recordRule(ACTOR, scope, RULE_B, true, day);
        repo.putUpload(ACTOR, upload("r1", scope, day, List.of("dev-1"), "S1", 121), rowsOne(day),
                List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 0, true, null), new ValueSetRow(RULE_A, Cell.SERVICE, 0, true, null)), day);
        repo.putUpload(ACTOR, new Upload("r2-" + scope, scope, day, List.of("dev-2"), "S1", null, null, "UTC", hex(122), null, 5, 5, 0, 0, Map.of()),
                List.of(rule(RULE_B, 3, day + "T01:00:00Z", day + "T02:00:00Z"), object(RULE_B, Dimension.SOURCE, "obj-src-9", 3, day + "T01:00:00Z", day + "T02:00:00Z")), List.of(), day);
        repo.replaceCoverage(ACTOR, scope, day, List.of(new CoverageRow(RULE_A, day, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE),
                new CoverageRow(RULE_B, day, CoverageWord.PARTIAL_GATEWAYS, 1, SnapshotBasis.SNAPSHOT_NEAREST)));
        repo.fold(ACTOR, day.plusDays(40), scope);
        repo.markMemberRemoved(ACTOR, scope, RULE_A, Dimension.SOURCE, "obj-src-2", removal);
        repo.markRuleRemoved(ACTOR, scope, RULE_B, removal);
        Map<String, Long> beforeRetention = deleteAudit(scope);
        // The value sets are 90 days old when "now" is 100 days after their creation.
        var result = repo.retain(ACTOR, Instant.now().plus(Duration.ofDays(100)), removal.plusDays(400), 90, 400, scope);
        assertEquals(2, result.valueSets());
        assertTrue(result.cumulativeRows() > 0 && result.coverageRows() > 0 && result.ruleRows() > 0);
        Map<String, Long> after = deleteAudit(scope);
        assertEquals(beforeRetention.getOrDefault("rou_ledger_value_set", 0L) + result.valueSets(), after.get("rou_ledger_value_set"));
        assertEquals(beforeRetention.getOrDefault("rou_ledger_cumulative", 0L) + result.cumulativeRows(), after.get("rou_ledger_cumulative"));
        assertEquals(beforeRetention.getOrDefault("rou_ledger_coverage", 0L) + result.coverageRows(), after.get("rou_ledger_coverage"));
        assertEquals(beforeRetention.getOrDefault("rou_ledger_rule", 0L) + result.ruleRows(), after.get("rou_ledger_rule"));
        // A pass that purges nothing writes nothing.
        repo.retain(ACTOR, Instant.now().plus(Duration.ofDays(100)), removal.plusDays(400), 90, 400, scope);
        assertEquals(after, deleteAudit(scope));
    }

    @Test
    void aDeleteOfTheDataTablesWithoutTheAuditContextIsRefused() throws Exception {
        String scope = scope();
        repo.recordRule(ACTOR, scope, RULE_A, false, TODAY);
        repo.putUpload(ACTOR, upload(scope, TODAY, 114), rowsOne(TODAY), List.of(new ValueSetRow(RULE_A, Cell.SOURCE, 0, true, null)), TODAY);
        repo.replaceCoverage(ACTOR, scope, TODAY, List.of(new CoverageRow(RULE_A, TODAY, CoverageWord.COVERED, 0, SnapshotBasis.SNAPSHOT_IN_FORCE)));
        repo.fold(ACTOR, TODAY.plusDays(40), scope);
        for (String table : DATA_TABLES) {
            String where = table.equals("rou_ledger_daily") ? "true" : "scope = '" + scope + "'";
            directWrite(false, "delete from " + table + " where " + where, null, "audit_context_missing");
        }
        // The statement-level audit refuses on its own, even when the row guard has nothing to guard (no row matches).
        for (String table : DATA_TABLES) {
            directWrite(false, "delete from " + table + " where false", null, "audit_context_missing");
        }
        assertTrue(count("select count(*) from rou_ledger_cumulative where scope = '" + scope + "'") > 0);
    }

    @Test
    void publicHasNoExecuteOnTheNewTriggerFunctionsAndTheyArePinned() throws Exception {
        List<String> names = List.of("fn_guard_rou_ledger_write", "fn_guard_rou_ledger_upload", "fn_audit_rou_ledger_upload",
                "fn_audit_rou_ledger_gateway_alias", "fn_audit_rou_ledger_daily", "fn_audit_rou_ledger_cumulative",
                "fn_audit_rou_ledger_coverage", "fn_audit_rou_ledger_rule", "fn_audit_rou_ledger_value_set");
        int seen = 0;
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); ResultSet rs = st.executeQuery(
                "select p.proname, p.prosecdef, coalesce(array_to_string(p.proconfig, ','), ''), has_function_privilege('public', p.oid, 'EXECUTE') "
                        + "from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' and p.proname like '%rou_ledger%'")) {
            while (rs.next()) {
                seen++;
                String name = rs.getString(1);
                assertTrue(names.contains(name), name);
                assertTrue(rs.getBoolean(2), name + " is SECURITY DEFINER");
                assertTrue(rs.getString(3).contains("search_path=pg_catalog, public"), name + ": " + rs.getString(3));
                assertFalse(rs.getBoolean(4), name + " must not be executable by PUBLIC");
            }
        }
        assertEquals(names.size(), seen);
    }

    @Test
    void theMigrationIsRepeatableInOneTransactionAndRollsBack() throws Exception {
        try (var resource = getClass().getResourceAsStream("/db/migration/V286__rou_ledger_storage.sql")) {
            assertTrue(resource != null);
            String sql = new String(resource.readAllBytes(), StandardCharsets.UTF_8);
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute(sql);
                st.execute(sql);
                db.rollback();
            }
        }
        assertEquals(1, count("select count(*) from information_schema.tables where table_name = 'rou_ledger_upload'"));
    }
}

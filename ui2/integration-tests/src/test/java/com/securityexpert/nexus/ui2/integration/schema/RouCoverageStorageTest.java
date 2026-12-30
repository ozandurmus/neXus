package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.SnapshotBasis;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Upload;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.DailyRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.RouCoverageService;
import com.securityexpert.nexus.ui2.service.policy.RouLogSettingTable;

/**
 * Step L6 on PostgreSQL 16: uploads seeded through {@code putUpload} (V286 registry), the rule history written by the real
 * snapshot trigger (V120/V150), and the coverage the service writes and reads back through {@code replaceCoverage} and
 * {@code coverage}. Covers the new history read ({@code ruleChangesInDay}: a first capture is not a change), idempotence of a
 * recompute, and the covered-day count. Synthetic values only.
 */
class RouCoverageStorageTest {
    private static final String POLICY = "policy-synthetic-cov";
    private static final String ACTOR = "actor-synthetic-1";
    private static final LocalDate D28 = LocalDate.of(2026, 11, 28), D29 = LocalDate.of(2026, 11, 29), D30 = LocalDate.of(2026, 11, 30);
    private static final Cell NONE = new Cell(List.of(), false);

    private static Ui2PostgresFixture fixture;
    private static JooqRouLedgerRepository repo;
    private static PolicySnapshotRepository snapshots;

    @BeforeAll
    static void migrate() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("rou_coverage_storage");
        var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        repo = new JooqRouLedgerRepository(tx);
        snapshots = new PolicySnapshotRepository(tx);
        try (Connection db = fixture.migrateConnection()) {
            save(db, "2026-11-01T00:00:00Z", "Log", "Log");
            save(db, "2026-11-30T10:00:00Z", "Log2", "Log"); // a real modification of uid-a on 2026-11-30
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static String ruleJson(String uid, String name, String log) {
        return "{\"id\":\"id-" + uid + "\",\"uuid\":\"" + uid + "\",\"name\":\"" + name + "\",\"number\":1,\"enabled\":true,"
            + "\"source\":{\"refs\":[],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},\"service\":{\"refs\":[],\"negated\":false},"
            + "\"application\":{\"refs\":[],\"negated\":false},\"action\":\"Accept\",\"log\":\"" + log + "\",\"comment\":\"\",\"extras\":{}}";
    }

    /** One publication of the policy; the history trigger records what changed against the previous one. */
    private static void save(Connection db, String collectedAt, String nameOfA, String logOfB) throws Exception {
        String snapshot = "{\"sections\":[{\"source\":\"Shared\",\"name\":\"Pre rules\",\"rules\":[" + ruleJson("uid-a", nameOfA, "Log") + ","
            + ruleJson("uid-b", "RULE-B", logOfB.equals("Log") ? "None" : logOfB) + "]}],\"objects\":{},\"failures\":[]}";
        try (var statement = db.prepareStatement("insert into policy_snapshot values (?, ?::timestamptz, '{}'::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at = excluded.collected_at, snapshot = excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            statement.setString(1, POLICY);
            statement.setString(2, collectedAt);
            statement.setString(3, snapshot);
            statement.executeUpdate();
        }
    }

    private static Rule rule(String uid, String log) {
        return new Rule("id-" + uid, uid, 1, "RULE-" + uid, true, NONE, NONE, NONE, NONE, "Accept", log, "", Map.of());
    }

    private static PolicySnapshot snapshot() {
        var meta = new Metadata(POLICY, "src-1", "SRC", "CP", "c-1", "C", "POLICY-ALPHA", "2026-11-30T10:00:00Z", "a",
            List.of(new Target("dev-gw-1", "FW-TANGO-04", "", "IN_SYNC"), new Target("dev-gw-2", "FW-JULIET-06", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "Pre rules", "CP access layer", null,
            List.of(rule("uid-a", "Log"), rule("uid-b", "None")))), Map.of(), List.of());
    }

    /** The log rows of the test day named every listed gateway (covered = gateways). */
    private static void put(LocalDate day, List<String> gateways, int digest) {
        putCovering(day, gateways, gateways, digest);
    }

    /** A manifest gateway set with the covered device ids its log rows resolved to (L5, stored at intake). */
    private static void putCovering(LocalDate day, List<String> gateways, List<String> covered, int digest) {
        putCovering(POLICY, day, gateways, covered, digest);
    }

    private static void putCovering(String scope, LocalDate day, List<String> gateways, List<String> covered, int digest) {
        var upload = new Upload("up-" + scope + "-" + day, scope, day, gateways, "S1", null, "q-v1", "UTC", String.format("%064x", digest), null, 100, 100, 0, 0, Map.of());
        repo.putUpload(ACTOR, upload, covered, List.of(), List.of(), D30);
    }

    private static RouCoverageService service() {
        var table = new RouLogSettingTable(new RouLogSettingTable.Values(Set.of(), Set.of(), Set.of("None"), Set.of("Log"), Set.of(), Set.of()));
        return new RouCoverageService(repo, id -> Optional.of(snapshot()), snapshots::ruleChangesInDay, table, 0.0);
    }

    private static String key(String uid) {
        return PolicySnapshot.ref("cp", POLICY, uid);
    }

    private static Instant start(LocalDate day) {
        return day.atStartOfDay().toInstant(ZoneOffset.UTC);
    }

    @Test
    void theHistoryReadReturnsARealChangeOfTheDayAndNeverTheFirstCapture() {
        var changed = snapshots.ruleChangesInDay(POLICY, start(D30), start(D30.plusDays(1)));
        assertEquals(List.of(new PolicySnapshotRepository.RuleChange("uuid:uid-a", "id-uid-a")), changed);
        assertEquals(List.of(), snapshots.ruleChangesInDay(POLICY, start(D29), start(D30)));
        assertEquals(List.of(), snapshots.ruleChangesInDay(POLICY, start(LocalDate.of(2026, 11, 1)), start(LocalDate.of(2026, 11, 2))),
            "the first capture of a policy is not a change");
        assertEquals(List.of(), snapshots.ruleChangesInDay("policy-unknown", start(D30), start(D30.plusDays(1))));
    }

    @Test
    void aListedGatewayWithNoLogRowsIsStoredAsNotCoveredAndReadsPartialNeverCovered() {
        // its own scope, so the other methods' rows and counts are untouched
        String scope = POLICY + "-zero-row";
        putCovering(scope, D28, List.of("dev-gw-1", "dev-gw-2"), List.of("dev-gw-1"), 28);
        var stored = repo.uploadsOfDay(scope, D28);
        assertEquals(List.of("dev-gw-1"), stored.get(0).coveredGateways(), "only the gateway the log rows named is covered");
        assertEquals(List.of("dev-gw-1", "dev-gw-2"), stored.get(0).gatewaySet(), "the manifest set is kept, never a coverage source");
        service().recomputeDay(scope, D28);
        assertEquals(CoverageWord.PARTIAL_GATEWAYS, repo.coverage(scope, key("uid-a")).get(0).word());
        assertEquals(1, repo.coverage(scope, key("uid-a")).get(0).missingGateways());
    }

    @Test
    void uploadsSeededThroughPutUploadGiveTheCoverageWordsAndTheCoveredDays() {
        put(D28, List.of("dev-gw-1", "dev-gw-2"), 28);
        put(D29, List.of("dev-gw-1"), 29);
        put(D30, List.of("dev-gw-1", "dev-gw-2"), 30);
        var service = service();
        for (LocalDate day : List.of(D28, D29, D30)) service.recomputeDay(POLICY, day);

        List<CoverageRow> a = repo.coverage(POLICY, key("uid-a"));
        assertEquals(List.of(D28, D29, D30), a.stream().map(CoverageRow::day).toList());
        assertEquals(List.of(CoverageWord.COVERED, CoverageWord.PARTIAL_GATEWAYS, CoverageWord.RULE_CHANGED), a.stream().map(CoverageRow::word).toList());
        assertEquals(List.of(0, 1, 0), a.stream().map(CoverageRow::missingGateways).toList());
        assertEquals(List.of(SnapshotBasis.SNAPSHOT_NEAREST, SnapshotBasis.SNAPSHOT_NEAREST, SnapshotBasis.SNAPSHOT_IN_FORCE),
            a.stream().map(CoverageRow::basis).toList(), "the snapshot was collected on the 30th: earlier days are backfill (D11)");
        assertEquals(List.of(CoverageWord.NOT_LOGGED, CoverageWord.NOT_LOGGED, CoverageWord.NOT_LOGGED),
            repo.coverage(POLICY, key("uid-b")).stream().map(CoverageRow::word).toList());

        var covered = service.coveredDays(POLICY, key("uid-a"), null);
        assertEquals(1, covered.coveredDays(), "only the COVERED day counts");
        assertEquals(3, covered.calendarSpanDays());
        assertEquals(0, service.coveredDays(POLICY, key("uid-b"), null).coveredDays());

        // idempotent: the same inputs replace the same rows, nothing is added
        service.recomputeDay(POLICY, D29);
        service.recomputeDay(ACTOR, POLICY, D30);
        assertEquals(a, repo.coverage(POLICY, key("uid-a")));
        assertEquals(6L, count("select count(*) from rou_ledger_coverage where scope = '" + POLICY + "'"));
    }

    @Test
    void theRuleKeysWithDailyRowsAreThoseOfTheDaysUploads() {
        String scope = POLICY + "-rows";
        var upload = new Upload("up-" + scope + "-rows", scope, D28, List.of("dev-gw-1"), "S1", null, "q-v1", "UTC",
            String.format("%064x", 77), null, 1, 1, 0, 0, Map.of());
        repo.putUpload(ACTOR, upload, List.of("dev-gw-1"),
            List.of(new DailyRow("rule-key-1", Dimension.RULE, "", 1, start(D28), start(D28))), List.of(), D30);
        assertEquals(Set.of("rule-key-1"), repo.ruleKeysWithRows(scope, D28));
        assertEquals(Set.of(), repo.ruleKeysWithRows(scope, D29));
    }

    private static long count(String sql) {
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement(); var rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        } catch (java.sql.SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}

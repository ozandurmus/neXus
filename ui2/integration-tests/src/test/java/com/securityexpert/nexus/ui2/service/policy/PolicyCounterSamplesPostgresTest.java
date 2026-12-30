package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Policy Insights S7 counter samples (V406; contract sections 3, 4, 6, FROZEN 2026-12-16) through the real repositories, the pruner and the
 * read model on a real PostgreSQL 16: the snapshot repository's switch (CS-20), the Java twin of the history key against the stored digest
 * (CS-4), the read model over stored samples (CS-13), the pruner (CS-15, CS-16) and the retention-exact read (CS-18). Synthetic names only.
 * Every evaluation time is a fixed instant; rows that must look old carry an explicit {@code recorded_at} relative to that instant.
 */
class PolicyCounterSamplesPostgresTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
    static final String ACTOR = "synthetic-actor", ACTION = "policy_collect_publish";
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_counter_samples_repo");
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }
    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    static String policyId() { return "policy-s7-" + UUID.randomUUID().toString().substring(0, 8); }
    static PolicySnapshot.Cell any() { return new PolicySnapshot.Cell(List.of("any"), false); }
    static PolicySnapshot.Rule rule(String id, String uuid, String name, long hits, String evidence) {
        return new PolicySnapshot.Rule(id, uuid, 1, name, true, any(), any(), any(), any(), "Accept", "Log", "", Map.of())
            .withHitCounts(new PolicySnapshot.HitCounts(hits, "2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z", "mds", evidence, "low", List.of()));
    }
    static PolicySnapshot snapshot(String policy, String collectedAt, long hits) {
        var metadata = new PolicySnapshot.Metadata(policy, "mgr-1", "MGR-BRAVO-01", "CP", "dom-1", "DOM-TANGO-01", "POL-ALPHA-01", collectedAt, null,
            List.of(new PolicySnapshot.Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        var rules = List.of(rule("rule-1", "uuid-s7-1", "FW-TANGO-04-RULE-1", hits, collectedAt),
            // a name-based rule whose name carries a quote, a backslash and a non-ASCII letter: the Java twin must equal the SQL key byte for byte
            rule("rule-2", "", "FW-TANGO-04-RULE \"q\" é\\x", hits + 1, collectedAt));
        return new PolicySnapshot(metadata, List.of(new PolicySnapshot.Section("sec-1", "Network", "CP access layer", null, rules)), Map.of());
    }
    static PolicySnapshotRepository.Stored stored(PolicySnapshot snapshot) throws Exception {
        return new PolicySnapshotRepository.Stored(snapshot.metadata().id(), snapshot.metadata().collectedAt(),
            JSON.writeValueAsString(snapshot.metadata()), JSON.writeValueAsString(snapshot));
    }
    static List<PolicyInsights.RuleRef> refs(PolicySnapshot snapshot) {
        var out = new ArrayList<PolicyInsights.RuleRef>();
        for (var section : snapshot.sections()) for (var rule : section.rules()) out.add(new PolicyInsights.RuleRef(rule.id(), rule.number(), rule.name(), "subject"));
        return out;
    }
    static List<String> strings(Connection db, String sql, Object... params) throws SQLException {
        try (PreparedStatement s = db.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) s.setObject(i + 1, params[i]);
            try (ResultSet r = s.executeQuery()) { var out = new ArrayList<String>(); while (r.next()) out.add(r.getString(1)); return out; }
        }
    }
    static long count(Connection db, String sql, Object... params) throws SQLException { return Long.parseLong(strings(db, sql, params).get(0)); }
    static void context(Connection db, String actor, String action) throws SQLException {
        try (PreparedStatement s = db.prepareStatement("select set_config('app.actor_fingerprint', ?, false), set_config('app.action_id', ?, false)")) {
            s.setString(1, actor); s.setString(2, action); s.execute();
        }
    }

    // ------------------------------------------------------------------ CS-20, CS-4, CS-13: the switch, the key twin, the read model

    @Test void theSnapshotRepositorySamplesOnlyWhenSwitchedOnAndTheReadModelReadsTheStoredWindow() throws Exception {
        String policy = policyId();
        var off = new PolicySnapshotRepository(tx);
        var on = new PolicySnapshotRepository(tx).withCounterSamples(true);
        assertTrue(off.save(stored(snapshot(policy, "2026-12-10T06:00:00Z", 10)), ACTOR, ACTION));
        try (Connection db = fixture.appConnection()) {
            assertEquals(0, count(db, "select count(*) from policy_counter_collection where policy_id = ?", policy), "off by default: no row is written");
        }
        assertTrue(on.save(stored(snapshot(policy, "2026-12-10T12:00:00Z", 11)), ACTOR, ACTION));
        var last = snapshot(policy, "2026-12-10T18:00:00Z", 12);
        assertTrue(on.save(stored(last), ACTOR, ACTION));
        try (Connection db = fixture.appConnection()) {
            assertEquals(2, count(db, "select count(*) from policy_counter_collection where policy_id = ? and outcome = 'SAMPLED'", policy));
            assertEquals(4, count(db, "select count(*) from policy_counter_sample where policy_id = ?", policy));
            // CS-4: the Java twin of the history key, digested, is the stored key, for the uuid rule and for the name-based rule.
            var section = last.sections().get(0);
            var expected = new TreeSet<String>();
            for (var rule : section.rules()) expected.add(PolicyInsightCounterSamples.digest(PolicyDisabledRuleFacts.historyRuleKey(section, rule)));
            assertEquals(expected, new TreeSet<>(strings(db, "select encode(rule_key, 'hex') from policy_counter_sample where policy_id = ?", policy)));
            assertEquals(expected, new TreeSet<>(strings(db, "select encode(sha256(convert_to(h.rule_key, 'UTF8')), 'hex') from fn_policy_history_rules("
                + "(select snapshot from policy_snapshot where policy_id = ?)) h", policy)));
        }
        // CS-13: the read model returns the window of the stored samples: 12:00 to 18:00, Check Point words, never above INDICATED.
        var model = new PolicyInsightCounterSamples(new PolicyCounterSampleRepository(tx), true, 120);
        JsonNode answer = JSON.valueToTree(model.build(last, refs(last), NOW));
        assertEquals("READ", answer.path("sampleState").asText());
        assertEquals(2, answer.path("collections").path("sampled").asInt());
        assertEquals(2, answer.path("rules").size());
        for (JsonNode rule : answer.path("rules")) {
            assertEquals("SAMPLES", rule.path("ruleSampleState").asText());
            assertEquals(2, rule.path("sampleCount").asInt());
            assertEquals(Duration.ofHours(6).getSeconds(), rule.path("windowSeconds").asLong());
            assertEquals(1, rule.path("targetsCovered").asInt());
            assertEquals(0, rule.path("windowBreakCount").asInt());
            assertEquals("INDICATED", rule.path("sampleGrade").asText());
            assertEquals(Duration.between(Instant.parse("2026-12-10T18:00:00Z"), NOW).getSeconds(), rule.path("evidenceAgeSeconds").asLong());
        }
        assertFalse(answer.toString().toLowerCase().contains("reset"));
        // The same snapshot read with sampling off answers "not sampled" whatever is stored.
        assertEquals("NOT_SAMPLING", JSON.valueToTree(new PolicyInsightCounterSamples(new PolicyCounterSampleRepository(tx), false, 120)
            .build(last, refs(last), NOW)).path("sampleState").asText());
    }

    @Test void theRepositoryRecordsACollectionFromTheStoredSnapshotAndASecondRecordDoesNothing() throws Exception {
        String policy = policyId();
        assertTrue(new PolicySnapshotRepository(tx).save(stored(snapshot(policy, "2026-12-11T06:00:00Z", 5)), ACTOR, ACTION));
        var repository = new PolicyCounterSampleRepository(tx);
        var id = repository.record(policy, ACTOR, "policy_counter_sample_record");
        assertTrue(id.isPresent());
        assertTrue(repository.record(policy, ACTOR, "policy_counter_sample_record").isEmpty(), "the same collection is idempotent");
        assertTrue(repository.record("policy-without-a-snapshot", ACTOR, "policy_counter_sample_record").isEmpty());
        var headers = repository.headers(policy, Instant.parse("2026-01-01T00:00:00Z"));
        assertEquals(1, headers.size());
        assertEquals("SAMPLED", headers.get(0).outcome());
        assertEquals(2, headers.get(0).sampleCount());
        assertEquals(Instant.parse("2026-12-11T06:00:00Z"), headers.get(0).evidenceAt());
        assertEquals(1, (int) headers.get(0).targetsExpected());
    }

    // ------------------------------------------------------------------ ROU L11: the counter rise of one day

    @Test void aRiseBetweenTwoSamplesOfTheSameDayIsReportedAndNothingElseIs() throws Exception {
        String policy = policyId();
        var on = new PolicySnapshotRepository(tx).withCounterSamples(true);
        assertTrue(on.save(stored(snapshot(policy, "2026-12-08T23:00:00Z", 1)), ACTOR, ACTION));
        assertTrue(on.save(stored(snapshot(policy, "2026-12-09T06:00:00Z", 10)), ACTOR, ACTION));
        assertTrue(on.save(stored(snapshot(policy, "2026-12-09T12:00:00Z", 10)), ACTOR, ACTION));
        var repository = new PolicyCounterSampleRepository(tx);
        Instant day = Instant.parse("2026-12-09T00:00:00Z");
        Instant next = day.plus(Duration.ofDays(1));
        assertTrue(repository.increasedRuleKeys(policy, day, next).isEmpty(), "a rise across the day boundary is not a rise within the day");
        assertTrue(on.save(stored(snapshot(policy, "2026-12-09T18:00:00Z", 11)), ACTOR, ACTION));
        assertEquals(2, repository.increasedRuleKeys(policy, day, next).size());
        assertTrue(repository.increasedRuleKeys(policy, next, next.plus(Duration.ofDays(1))).isEmpty());
    }

    // ------------------------------------------------------------------ CS-15, CS-18: the pruner and the retention-exact read

    private static String keyHex(String seed) { return PolicyInsightCounterSamples.digest("uuid:" + seed); }

    /** One collection recorded at {@code recorded} with one sample per key; the evidence time is a minute earlier. Returns its id. */
    private static long seed(Connection db, String policy, Instant recorded, String... keys) throws SQLException {
        long id;
        Instant evidence = recorded.minusSeconds(60);
        try (PreparedStatement s = db.prepareStatement("insert into policy_counter_collection(policy_id, snapshot_collected_at, evidence_at, recorded_at, outcome, "
                + "targets_expected, sample_count) values (?, ?::timestamptz, ?::timestamptz, ?::timestamptz, 'SAMPLED', 1, ?) returning collection_id")) {
            s.setString(1, policy); s.setString(2, recorded.toString()); s.setString(3, evidence.toString()); s.setString(4, recorded.toString()); s.setInt(5, keys.length);
            try (ResultSet r = s.executeQuery()) { r.next(); id = r.getLong(1); }
        }
        for (String key : keys) {
            try (PreparedStatement s = db.prepareStatement("insert into policy_counter_sample(policy_id, rule_key, target_ref, evidence_at, hits, marker, collection_id) "
                    + "values (?, decode(?, 'hex'), sha256(convert_to('mds', 'UTF8')), ?::timestamptz, 1, 'CONTINUES', ?)")) {
                s.setString(1, policy); s.setString(2, keyHex(key)); s.setString(3, evidence.toString()); s.setLong(4, id); s.execute();
            }
        }
        return id;
    }
    private PolicyCounterSampleRetention pruner(boolean enabled, List<String> log) {
        return new PolicyCounterSampleRetention(new PolicyCounterSampleRepository(tx), enabled, 120, () -> NOW).withLog((level, line) -> log.add(level + " " + line));
    }
    private static Instant daysAgo(long days) { return NOW.minus(Duration.ofDays(days)); }
    /** Removes whatever expired rows earlier tests of this class left, so a pass of a later test counts only its own. */
    private void drain() {
        while (pruner(true, new ArrayList<>()).pass(NOW).collections() > 0) { /* until nothing is expired */ }
    }

    @Test void onePassRemovesExactlyTheExpiredCollectionsSamplesFirstAndASecondPassRemovesNothing() throws Exception {
        drain();
        String policy = policyId();
        try (Connection db = fixture.migrateConnection()) {
            context(db, ACTOR, ACTION);
            seed(db, policy, daysAgo(130), "a", "b");
            seed(db, policy, daysAgo(125), "a", "b");
            seed(db, policy, daysAgo(121), "a", "b");
            seed(db, policy, daysAgo(119), "a", "b");
            seed(db, policy, daysAgo(10), "a", "b");
            var log = new ArrayList<String>();
            var first = pruner(true, log).pass(NOW);
            assertEquals(new PolicyCounterSampleRetention.Pass(3, 6, 0), first, "three collections and their six samples; none failed, so the samples went before the collection rows");
            assertEquals(2, count(db, "select count(*) from policy_counter_collection where policy_id = ?", policy));
            assertEquals(4, count(db, "select count(*) from policy_counter_sample where policy_id = ?", policy));
            assertEquals(0, count(db, "select count(*) from policy_counter_collection where policy_id = ? and recorded_at < ?::timestamptz", policy, daysAgo(120).toString()));
            // One count-only audit row per statement, under the pruner's own action and actor.
            assertEquals(3, count(db, "select count(*) from audit_log where table_name = 'policy_counter_sample' and row_pk = ? and operation = 'DELETE' "
                + "and action_id = 'policy_counter_sample_prune' and actor_fingerprint = 'system:policy-counter-sample-retention'", policy));
            assertEquals(3, count(db, "select count(*) from audit_log where table_name = 'policy_counter_collection' and row_pk = ? and operation = 'DELETE'", policy));
            var second = pruner(true, log).pass(NOW);
            assertEquals(new PolicyCounterSampleRetention.Pass(0, 0, 0), second);
            assertEquals(2, count(db, "select count(*) from policy_counter_collection where policy_id = ?", policy));
            assertTrue(log.get(0).contains("3 collection(s) past 120 days, 6 sample row(s) removed"), log.get(0));
            for (String line : log) assertFalse(line.contains(policy) || line.contains(keyHex("a")), line);
        }
    }

    @Test @ScaledTimeout(120) void twoPassesAtOnceRemoveEachRowOnce() throws Exception {
        drain();
        String policy = policyId();
        int collections = 12;
        try (Connection db = fixture.migrateConnection()) {
            context(db, ACTOR, ACTION);
            for (int i = 0; i < collections; i++) seed(db, policy, daysAgo(200 - i), "a", "b", "c", "d");
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                CountDownLatch go = new CountDownLatch(1);
                Callable<PolicyCounterSampleRetention.Pass> run = () -> { go.await(); return pruner(true, new ArrayList<>()).pass(NOW); };
                Future<PolicyCounterSampleRetention.Pass> a = pool.submit(run), b = pool.submit(run);
                go.countDown();
                long wait = TestTimeouts.scaled(Duration.ofSeconds(90)).toSeconds();
                var passA = a.get(wait, TimeUnit.SECONDS);
                var passB = b.get(wait, TimeUnit.SECONDS);
                assertEquals(0, passA.failures() + passB.failures());
                assertEquals(collections, passA.collections() + passB.collections(), "each collection is removed by exactly one of the two passes");
                assertEquals(collections * 4L, passA.rows() + passB.rows(), "each sample row is removed once");
            } finally {
                pool.shutdownNow();
            }
            assertEquals(0, count(db, "select count(*) from policy_counter_collection where policy_id = ?", policy));
            assertEquals(0, count(db, "select count(*) from policy_counter_sample where policy_id = ?", policy));
        }
    }

    @Test void theReadSideIgnoresSamplesOlderThanRetentionEvenBeforeThePrunerRemovesThem() throws Exception {
        String policy = policyId();
        PolicySnapshot snapshot = snapshot(policy, "2026-12-15T06:00:00Z", 3);
        String key = "uuid-s7-1";
        try (Connection db = fixture.migrateConnection()) {
            context(db, ACTOR, ACTION);
            seed(db, policy, daysAgo(130), key);
            seed(db, policy, daysAgo(121), key);
            seed(db, policy, daysAgo(2), key);
            seed(db, policy, daysAgo(1), key);
        }
        var repository = new PolicyCounterSampleRepository(tx);
        Instant notBefore = NOW.minus(Duration.ofDays(120));
        assertEquals(2, repository.headers(policy, notBefore).size());
        assertEquals(2, repository.samples(policy, List.of(keyHex(key)), notBefore).get(keyHex(key)).size());
        assertEquals(4, repository.samples(policy, List.of(keyHex(key)), Instant.parse("2020-01-01T00:00:00Z")).get(keyHex(key)).size(), "the older rows are still stored");
        JsonNode answer = JSON.valueToTree(new PolicyInsightCounterSamples(repository, true, 120).build(snapshot, refs(snapshot), NOW));
        JsonNode rule = answer.path("rules").get(0);
        assertEquals(2, rule.path("sampleCount").asInt(), "an overdue row can never lengthen a window");
        assertEquals(1, Duration.ofSeconds(rule.path("windowSeconds").asLong()).toDays());
        // The pruner switch off removes nothing and the read model keeps answering.
        var log = new ArrayList<String>();
        var stopped = pruner(false, log);
        stopped.tick();
        assertTrue(log.isEmpty());
        assertEquals(4, repository.samples(policy, List.of(keyHex(key)), Instant.parse("2020-01-01T00:00:00Z")).get(keyHex(key)).size());
        assertEquals("READ", JSON.valueToTree(new PolicyInsightCounterSamples(repository, true, 120).build(snapshot, refs(snapshot), NOW)).path("sampleState").asText());
    }

    @Test void aDirectDeleteOutsideThePrunerIsRefusedForTheServiceRepositoryToo() throws Exception {
        String policy = policyId();
        long id;
        try (Connection db = fixture.migrateConnection()) {
            context(db, ACTOR, ACTION);
            id = seed(db, policy, daysAgo(200), "a");
        }
        // The repository's own delete runs under the pruner context and works; the same statement under any other context does not.
        var removed = new PolicyCounterSampleRepository(tx).deleteCollection(id, daysAgo(120));
        assertEquals(new PolicyCounterSampleRepository.Removed(1, 1), removed);
        try (Connection db = fixture.appConnection(); Statement s = db.createStatement()) {
            context(db, ACTOR, ACTION);
            SQLException refused = assertThrows(SQLException.class, () -> s.execute("delete from policy_counter_collection where policy_id = '" + policy + "'"));
            assertTrue(refused.getMessage().contains("policy_counter_sample_delete_refused"));
        }
    }
}

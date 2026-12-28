package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyChunkGarbageCollector;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChunkGarbageCollector;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.*;

/**
 * The second garbage collector (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.5; PANINV-6): a generation that a manifest row, a
 * snapshot link or a checkpoint's links name is never deleted; an unnamed one only after the safety age; a running policy
 * collection skips the run; and the Check Point collector's SQL is byte-for-byte what it was.
 */
class PanPolicyChunkGarbageCollectorTest {
    private static Ui2PostgresFixture fixture;
    private static TransactionBoundary tx;

    @BeforeAll static void migrate() {
        fixture = Ui2PostgresFixture.create("pan_policy_chunk_gc");
        fixture.runFlyway();
        tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
        new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE).insertRequestedIfAbsentForRun("job-pan-gc", "key-pan-gc",
            "pan_policy_collect", "run-pan-gc", "read", "pan_policy_collect", "synthetic-actor", "policy_collect").orElseThrow();
    }
    @AfterAll static void close() { if (fixture != null) fixture.close(); }
    @BeforeEach void empty() {
        sql("delete from policy_unit_checkpoint where job_id = 'job-pan-gc'");
        sql("delete from pan_policy_snapshot_scope");
        sql("delete from policy_snapshot");
        sql("delete from pan_policy_object_inventory");
        sql("delete from pan_policy_json_chunk");
        sql("update jobs set state = 'REQUESTED' where job_id = 'job-pan-gc'");
    }

    private static PanPolicyChunkGarbageCollector collector() {
        return new PanPolicyChunkGarbageCollector(tx, new PolicyChunkGarbageCollector.Settings(
            PolicyChunkGarbageCollector.MIN_SAFETY_AGE, 5_000, 10, Duration.ZERO, Duration.ofSeconds(30)));
    }

    @Test void theCheckPointCollectorSqlIsByteIdentical() throws Exception {
        String sql = PolicyChunkGarbageCollector.CLEAR + "\n" + PolicyChunkGarbageCollector.STAMP + "\n" + PolicyChunkGarbageCollector.DELETE;
        assertEquals("fbafd5a4bdc494bf7c095ce11f12afead5a60610bb38611b073d9a9ce9a045a9", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(sql.getBytes(StandardCharsets.UTF_8))));
        assertFalse(sql.contains("pan_policy"), "the Check Point collector never names a Palo Alto table");
        assertTrue(PanPolicyChunkGarbageCollector.DELETE.contains("pan_policy_json_chunk") && !PanPolicyChunkGarbageCollector.DELETE.contains("cp_policy_json_chunk"));
    }

    @Test void everyNamingSourceKeepsItsGenerationAndAnUnnamedOldOneGoesAfterTheSafetyAge() {
        for (String generation : List.of("g-manifest", "g-link", "g-checkpoint", "g-old", "g-young")) chunks(generation, 3);
        sql("insert into pan_policy_object_inventory(source_id, scope_ref, scope_kind, parent_scope_ref, depth, scope_name, collected_at, attempted_at, "
            + "attempt_status, content_hash, object_count, chunk_generation, chunk_count) values ('src','shared','SHARED',null,0,'Shared',now(),now(),'RESOLVED',{0},0,'g-manifest',3)", "a".repeat(64));
        sql("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ('p1', now(), '{}'::jsonb, '{}'::jsonb)");
        sql("insert into pan_policy_snapshot_scope(policy_id, depth, scope_ref, chunk_generation, content_hash) values ('p1',0,'shared','g-link',{0})", "a".repeat(64));
        sql("insert into policy_unit_checkpoint(job_id, unit_ref, source_version, snapshot, complete, chunk_generation, chunk_count) values "
            + "('job-pan-gc','unit-1','v1',{0}::jsonb,true,'cp-checkpoint-chunk',1)",
            "{\"panScopeLinks\":[{\"depth\":0,\"scopeRef\":\"shared\",\"generation\":\"g-checkpoint\",\"contentHash\":\"" + "a".repeat(64) + "\"}]}");
        var first = collector().runOnce();
        assertFalse(first.skipped());
        assertEquals(2, first.stamped(), "g-old and g-young are the only unnamed generations");
        assertEquals(0, first.deleted());
        backdate("g-old", 25);
        var second = collector().runOnce();
        assertEquals(3, second.deleted());
        assertEquals(0, count("g-old"));
        assertEquals(3, count("g-young"), "younger than the safety age");
        for (String kept : List.of("g-manifest", "g-link", "g-checkpoint")) assertEquals(3, count(kept), kept);
    }

    @Test void anOldStampOfAGenerationANamedOneNeverDeletesAndIsCleared() {
        chunks("g-late", 3);
        sql("update pan_policy_json_chunk set unreferenced_since = now() - interval '48 hours' where generation = 'g-late' and ordinal = 0");
        sql("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ('p1', now(), '{}'::jsonb, '{}'::jsonb)");
        sql("insert into pan_policy_snapshot_scope(policy_id, depth, scope_ref, chunk_generation, content_hash) values ('p1',0,'shared','g-late',{0})", "a".repeat(64));
        int deleted = new AuditedTransactionBoundary(tx).inTransaction("system:worker", "pan_policy_chunk_gc_delete",
            db -> db.execute(PanPolicyChunkGarbageCollector.DELETE, 86_400L, 5_000));
        assertEquals(0, deleted, "the DELETE statement re-checks every naming source itself");
        assertEquals(3, count("g-late"));
        assertEquals(1, collector().runOnce().cleared());
    }

    @Test void aRunningPolicyCollectionSkipsTheRun() {
        chunks("g-skip", 2);
        sql("update jobs set state = 'EXECUTING', lease_epoch = 1, lease_expires_at = now() + interval '1 hour' where job_id = 'job-pan-gc'");
        assertTrue(collector().runOnce().skipped());
        assertEquals(0, stamped());
    }

    /** 3,000 stamps and 17,000 checkpoints with stored-out-of-line snapshots, statistics as before the first stamp. */
    @Test void clearingStampsAtCheckpointScaleStaysWellInsideTheStatementLimit() throws Exception {
        sql("insert into pan_policy_json_chunk(generation, source_id, scope_ref, ordinal, payload, plain_bytes) "
            + "select 'p' || i, 'src', 'shared', 0, decode('00','hex'), 1 from generate_series(1, 3000) i");
        sql("insert into policy_unit_checkpoint(job_id, unit_ref, source_version, snapshot, complete, chunk_generation, chunk_count) "
            + "select 'job-pan-gc', 'u' || i, 'v1', jsonb_build_object('pad', (select string_agg(md5(i::text || n::text), '') from generate_series(1, 100) n), "
            + "'panScopeLinks', jsonb_build_array(jsonb_build_object('generation', 'p' || (1 + i % 1000)))), true, 'cp-' || i, 1 "
            + "from generate_series(1, 17000) i");
        try (var admin = fixture.adminDatabaseConnection(); var statement = admin.createStatement()) {
            statement.execute("vacuum analyze pan_policy_json_chunk, policy_unit_checkpoint");
        }
        sql("update pan_policy_json_chunk set unreferenced_since = now()");

        var run = new PanPolicyChunkGarbageCollector(tx, new PolicyChunkGarbageCollector.Settings(
            PolicyChunkGarbageCollector.MIN_SAFETY_AGE, 5_000, 10, Duration.ZERO, Duration.ofSeconds(20))).runOnce();

        assertEquals(1000, run.cleared(), "exactly the generations a checkpoint link names");
        assertEquals(2000, stamped());
        assertEquals(0, run.deleted());
    }

    /** Seeded sequences of writes, publications, links, checkpoints, unpublications and runs: a named generation never loses a chunk. */
    @Test void aSeededSequenceNeverDeletesANamedGeneration() {
        for (long seed = 1; seed <= 30; seed++) {
            empty();
            var random = new Random(seed);
            Map<String, Integer> written = new TreeMap<>();
            Set<String> manifest = new HashSet<>(), links = new HashSet<>(), checkpoints = new HashSet<>();
            sql("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) values ('p1', now(), '{}'::jsonb, '{}'::jsonb)");
            for (int step = 0; step < 12; step++) {
                String generation = "g" + random.nextInt(5);
                switch (random.nextInt(8)) {
                    case 0 -> { if (!written.containsKey(generation)) { chunks(generation, 1 + random.nextInt(3)); written.put(generation, count(generation)); } }
                    case 1 -> { if (written.containsKey(generation) && manifest.add(generation)) manifest(generation, manifest.size()); }
                    case 2 -> { if (manifest.remove(generation)) sql("delete from pan_policy_object_inventory where chunk_generation = {0}", generation); }
                    case 3 -> { if (written.containsKey(generation) && links.add(generation)) link(generation, links.size()); }
                    case 4 -> { if (links.remove(generation)) sql("delete from pan_policy_snapshot_scope where chunk_generation = {0}", generation); }
                    case 5 -> { if (written.containsKey(generation) && checkpoints.isEmpty()) { checkpoint(generation); checkpoints.add(generation); } }
                    case 6 -> { if (!checkpoints.isEmpty()) { sql("delete from policy_unit_checkpoint where job_id = 'job-pan-gc'"); checkpoints.clear(); } }
                    default -> { for (String g : written.keySet()) if (random.nextBoolean()) backdate(g, 25 + random.nextInt(48)); }
                }
                // A generation that was unnamed long enough may legitimately be gone before something names it; what must
                // hold is that one run never takes a chunk from a generation that is named at that moment.
                Map<String, Integer> before = new TreeMap<>();
                for (String named : union(manifest, links, checkpoints)) before.put(named, count(named));
                collector().runOnce();
                for (var named : before.entrySet())
                    assertEquals(named.getValue(), count(named.getKey()), "seed " + seed + " step " + step + " generation " + named.getKey());
            }
        }
    }
    @SafeVarargs private static Set<String> union(Set<String>... sets) { var all = new HashSet<String>(); for (var set : sets) all.addAll(set); return all; }

    // helpers -------------------------------------------------------------------------------------------------------

    private static void sql(String statement, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(statement, bindings));
    }
    private static void chunks(String generation, int count) {
        for (int ordinal = 0; ordinal < count; ordinal++)
            sql("insert into pan_policy_json_chunk(generation, source_id, scope_ref, ordinal, payload, plain_bytes) values ({0},'src','shared',{1},decode('00','hex'),1)", generation, ordinal);
    }
    private static void manifest(String generation, int n) {
        sql("insert into pan_policy_object_inventory(source_id, scope_ref, scope_kind, parent_scope_ref, depth, scope_name, collected_at, attempted_at, "
            + "attempt_status, content_hash, object_count, chunk_generation, chunk_count) values ('src',{0},'SHARED',null,0,'Shared',now(),now(),'RESOLVED',{1},0,{2},1)",
            "scope-" + n + "-" + generation, "a".repeat(64), generation);
    }
    private static void link(String generation, int depth) {
        sql("insert into pan_policy_snapshot_scope(policy_id, depth, scope_ref, chunk_generation, content_hash) values ('p1',{0},{1},{2},{3})",
            (short) depth, "link-" + depth + "-" + generation, generation, "a".repeat(64));
    }
    private static void checkpoint(String generation) {
        sql("insert into policy_unit_checkpoint(job_id, unit_ref, source_version, snapshot, complete, chunk_generation, chunk_count) values "
            + "('job-pan-gc','unit-1','v1',{0}::jsonb,true,'cp-checkpoint-chunk',1)",
            "{\"panScopeLinks\":[{\"depth\":0,\"scopeRef\":\"shared\",\"generation\":\"" + generation + "\",\"contentHash\":\"" + "a".repeat(64) + "\"}]}");
    }
    private static void backdate(String generation, int hours) {
        sql("update pan_policy_json_chunk set unreferenced_since = now() - interval '" + hours + " hours' where generation = '" + generation + "' and unreferenced_since is not null");
    }
    private static int count(String generation) {
        return tx.inTransaction(db -> db.fetchOne("select count(*) from pan_policy_json_chunk where generation = {0}", generation).get(0, Integer.class));
    }
    private static int stamped() {
        return tx.inTransaction(db -> db.fetchOne("select count(*) from pan_policy_json_chunk where unreferenced_since is not null").get(0, Integer.class));
    }
}

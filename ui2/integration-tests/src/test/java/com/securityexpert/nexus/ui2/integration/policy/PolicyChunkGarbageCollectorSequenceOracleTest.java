package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;

import com.zaxxer.hikari.HikariDataSource;
import org.jooq.DSLContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobRecordDao;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChunkGarbageCollector;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChunkGarbageCollector.Result;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChunkGarbageCollector.Settings;

/**
 * Seeded sequence oracle for the policy chunk garbage collector on the migrated schema (real PostgreSQL 16; PO approval
 * 2026-11-23, V262, {@code docs/history/builds/NXS-LOCAL-0397.md}).
 *
 * <p>Each sequence is 3-12 steps: write chunks of a generation one chunk per transaction (a generation being written
 * has no manifest row), publish a manifest row naming a generation in one of the three manifest tables
 * ({@code cp_policy_object_inventory}, {@code cp_policy_domain_run}, {@code policy_unit_checkpoint}), unpublish it,
 * republish it, repoint a manifest to another generation, backdate a stamp (0, 23, 24 h - 60 s, 24 h + 1 s, 25, 48 h),
 * move a policy collection job ({@code cp_policy_collect}, {@code pan_policy_collect}) or an unrelated job through
 * REQUESTED, CLAIMED, EXECUTING and terminal states, and run {@code runOnce()} with random {@code batchRows} (1-7),
 * {@code maxBatches} (1-4) and zero pause; a run may be repeated unchanged, and a run may carry a manifest publish
 * that lands between the stamping pass and the first delete batch. After every step the database is compared with
 * {@link Sequence}, a model written from the collector's class javadoc and the contract text of the brief, never from
 * the SQL constants:</p>
 * <ul>
 *   <li>a run is skipped exactly while a policy collection job is CLAIMED or EXECUTING, and a skipped run changes
 *       nothing;</li>
 *   <li>every generation a manifest names at the start of a run keeps every chunk and has its stamp cleared;</li>
 *   <li>chunks are deleted only from generations that were unreferenced and stamped longer ago than the safety age
 *       (24 h) before the run began, so a generation stamped by the run itself is never deleted by it; a generation a
 *       manifest names when the delete runs is never deleted;</li>
 *   <li>deletion goes highest generation, then highest ordinal first, in batches of at most {@code batchRows}, a short
 *       batch ends the run, at most {@code batchRows * maxBatches} rows per run;</li>
 *   <li>only the lowest remaining chunk of an unreferenced, unstamped generation is stamped;</li>
 *   <li>the returned {@link Result} counts equal the model, and an unchanged second run deletes only what the batch cap
 *       left over.</li>
 * </ul>
 *
 * <p>Where the text is silent the oracle pins the observed behaviour and says so: the stamping pass is bounded to
 * {@code 4 * batchRows} generations per run (which of the eligible generations it picks is not ordered, so the model
 * adopts the database's choice after checking it), and when a manifest is published between the stamping pass and the
 * delete, the referenced generation's rows still take batch slots, so the batch comes back short and the run may delete
 * less than the model's upper bound (checked as a bound plus the highest-first prefix, see the {@code OBSERVED_}
 * tests).</p>
 *
 * <p>Out of scope: real concurrency. The oracle is sequential; the late publish lands between two of the collector's
 * transactions, never inside a statement. A publish racing the DELETE statement itself relies on PostgreSQL's
 * statement semantics and is not exercised here.</p>
 */
class PolicyChunkGarbageCollectorSequenceOracleTest {

    private static final String SOURCE = "src-gcq";
    private static final String JOB_CP = "job-gcq-cp";
    private static final String JOB_PAN = "job-gcq-pan";
    private static final String JOB_OTHER = "job-gcq-other";
    private static final List<String> JOBS = List.of(JOB_CP, JOB_PAN, JOB_OTHER);
    private static final Set<String> POLICY_JOBS = Set.of(JOB_CP, JOB_PAN);
    private static final List<String> JOB_STATES = List.of("REQUESTED", "CLAIMED", "EXECUTING", "COMPLETED", "FAILED",
            "CANCELLED", "OUTCOME_UNKNOWN");
    private static final List<String> TABLES = List.of("inventory", "domain_run", "checkpoint");
    private static final long SAFETY_SECONDS = 24L * 3600L;
    private static final long JUST_ABOVE = SAFETY_SECONDS + 1L;
    private static final long JUST_BELOW = SAFETY_SECONDS - 60L;
    private static final long[] BACKDATES = {0L, 23L * 3600L, JUST_BELOW, JUST_ABOVE, 25L * 3600L, 48L * 3600L};
    /** OBSERVED, not in the text: the stamping pass names at most this many generations per batch row per run. */
    private static final int STAMP_BOUND_PER_BATCH_ROW = 4;
    private static final int SEQUENCES_PER_SEED = 1500;

    private static Ui2PostgresFixture fixture;
    private static HikariDataSource pool;
    private static TransactionBoundary tx;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.create("policy_chunk_gc_oracle");
        fixture.runFlyway();
        pool = new HikariDataSource();
        pool.setDataSource(fixture.appDataSource());
        pool.setMaximumPoolSize(2);
        tx = new JooqTransactionBoundary(DSL.using(pool, SQLDialect.POSTGRES));
        var jobs = new JooqJobRecordDao(tx, JobWindowTestPolicy.PERMISSIVE);
        jobs.insertRequestedIfAbsentForRun(JOB_CP, "key-gcq-cp", "cp_policy_collect", "run-gcq-cp", "read",
                "cp_policy_collect", "synthetic-actor", "policy_collect").orElseThrow();
        jobs.insertRequestedIfAbsentForRun(JOB_PAN, "key-gcq-pan", "pan_policy_collect", "run-gcq-pan", "read",
                "pan_policy_collect", "synthetic-actor", "policy_collect").orElseThrow();
        jobs.insertRequestedIfAbsentForRun(JOB_OTHER, "key-gcq-other", "cp_inventory_collect", "run-gcq-other", "read",
                "cp_inventory_collect", "synthetic-actor", "policy_collect").orElseThrow();
    }

    @AfterAll
    static void close() {
        if (pool != null) pool.close();
        if (fixture != null) fixture.close();
    }

    @BeforeEach
    void empty() {
        reset();
    }

    private static void reset() {
        sql("delete from policy_unit_checkpoint where job_id in ('job-gcq-cp','job-gcq-pan','job-gcq-other')");
        sql("delete from cp_policy_domain_run where job_id in ('job-gcq-cp','job-gcq-pan','job-gcq-other')");
        sql("delete from cp_policy_object_inventory where source_id = 'src-gcq'");
        sql("delete from cp_policy_json_chunk where source_id = 'src-gcq'");
        sql("update jobs set state = 'REQUESTED' where job_id in ('job-gcq-cp','job-gcq-pan','job-gcq-other')");
    }

    // ------------------------------------------------------------------ the seeded oracle

    /** How often the sequences reached the states the invariants are about. */
    static final class Reach {
        int steps;
        int runs;
        int deletingRuns;
        int skippedRuns;
        int capEndedRuns;
        int reruns;
        int rerunsAfterCap;
        int latePublishOfEligible;
        int stampBoundHit;
        int justAboveDeleted;
        int justBelowKept;
        int otherJobRunningNotSkipped;
        final Set<String> oldReferencedKept = new HashSet<>();
        final Set<String> reappearedAfterStamp = new HashSet<>();
    }

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 7L})
    void seededSequencesAgreeWithTheContractModelAfterEveryStep(long seed) {
        Random rnd = new Random(seed);
        Reach reach = new Reach();
        for (int n = 0; n < SEQUENCES_PER_SEED; n++) {
            reset();
            new Sequence(rnd, seed, n, reach).play(3 + rnd.nextInt(10));
        }
        System.out.printf("policy chunk gc oracle seed %d: steps=%d runs=%d deleting=%d skipped=%d capEnded=%d "
                        + "reruns=%d rerunsAfterCap=%d oldReferencedKept=%d reappearedAfterStamp=%d latePublishOfEligible=%d "
                        + "stampBoundHit=%d justAboveDeleted=%d justBelowKept=%d otherJobRunningNotSkipped=%d%n",
                seed, reach.steps, reach.runs, reach.deletingRuns, reach.skippedRuns, reach.capEndedRuns, reach.reruns,
                reach.rerunsAfterCap, reach.oldReferencedKept.size(), reach.reappearedAfterStamp.size(),
                reach.latePublishOfEligible, reach.stampBoundHit, reach.justAboveDeleted, reach.justBelowKept,
                reach.otherJobRunningNotSkipped);
        // Non-vacuity floors: the sequences reached each state the invariants are about.
        String s = "seed " + seed + ": ";
        assertTrue(reach.deletingRuns >= 40, s + "runs that deleted " + reach.deletingRuns);
        assertTrue(reach.skippedRuns >= 30, s + "skipped runs " + reach.skippedRuns);
        assertTrue(reach.oldReferencedKept.size() >= 30, s + "old-but-referenced generations kept " + reach.oldReferencedKept.size());
        assertTrue(reach.reappearedAfterStamp.size() >= 20, s + "manifests reappeared after a stamp " + reach.reappearedAfterStamp.size());
        assertTrue(reach.capEndedRuns >= 20, s + "runs ended by the batch cap " + reach.capEndedRuns);
        assertTrue(reach.rerunsAfterCap >= 5, s + "unchanged reruns after a capped run " + reach.rerunsAfterCap);
        assertTrue(reach.latePublishOfEligible >= 10, s + "late publishes of a deletable generation " + reach.latePublishOfEligible);
        assertTrue(reach.justAboveDeleted >= 3, s + "deletes just above 24 h " + reach.justAboveDeleted);
        assertTrue(reach.justBelowKept >= 3, s + "kept just below 24 h " + reach.justBelowKept);
        assertTrue(reach.otherJobRunningNotSkipped >= 5, s + "runs beside a non-policy running job " + reach.otherJobRunningNotSkipped);
    }

    /** One chunk generation in the model. Only the lowest remaining chunk may carry the stamp. */
    static final class Gen {
        final String id;
        final int size;
        final TreeSet<Integer> chunks = new TreeSet<>();
        int written;
        boolean published;
        boolean lost;
        Integer stampOrdinal;
        long stampAgeSeconds;

        Gen(String id, int size) {
            this.id = id;
            this.size = size;
        }

        boolean stamped() {
            return stampOrdinal != null;
        }

        boolean old() {
            return stampOrdinal != null && stampAgeSeconds > SAFETY_SECONDS;
        }
    }

    record Manifest(String table, String key, String gen) {}

    final class Sequence {
        final Random rnd;
        final long seed;
        final int number;
        final Reach reach;
        final Map<String, Gen> gens = new TreeMap<>();
        final List<Manifest> live = new ArrayList<>();
        final List<Manifest> unpublished = new ArrayList<>();
        final Map<String, String> jobState = new LinkedHashMap<>();
        final List<String> log = new ArrayList<>();
        int step;
        int keys;
        /** Settings of the previous step when it was a run that was not skipped; a rerun repeats them. */
        Settings previousRun;
        boolean previousLeftOver;

        Sequence(Random rnd, long seed, int number, Reach reach) {
            this.rnd = rnd;
            this.seed = seed;
            this.number = number;
            this.reach = reach;
            for (String job : JOBS) jobState.put(job, "REQUESTED");
        }

        String where() {
            return "seed=" + seed + " sequence=" + number + " step=" + step + "\n  " + String.join("\n  ", log);
        }

        void play(int steps) {
            for (step = 0; step < steps; step++) {
                reach.steps++;
                Settings rerun = previousRun;
                previousRun = null;
                // Steered weights: the step mix leans toward the step that moves a generation along
                // write -> stamp -> age -> delete (or -> publish), so the invariants are reached often.
                boolean unstampedFree = gens.values().stream()
                        .anyMatch(g -> !g.chunks.isEmpty() && !referenced(g.id) && !g.stamped());
                boolean youngStamped = gens.values().stream().anyMatch(g -> g.stamped() && !g.old());
                boolean oldFree = gens.values().stream().anyMatch(g -> !g.chunks.isEmpty() && !referenced(g.id) && g.old());
                int[] weights = {
                        18,                                          // 0 write
                        8 + (oldFree ? 6 : 0),                       // 1 publish
                        5,                                           // 2 unpublish
                        4 + (oldFree ? 3 : 0),                       // 3 republish
                        3,                                           // 4 repoint
                        6 + (youngStamped ? 16 : 0),                 // 5 backdate
                        8,                                           // 6 job
                        12 + (unstampedFree ? 8 : 0) + (oldFree ? 12 : 0), // 7 run
                        2 + (oldFree ? 8 : 0),                       // 8 run with a late publish
                        rerun == null ? 0 : 4 + (previousLeftOver ? 20 : 0)}; // 9 unchanged rerun
                int pick = step == 0 ? 0 : weighted(weights);
                switch (pick) {
                    case 0 -> write();
                    case 1 -> publish();
                    case 2 -> unpublish();
                    case 3 -> republish();
                    case 4 -> repoint();
                    case 5 -> backdate();
                    case 6 -> job();
                    case 7 -> run(settings(), false, false);
                    case 8 -> run(settings(), true, false);
                    default -> run(rerun, false, true);
                }
                assertEquals(modelView(), dbView(), "database differs from the model after the step\n" + where());
            }
        }

        int weighted(int[] weights) {
            int total = 0;
            for (int w : weights) total += w;
            int r = rnd.nextInt(total);
            for (int i = 0; i < weights.length; i++) {
                r -= weights[i];
                if (r < 0) return i;
            }
            throw new IllegalStateException();
        }

        /** A generation with chunks; most of the time one that carries a stamp, old ones first. */
        Gen publishTarget() {
            List<Gen> any = gens.values().stream().filter(g -> !g.chunks.isEmpty()).toList();
            if (any.isEmpty()) return null;
            List<Gen> old = any.stream().filter(g -> g.old() && !referenced(g.id)).toList();
            List<Gen> stamped = any.stream().filter(Gen::stamped).toList();
            int r = rnd.nextInt(10);
            if (r < 5 && !old.isEmpty()) return old.get(rnd.nextInt(old.size()));
            if (r < 7 && !stamped.isEmpty()) return stamped.get(rnd.nextInt(stamped.size()));
            return any.get(rnd.nextInt(any.size()));
        }

        /** batchRows 1-7, maxBatches 1-4; one run in three draws a small cap (1-3 x 1-2) so the cap binds often. */
        Settings settings() {
            boolean small = rnd.nextInt(3) == 0;
            int batchRows = small ? 1 + rnd.nextInt(3) : 1 + rnd.nextInt(7);
            int maxBatches = small ? 1 + rnd.nextInt(2) : 1 + rnd.nextInt(4);
            return new Settings(PolicyChunkGarbageCollector.MIN_SAFETY_AGE, batchRows, maxBatches, Duration.ZERO,
                    Duration.ofSeconds(30));
        }

        // ---------------------------------------------------------- steps

        void write() {
            List<Gen> writing = gens.values().stream()
                    .filter(g -> !g.published && !g.lost && g.written < g.size).toList();
            Gen gen;
            if (!writing.isEmpty() && rnd.nextBoolean()) {
                gen = writing.get(rnd.nextInt(writing.size()));
            } else {
                String id;
                do {
                    id = "gq-" + String.format("%03d", rnd.nextInt(1000));
                } while (gens.containsKey(id));
                gen = new Gen(id, 1 + rnd.nextInt(6));
                gens.put(id, gen);
            }
            int count = rnd.nextInt(5) < 3 ? gen.size - gen.written : 1 + rnd.nextInt(gen.size - gen.written);
            for (int i = 0; i < count; i++) {
                insertChunk(gen.id, gen.written);
                gen.chunks.add(gen.written);
                gen.written++;
            }
            log.add(step + " write " + gen.id + " +" + count + " -> " + gen.written + "/" + gen.size);
        }

        void publish() {
            Gen gen = publishTarget();
            if (gen == null) {
                log.add(step + " publish: nothing to publish");
                return;
            }
            Manifest m = new Manifest(TABLES.get(rnd.nextInt(3)), "k" + (keys++), gen.id);
            insertManifest(m, gen.written);
            named(gen);
            live.add(m);
            log.add(step + " publish " + m);
        }

        void unpublish() {
            if (live.isEmpty()) {
                log.add(step + " unpublish: nothing published");
                return;
            }
            Manifest m = live.remove(rnd.nextInt(live.size()));
            deleteManifest(m);
            unpublished.add(m);
            log.add(step + " unpublish " + m);
        }

        void republish() {
            if (unpublished.isEmpty()) {
                publish();
                return;
            }
            Manifest m = unpublished.remove(rnd.nextInt(unpublished.size()));
            Gen gen = gens.get(m.gen());
            insertManifest(m, gen.written);
            named(gen);
            live.add(m);
            log.add(step + " republish " + m + " (chunks left " + gen.chunks.size() + ")");
        }

        void repoint() {
            Gen gen = publishTarget();
            if (live.isEmpty() || gen == null) {
                publish();
                return;
            }
            int index = rnd.nextInt(live.size());
            Manifest old = live.get(index);
            Manifest m = new Manifest(old.table(), old.key(), gen.id);
            updateManifest(m, gen.written);
            named(gen);
            live.set(index, m);
            log.add(step + " repoint " + old + " -> " + gen.id);
        }

        void backdate() {
            List<Gen> stamped = gens.values().stream().filter(Gen::stamped).toList();
            List<Gen> any = gens.values().stream().filter(g -> !g.chunks.isEmpty()).toList();
            if (any.isEmpty()) {
                log.add(step + " backdate: no generation");
                return;
            }
            Gen gen = !stamped.isEmpty() && rnd.nextInt(5) > 0 ? stamped.get(rnd.nextInt(stamped.size()))
                    : any.get(rnd.nextInt(any.size()));
            // 0, 23 h, 24 h - 60 s once each; 24 h + 1 s, 25 h, 48 h twice each (two thirds age past the safety age).
            int b = rnd.nextInt(9);
            long seconds = BACKDATES[b < 3 ? b : 3 + (b - 3) / 2];
            sql("update cp_policy_json_chunk set unreferenced_since = now() - (" + seconds + " * interval '1 second') "
                    + "where generation = '" + gen.id + "' and unreferenced_since is not null");
            if (gen.stamped()) gen.stampAgeSeconds = seconds;
            log.add(step + " backdate " + gen.id + " by " + seconds + " s" + (gen.stamped() ? "" : " (not stamped, no-op)"));
        }

        void job() {
            String job = JOBS.get(rnd.nextInt(JOBS.size()));
            String state = rnd.nextBoolean() ? JOB_STATES.get(1 + rnd.nextInt(2))
                    : JOB_STATES.get(List.of(0, 3, 4, 5, 6).get(rnd.nextInt(5)));
            boolean leased = state.equals("CLAIMED") || state.equals("EXECUTING");
            if (state.equals("CLAIMED") && jobState.get(job).equals("REQUESTED")) {
                // The claim fence (V128 ui2_fence_claim) guards REQUESTED -> CLAIMED; the collector reads the state only.
                sql("update jobs set state = 'EXECUTING' where job_id = '" + job + "'");
            }
            sql("update jobs set state = '" + state + "'"
                    + (leased ? ", lease_epoch = lease_epoch + 1, lease_expires_at = now() + interval '1 hour'" : "")
                    + " where job_id = '" + job + "'");
            jobState.put(job, state);
            log.add(step + " job " + job + " -> " + state);
        }

        // ---------------------------------------------------------- the run and its model

        void run(Settings s, boolean withLatePublish, boolean rerun) {
            reach.runs++;
            int batchRows = s.batchRows();
            int maxBatches = s.maxBatches();
            boolean policyRunning = jobState.entrySet().stream()
                    .anyMatch(e -> POLICY_JOBS.contains(e.getKey()) && isRunning(e.getValue()));
            boolean otherRunning = isRunning(jobState.get(JOB_OTHER));

            // Late publish plan: prefer a generation the delete would otherwise take.
            Manifest late = null;
            if (withLatePublish) {
                List<Gen> deletable = gens.values().stream()
                        .filter(g -> !g.chunks.isEmpty() && !referenced(g.id) && g.old()).toList();
                List<Gen> any = gens.values().stream().filter(g -> !g.chunks.isEmpty()).toList();
                Gen target = !deletable.isEmpty() && rnd.nextInt(4) > 0 ? deletable.get(rnd.nextInt(deletable.size()))
                        : any.isEmpty() ? null : any.get(rnd.nextInt(any.size()));
                if (target != null) late = new Manifest(TABLES.get(rnd.nextInt(3)), "k" + (keys++), target.id);
            }
            Manifest latePublish = late;
            log.add(step + (rerun ? " rerun" : " run") + " batchRows=" + batchRows + " maxBatches=" + maxBatches
                    + (latePublish == null ? "" : " latePublish=" + latePublish));

            Map<String, TreeSet<Integer>> before = new TreeMap<>();
            gens.forEach((id, g) -> before.put(id, new TreeSet<>(g.chunks)));
            HookedBoundary boundary = new HookedBoundary(tx, 4, latePublish == null ? null : () -> {
                Gen g = gens.get(latePublish.gen());
                insertManifest(latePublish, g.written);
            });
            Result result = new PolicyChunkGarbageCollector(boundary, s).runOnce();

            // (a) skipped exactly while a policy collection job is CLAIMED or EXECUTING; a skipped run changes nothing.
            if (policyRunning) {
                assertEquals(new Result(true, 0, 0, 0, 0), result, "skipped run\n" + where());
                assertFalse(boundary.fired, "a skipped run opened more transactions\n" + where());
                reach.skippedRuns++;
                return;
            }
            assertFalse(result.skipped(), "run skipped though no policy collection job is claimed or executing\n" + where());
            if (otherRunning) reach.otherJobRunningNotSkipped++;
            if (latePublish != null) assertTrue(boundary.fired, "the late publish hook did not fire\n" + where());

            // 1. clear: every generation a manifest names loses its stamp.
            Set<String> referencedAtStart = referencedIds();
            int expCleared = 0;
            for (String id : referencedAtStart) {
                Gen g = gens.get(id);
                if (g.old()) reach.oldReferencedKept.add(number + "/" + id);
                if (g.stamped()) {
                    expCleared++;
                    g.stampOrdinal = null;
                    g.stampAgeSeconds = 0;
                }
            }
            // 2. stamp: the lowest remaining chunk of every unreferenced, unstamped generation (bounded, observed).
            Set<String> stampEligible = new TreeSet<>();
            for (Gen g : gens.values()) {
                if (!g.chunks.isEmpty() && !referencedAtStart.contains(g.id) && !g.stamped()) stampEligible.add(g.id);
                if (g.stamped() && g.stampOrdinal != g.chunks.first().intValue())
                    fail("model invariant: the stamp of " + g.id + " is not on its lowest chunk\n" + where());
            }
            int expStamped = Math.min(stampEligible.size(), STAMP_BOUND_PER_BATCH_ROW * batchRows);
            if (expStamped < stampEligible.size()) reach.stampBoundHit++;
            // 3. delete: generations unreferenced and stamped older than the safety age before this run began.
            Set<String> deleteEligibleAtStart = new TreeSet<>();
            for (Gen g : gens.values())
                if (!referencedAtStart.contains(g.id) && g.old() && !g.chunks.isEmpty()) deleteEligibleAtStart.add(g.id);
            for (Gen g : gens.values())
                if (!referencedAtStart.contains(g.id) && g.stamped() && g.stampAgeSeconds == JUST_BELOW) reach.justBelowKept++;
            if (latePublish != null) {
                live.add(latePublish);
                Gen g = gens.get(latePublish.gen());
                g.published = true;
                if (g.stamped()) reach.reappearedAfterStamp.add(number + "/" + g.id);
                if (deleteEligibleAtStart.contains(g.id)) {
                    reach.latePublishOfEligible++;
                    reach.oldReferencedKept.add(number + "/" + g.id);
                }
            }
            boolean loose = latePublish != null && deleteEligibleAtStart.contains(latePublish.gen());
            List<String[]> rows = new ArrayList<>();
            deleteEligibleAtStart.stream().filter(id -> !referenced(id)).sorted(Comparator.reverseOrder())
                    .forEach(id -> gens.get(id).chunks.descendingSet().forEach(o -> rows.add(new String[] {id, o.toString()})));
            long cap = (long) batchRows * maxBatches;
            int remaining = rows.size();
            long expDeleted = 0;
            int expBatches = 0;
            int lastBatch = batchRows;
            while (expBatches < maxBatches && lastBatch == batchRows) {
                lastBatch = Math.min(batchRows, remaining);
                remaining -= lastBatch;
                expDeleted += lastBatch;
                expBatches++;
            }

            // (g) an unchanged rerun deletes only what the cap of the previous run left over.
            if (rerun) {
                reach.reruns++;
                if (previousLeftOver) reach.rerunsAfterCap++;
                else assertEquals(0, rows.size(), "nothing was left over, yet rows are deletable on the rerun\n" + where());
                if (!loose) assertEquals(Math.min(rows.size(), cap), result.deleted(), "rerun deletes the left-over\n" + where());
            }

            // (b)/(c) safety first, then (d): what went is exactly the first result.deleted() rows, highest generation then
            // highest ordinal first.
            Map<String, List<Integer>> db = dbChunks();
            Set<String> deleted = new LinkedHashSet<>();
            for (var e : before.entrySet())
                for (Integer o : e.getValue())
                    if (!db.getOrDefault(e.getKey(), List.of()).contains(o)) deleted.add(e.getKey() + "#" + o);
            for (String id : db.keySet())
                if (!before.containsKey(id)) fail("a generation appeared during the run: " + id + "\n" + where());
            for (String id : referencedIds())
                assertEquals(new ArrayList<>(before.get(id)), db.getOrDefault(id, List.of()),
                        "a generation a manifest names lost a chunk\n" + where());
            for (String gone : deleted) {
                String id = gone.substring(0, gone.indexOf('#'));
                assertTrue(deleteEligibleAtStart.contains(id), "deleted from a generation that was not deletable: " + gone + "\n" + where());
            }
            Set<String> expectedGone = new LinkedHashSet<>();
            for (int i = 0; i < result.deleted() && i < rows.size(); i++) expectedGone.add(rows.get(i)[0] + "#" + rows.get(i)[1]);
            assertEquals(expectedGone, deleted, "deleted rows are not the highest-first prefix of the deletable rows\n" + where());

            // (f) counts.
            assertEquals(expCleared, result.cleared(), "cleared\n" + where());
            assertEquals(expStamped, result.stamped(), "stamped\n" + where());
            if (loose) {
                assertTrue(result.deleted() <= expDeleted, "deleted above the bound after a late publish\n" + where());
                assertTrue(result.batches() >= 1 && result.batches() <= expBatches, "batches after a late publish\n" + where());
            } else {
                assertEquals(expDeleted, result.deleted(), "deleted\n" + where());
                assertEquals(expBatches, result.batches(), "batches\n" + where());
            }
            assertTrue(result.deleted() <= cap, "more than batchRows * maxBatches deleted\n" + where());

            // Apply the delete to the model.
            Set<String> deletedGens = new TreeSet<>();
            for (String gone : deleted) {
                int hash = gone.indexOf('#');
                Gen g = gens.get(gone.substring(0, hash));
                int ordinal = Integer.parseInt(gone.substring(hash + 1));
                g.chunks.remove(ordinal);
                g.lost = true;
                deletedGens.add(g.id);
            }
            for (String id : deletedGens) {
                Gen g = gens.get(id);
                if (g.stampOrdinal != null && !g.chunks.contains(g.stampOrdinal)) {
                    if (!g.chunks.isEmpty()) fail("the stamped lowest chunk of " + g.id + " went before higher ones\n" + where());
                    g.stampOrdinal = null;
                }
            }
            for (String id : deletedGens) if (gens.get(id).stampAgeSeconds == JUST_ABOVE) reach.justAboveDeleted++;

            // (e) stamps: only the lowest remaining chunk of an eligible generation, a fresh stamp, never deleted now.
            Map<String, List<Integer>> stampedNow = dbStamps();
            int newlyStamped = 0;
            for (var e : stampedNow.entrySet()) {
                Gen g = gens.get(e.getKey());
                if (g.stamped()) continue;
                assertTrue(stampEligible.contains(g.id), "stamped a generation that was not eligible: " + g.id + "\n" + where());
                assertEquals(List.of(g.chunks.first()), e.getValue(), "stamp not on the lowest chunk only of " + g.id + "\n" + where());
                g.stampOrdinal = g.chunks.first();
                g.stampAgeSeconds = 0;
                newlyStamped++;
            }
            assertEquals(expStamped, newlyStamped, "generations stamped by this run\n" + where());
            for (String id : stampEligible)
                if (deletedGens.contains(id)) fail("a generation stamped by this run was deleted by it: " + id + "\n" + where());

            if (result.deleted() > 0) reach.deletingRuns++;
            boolean leftOver = !loose && expDeleted == cap && rows.size() > cap;
            if (leftOver) reach.capEndedRuns++;
            previousRun = s;
            previousLeftOver = leftOver || loose;
        }

        // ---------------------------------------------------------- model helpers

        boolean referenced(String id) {
            return live.stream().anyMatch(m -> m.gen().equals(id));
        }

        Set<String> referencedIds() {
            Set<String> ids = new TreeSet<>();
            live.forEach(m -> ids.add(m.gen()));
            return ids;
        }

        void named(Gen gen) {
            gen.published = true;
            if (gen.stamped()) reach.reappearedAfterStamp.add(number + "/" + gen.id);
        }

        /** gen -> ["0", "1", ...] with "*" for a young stamp and "!" for a stamp older than the safety age. */
        Map<String, List<String>> modelView() {
            Map<String, List<String>> view = new TreeMap<>();
            for (Gen g : gens.values()) {
                if (g.chunks.isEmpty()) continue;
                List<String> row = new ArrayList<>();
                for (int o : g.chunks)
                    row.add(o + (g.stampOrdinal != null && g.stampOrdinal == o ? (g.old() ? "!" : "*") : ""));
                view.put(g.id, row);
            }
            return view;
        }
    }

    private static boolean isRunning(String state) {
        return state.equals("CLAIMED") || state.equals("EXECUTING");
    }

    /** Runs {@code hook} just before the n-th transaction (check, clear, stamp, first delete batch, ...). */
    static final class HookedBoundary implements TransactionBoundary {
        private final TransactionBoundary inner;
        private final int before;
        private final Runnable hook;
        private int calls;
        boolean fired;

        HookedBoundary(TransactionBoundary inner, int before, Runnable hook) {
            this.inner = inner;
            this.before = before;
            this.hook = hook;
        }

        @Override
        public <T> T inTransaction(Function<DSLContext, T> work) {
            calls++;
            if (calls == before && hook != null) {
                hook.run();
                fired = true;
            }
            return inner.inTransaction(work);
        }
    }

    // ------------------------------------------------------------------ OBSERVED_: behaviour the text is silent about

    /** The javadoc says "every unstamped generation"; a run stamps at most 4 * batchRows of them, the next run the rest. */
    @Test
    void OBSERVED_stampingIsBoundedPerRunAndTheNextRunStampsTheRest() {
        for (int i = 0; i < 6; i++) {
            insertChunk("gq-b" + i, 0);
            insertChunk("gq-b" + i, 1);
        }
        var first = collector(1, 1, null).runOnce();
        assertEquals(4, first.stamped());
        var second = collector(1, 1, null).runOnce();
        assertEquals(2, second.stamped());
        assertEquals(6, dbStamps().size());
        dbStamps().values().forEach(ordinals -> assertEquals(List.of(0), ordinals));
    }

    /**
     * A manifest published between the stamping pass and the delete keeps its generation and its old stamp until the
     * next run clears it; its rows still take batch slots, so the batch comes back short and ends the run early: a
     * lower, deletable generation waits for the next run (fails toward keeping data).
     */
    @Test
    void OBSERVED_aLatePublishKeepsItsGenerationAndShortensTheBatch() {
        for (int o = 0; o < 3; o++) {
            insertChunk("gq-b", o);
            insertChunk("gq-a", o);
        }
        collector(5_000, 1, null).runOnce();
        sql("update cp_policy_json_chunk set unreferenced_since = now() - interval '25 hours' "
                + "where source_id = 'src-gcq' and unreferenced_since is not null");
        var late = new Manifest("inventory", "k-late", "gq-b");
        var run = collector(3, 4, () -> insertManifest(late, 3)).runOnce();
        assertEquals(0, run.deleted(), "the referenced higher generation filled the first batch");
        assertEquals(1, run.batches());
        assertEquals(List.of(0, 1, 2), dbChunks().get("gq-b"));
        assertEquals(List.of(0, 1, 2), dbChunks().get("gq-a"));
        var next = collector(3, 4, null).runOnce();
        assertEquals(1, next.cleared());
        assertEquals(3, next.deleted());
        assertEquals(List.of(0, 1, 2), dbChunks().get("gq-b"));
        assertFalse(dbChunks().containsKey("gq-a"));
        assertEquals(Map.of(), dbStamps());
    }

    private static PolicyChunkGarbageCollector collector(int batchRows, int maxBatches, Runnable beforeFirstDelete) {
        return new PolicyChunkGarbageCollector(new HookedBoundary(tx, 4, beforeFirstDelete), new Settings(
                PolicyChunkGarbageCollector.MIN_SAFETY_AGE, batchRows, maxBatches, Duration.ZERO, Duration.ofSeconds(30)));
    }

    // ------------------------------------------------------------------ database helpers

    private static void sql(String statement) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect", db -> db.execute(statement));
    }

    private static void sql(String statement, Object... bindings) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect",
                db -> db.execute(statement, bindings));
    }

    private static void insertChunk(String generation, int ordinal) {
        new AuditedTransactionBoundary(tx).inTransaction("synthetic-actor", "policy_collect_chunk", db -> db.execute(
                "insert into cp_policy_json_chunk(generation, source_id, domain_ref, object_type, kind, ordinal, payload, plain_bytes) "
                        + "values ({0},'src-gcq','dom-gcq','hosts','INVENTORY',{1},decode('00','hex'),1)", generation, ordinal));
    }

    private static void insertManifest(Manifest m, int chunkCount) {
        switch (m.table()) {
            case "inventory" -> sql("insert into cp_policy_object_inventory(source_id, domain_ref, object_type, collected_at, "
                    + "snapshot, chunk_generation, chunk_count) values ('src-gcq',{0},'hosts',now(),'{\"objects\":[]}',{1},{2})",
                    m.key(), m.gen(), chunkCount);
            case "domain_run" -> sql("insert into cp_policy_domain_run(job_id, source_id, domain_ref, status, complete, signal, "
                    + "chunk_generation, chunk_count) values ('job-gcq-cp','src-gcq',{0},'COLLECTED',true,'{}',{1},{2})",
                    m.key(), m.gen(), chunkCount);
            case "checkpoint" -> sql("insert into policy_unit_checkpoint(job_id, unit_ref, source_version, snapshot, complete, "
                    + "chunk_generation, chunk_count) values ('job-gcq-cp',{0},'v1','{}',true,{1},{2})",
                    m.key(), m.gen(), chunkCount);
            default -> throw new IllegalArgumentException(m.table());
        }
    }

    private static void updateManifest(Manifest m, int chunkCount) {
        switch (m.table()) {
            case "inventory" -> sql("update cp_policy_object_inventory set chunk_generation = {0}, chunk_count = {1} "
                    + "where source_id = 'src-gcq' and domain_ref = {2}", m.gen(), chunkCount, m.key());
            case "domain_run" -> sql("update cp_policy_domain_run set chunk_generation = {0}, chunk_count = {1} "
                    + "where job_id = 'job-gcq-cp' and domain_ref = {2}", m.gen(), chunkCount, m.key());
            case "checkpoint" -> sql("update policy_unit_checkpoint set chunk_generation = {0}, chunk_count = {1} "
                    + "where job_id = 'job-gcq-cp' and unit_ref = {2}", m.gen(), chunkCount, m.key());
            default -> throw new IllegalArgumentException(m.table());
        }
    }

    private static void deleteManifest(Manifest m) {
        switch (m.table()) {
            case "inventory" -> sql("delete from cp_policy_object_inventory where source_id = 'src-gcq' and domain_ref = {0}", m.key());
            case "domain_run" -> sql("delete from cp_policy_domain_run where job_id = 'job-gcq-cp' and domain_ref = {0}", m.key());
            case "checkpoint" -> sql("delete from policy_unit_checkpoint where job_id = 'job-gcq-cp' and unit_ref = {0}", m.key());
            default -> throw new IllegalArgumentException(m.table());
        }
    }

    /** gen -> ordinals present. */
    private static Map<String, List<Integer>> dbChunks() {
        Map<String, List<Integer>> view = new TreeMap<>();
        tx.inTransaction(db -> db.fetch("select generation, ordinal from cp_policy_json_chunk where source_id = 'src-gcq' "
                + "order by generation, ordinal")).forEach(r -> view.computeIfAbsent(r.get(0, String.class),
                        k -> new ArrayList<>()).add(r.get(1, Integer.class)));
        return view;
    }

    /** gen -> stamped ordinals. */
    private static Map<String, List<Integer>> dbStamps() {
        Map<String, List<Integer>> view = new TreeMap<>();
        tx.inTransaction(db -> db.fetch("select generation, ordinal from cp_policy_json_chunk where source_id = 'src-gcq' "
                + "and unreferenced_since is not null order by generation, ordinal")).forEach(r -> view.computeIfAbsent(
                        r.get(0, String.class), k -> new ArrayList<>()).add(r.get(1, Integer.class)));
        return view;
    }

    /** Same shape as {@link Sequence#modelView()}; "old" is read against the database clock. */
    private static Map<String, List<String>> dbView() {
        Map<String, List<String>> view = new TreeMap<>();
        tx.inTransaction(db -> db.fetch("select generation, ordinal, unreferenced_since is not null, "
                + "coalesce(unreferenced_since < now() - interval '86400 seconds', false) from cp_policy_json_chunk "
                + "where source_id = 'src-gcq' order by generation, ordinal")).forEach(r -> view.computeIfAbsent(
                        r.get(0, String.class), k -> new ArrayList<>()).add(r.get(1, Integer.class)
                        + (r.get(2, Boolean.class) ? (r.get(3, Boolean.class) ? "!" : "*") : "")));
        return view;
    }
}

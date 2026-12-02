package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRunRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.PolicyCoverage;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredFinding;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.StoredSummary;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunService.Submission;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixRunServiceTest.FakeRuns;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.CellInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Principals;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PublishRequest;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.View;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.ZoneInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Reason;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixStaleness.Verdict;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.Callable;
import java.util.concurrent.Delayed;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

/**
 * Seeded sequence oracle for the zone matrix run lifecycle (docs/design/ZONE_MATRIX_CONTRACT.md sections 5.1, 8.1, 8.2
 * and 9; ZM-10 log half, ZM-39 run half). Backlog step zone_matrix_step_4b2.
 *
 * <p>{@link ZoneMatrixRunServiceTest} pins each rule with one hand-written case; {@link
 * ZoneMatrixFindingLifecycleSequenceOracleTest} covers findings across runs. This class covers the run state machine:
 * random sequences of 40 to 120 operations (submit, completion with and without a failure, the publish and
 * completed-collection triggers, a full pool, a restart with startup recovery, a late watchdog firing, a task of a pod
 * that was already replaced) drive {@link ZoneMatrixRunService} over {@link FakeRuns}, and after every step the
 * repository, {@link ZoneMatrixRunService#storedSummary()} and the masked findings view
 * ({@link ZoneMatrixSummaryView#project}) are compared with an independent model of 5.1 / 9 written here.</p>
 *
 * <p>Deterministic and single-threaded: the pool is a model of {@link ZoneMatrixRunService#newPool()} (two workers, a
 * bounded queue, refusal when full) whose tasks run only when the test says so, the watchdog is a fake whose deadline and
 * heap-guard callbacks fire only when the test says so, the clock is advanced by hand and the heap counter is a number.
 * No sleeping, no real timing. Fixed seeds; synthetic names, RFC 5737 blocks; assertion messages carry seeds, steps,
 * synthetic run and policy ids only.</p>
 */
class ZoneMatrixRunLifecycleSequenceOracleTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant T0 = Instant.parse("2026-11-29T08:00:00Z");
    private static final int SEQUENCES_PER_SEED = 200;
    private static final int MIN_OPS = 40;
    private static final int MAX_OPS = 120;
    /** Queue of the pool model. Production holds 64 ({@link #poolAndCeilingsAreTheSectionNineValues}); one keeps a full queue reachable with five policies. */
    private static final int MODEL_QUEUE_CAPACITY = 1;
    private static final long CEILING = ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES;
    private static final List<String> POLICY_POOL =
            List.of("pol-0042-Ab", "pol-0042-ab", "pol-007", "pol-07", "pol-tango-04"); // case / leading-zero twins stay distinct
    private static final String FGT_POLICY = "pol-fgt-01";
    private static final String UNKNOWN_VERSION = "00000000-0000-4000-8000-00000000dead";
    private static final List<String> PLANTED = List.of("ZONE-ALPHA", "ZONE-BRAVO", "192.0.2.", "198.51.100.", "PLANTED-",
            "FW-TANGO-04", "FW-JULIET-06", "DOM-BRAVO-02", "tcp/", "web tier");
    private static final PolicyObject OBJ_ANY = new PolicyObject("obj-any", "ANY", "any", List.of(), List.of("any"), "RESOLVED");
    private static final PolicySnapshot.Cell ANY_CELL = new PolicySnapshot.Cell(List.of("obj-any"), false);

    // ------------------------------------------------------------------ operations, failure modes, snapshot variants

    private enum Op {
        SUBMIT, SUBMIT_REFUSED, COMPLETE_OK, COMPLETE_FAILED, SUBMIT_PUBLISHED, PUBLISH_NEW_VERSION, COLLECT_NEWER,
        COLLECT_UNCHANGED, RESTART, SATURATED_SUBMIT, LATE_WATCHDOG, STALE_POD_TASK, SUMMARY_READ
    }

    private static final Map<Op, Integer> WEIGHTS = new EnumMap<>(Map.ofEntries(
            Map.entry(Op.SUBMIT, 16), Map.entry(Op.SUBMIT_REFUSED, 3), Map.entry(Op.COMPLETE_OK, 13),
            Map.entry(Op.COMPLETE_FAILED, 15), Map.entry(Op.SUBMIT_PUBLISHED, 4), Map.entry(Op.PUBLISH_NEW_VERSION, 3),
            Map.entry(Op.COLLECT_NEWER, 6), Map.entry(Op.COLLECT_UNCHANGED, 4), Map.entry(Op.RESTART, 4),
            Map.entry(Op.SATURATED_SUBMIT, 4), Map.entry(Op.LATE_WATCHDOG, 3), Map.entry(Op.STALE_POD_TASK, 3),
            Map.entry(Op.SUMMARY_READ, 2)));

    /** How one task ends: injected in the catalog read (evaluation, limits) or in the findings write (store). */
    private enum Mode {
        OK, HEAP_AT_CEILING, ENGINE_ERROR, STORE_ERROR, TIME_LIMIT, HEAP_MEASURED, HEAP_WATCHDOG, SNAPSHOT_MISSING;

        String failureReason() {
            return switch (this) {
                case OK, HEAP_AT_CEILING -> null;
                case HEAP_MEASURED, HEAP_WATCHDOG -> "HEAP_LIMIT";
                default -> name();
            };
        }
    }

    private static final List<Mode> FAILURE_MODES = List.of(Mode.ENGINE_ERROR, Mode.ENGINE_ERROR, Mode.STORE_ERROR,
            Mode.STORE_ERROR, Mode.TIME_LIMIT, Mode.TIME_LIMIT, Mode.HEAP_MEASURED, Mode.HEAP_WATCHDOG, Mode.SNAPSHOT_MISSING);

    /** Rule sets of a complete local PAN policy. No rule ever changes kind, so a run's findings are its snapshot's. */
    private enum Variant { A, B, C }

    private enum RestartKind { POD_KILL, ORDERLY_DRAINED, ORDERLY_CUT_OFF }

    private record Snap(Variant variant, Instant collectedAt) {}

    /** Floors and tallies of one seed. */
    private static final class Stats {
        final Map<Op, Integer> ops = new EnumMap<>(Op.class);
        final Map<String, Integer> failedByReason = new TreeMap<>();
        final Map<Mode, Integer> modes = new EnumMap<>(Mode.class);
        int recoveriesWithRunning, saturatedSubmits, alreadyRunning, summaryReads, completeRuns;

        void op(Op op) { ops.merge(op, 1, Integer::sum); }
        void failed(String reason) { failedByReason.merge(reason, 1, Integer::sum); }
    }

    // ------------------------------------------------------------------ deterministic infrastructure

    private static final class ManualClock extends Clock {
        private Instant now;
        ManualClock(Instant start) { this.now = start; }
        void advance(Duration d) { now = now.plus(d); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    /** A watchdog callback that fires only when the test fires it. */
    private static final class FakeFuture implements ScheduledFuture<Object> {
        final Runnable command;
        final long delayNanos;
        final boolean periodic;
        boolean cancelled;

        FakeFuture(Runnable command, long delayNanos, boolean periodic) {
            this.command = command;
            this.delayNanos = delayNanos;
            this.periodic = periodic;
        }

        void fire() { command.run(); }
        @Override public long getDelay(TimeUnit unit) { return unit.convert(delayNanos, TimeUnit.NANOSECONDS); }
        @Override public int compareTo(Delayed o) { return Long.compare(delayNanos, o.getDelay(TimeUnit.NANOSECONDS)); }
        @Override public boolean cancel(boolean mayInterruptIfRunning) { cancelled = true; return true; }
        @Override public boolean isCancelled() { return cancelled; }
        @Override public boolean isDone() { return cancelled; }
        @Override public Object get() { return null; }
        @Override public Object get(long timeout, TimeUnit unit) { return null; }
    }

    /** Records the time-limit deadline and the heap guard of each run; nothing runs by itself. */
    private static final class FakeWatchdog extends AbstractExecutorService implements ScheduledExecutorService {
        final List<FakeFuture> deadlines = new ArrayList<>();
        final List<FakeFuture> heapGuards = new ArrayList<>();
        boolean shut;

        @Override public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
            FakeFuture f = new FakeFuture(command, unit.toNanos(delay), false);
            deadlines.add(f);
            return f;
        }

        @Override public ScheduledFuture<?> scheduleWithFixedDelay(Runnable command, long initialDelay, long delay,
                TimeUnit unit) {
            FakeFuture f = new FakeFuture(command, unit.toNanos(delay), true);
            heapGuards.add(f);
            return f;
        }

        @Override public <V> ScheduledFuture<V> schedule(Callable<V> callable, long delay, TimeUnit unit) {
            throw new UnsupportedOperationException();
        }

        @Override public ScheduledFuture<?> scheduleAtFixedRate(Runnable command, long initialDelay, long period,
                TimeUnit unit) {
            throw new UnsupportedOperationException();
        }

        @Override public void execute(Runnable command) { throw new UnsupportedOperationException(); }
        @Override public void shutdown() { shut = true; }
        @Override public List<Runnable> shutdownNow() { shut = true; return List.of(); }
        @Override public boolean isShutdown() { return shut; }
        @Override public boolean isTerminated() { return shut; }
        @Override public boolean awaitTermination(long timeout, TimeUnit unit) { return true; }
    }

    /** One task handed to a pool, with the run it executes (the row started just before {@code execute}). */
    private record Handle(Runnable task, String runId, String policy, Pool owner) {}

    /**
     * Model of {@link ZoneMatrixRunService#newPool()}: {@value ZoneMatrixRunService#THREADS} workers, a bounded queue,
     * refusal when both are full ({@code AbortPolicy}), refusal after shutdown. A worker's task runs when the test runs
     * it; the next queued task then takes the free worker.
     */
    private final class Pool extends ZoneMatrixRunServiceTest.DirectExecutor {
        final Sequence seq;
        final FakeWatchdog watchdog;
        final List<Handle> executing = new ArrayList<>();
        final ArrayDeque<Handle> queue = new ArrayDeque<>();
        int forcedRejections;
        boolean shut;
        boolean drainOnAwait;

        Pool(Sequence seq, FakeWatchdog watchdog) {
            this.seq = seq;
            this.watchdog = watchdog;
        }

        @Override public void execute(Runnable command) {
            if (shut) throw new RejectedExecutionException("shut down");
            if (forcedRejections > 0) {
                forcedRejections--;
                throw new RejectedExecutionException("queue full");
            }
            String runId = null;
            for (String id : seq.runs.rows.keySet()) runId = id;
            Handle h = new Handle(command, runId, seq.runs.rows.get(runId).policy, this);
            if (executing.size() < ZoneMatrixRunService.THREADS) executing.add(h);
            else if (queue.size() < MODEL_QUEUE_CAPACITY) queue.add(h);
            else throw new RejectedExecutionException("queue full");
        }

        void finished(Handle h) {
            assertTrue(executing.remove(h), seq.where() + " a finished task held a worker");
            Handle next = queue.poll();
            if (next != null) executing.add(next);
        }

        List<Handle> all() {
            List<Handle> out = new ArrayList<>(executing);
            out.addAll(queue);
            return out;
        }

        @Override public void shutdown() {
            shut = true;
            super.shutdown();
        }

        @Override public List<Runnable> shutdownNow() {
            shut = true;
            super.shutdownNow();
            List<Runnable> left = new ArrayList<>();
            for (Handle h : all()) left.add(h.task());
            executing.clear();
            queue.clear();
            return left;
        }

        @Override public boolean awaitTermination(long timeout, TimeUnit unit) {
            if (drainOnAwait) {
                while (!executing.isEmpty()) seq.runTask(executing.get(0), Mode.OK, false);
            }
            return executing.isEmpty() && queue.isEmpty();
        }
    }

    /** Admission prediction for a series of submits against the current pool state. */
    private static final class Shadow {
        int executing, queued, forced;
        boolean shut;

        Shadow(Pool p) {
            executing = p.executing.size();
            queued = p.queue.size();
            forced = p.forcedRejections;
            shut = p.shut;
        }

        boolean admit() {
            if (shut) return false;
            if (forced > 0) {
                forced--;
                return false;
            }
            if (executing < ZoneMatrixRunService.THREADS) {
                executing++;
                return true;
            }
            if (queued < MODEL_QUEUE_CAPACITY) {
                queued++;
                return true;
            }
            return false;
        }
    }

    // ------------------------------------------------------------------ the model

    /** Facts of a finished run that must never change afterwards (resolution columns of its findings excepted, 5.9). */
    private record Frozen(String state, String failureReason, String versionId, int versionNumber, Instant startedAt,
            Instant finishedAt, Instant snapshotCollectedAt, ZoneMatrixRunRepository.Counts counts, List<String> findings) {}

    private static final class ModelRun {
        final String runId, policy, versionId;
        final int created;
        final Instant submitSnapshotAt;
        String state = ZoneMatrixRunRepository.STATE_RUNNING;
        String failureReason;
        Instant snapshotAt;
        List<String> expectedFindings = List.of();
        Frozen frozen;

        ModelRun(String runId, String policy, String versionId, int created, Instant submitSnapshotAt) {
            this.runId = runId;
            this.policy = policy;
            this.versionId = versionId;
            this.created = created;
            this.submitSnapshotAt = submitSnapshotAt;
            this.snapshotAt = submitSnapshotAt;
        }

        boolean running() { return ZoneMatrixRunRepository.STATE_RUNNING.equals(state); }
        boolean complete() { return ZoneMatrixRunRepository.STATE_COMPLETE.equals(state); }
    }

    // ------------------------------------------------------------------ one sequence

    private final class Sequence {
        final long seed;
        final int number;
        final Random rnd;
        final Stats stats;
        final ManualClock clock = new ManualClock(T0);
        final ZoneMatrixServiceTest.Memory versions = new ZoneMatrixServiceTest.Memory();
        final ZoneMatrixService matrix;
        final FakeRuns runs = new FakeRuns();
        final List<String> policies;
        final Map<String, Snap> snapshots = new LinkedHashMap<>();
        final List<String> published = new ArrayList<>();
        final Map<String, ModelRun> model = new LinkedHashMap<>();
        final Set<String> seenRunIds = new HashSet<>();
        final List<Handle> stalePodTasks = new ArrayList<>();
        final List<FakeFuture> finishedFutures = new ArrayList<>();
        final long[] allocated = {64L * 1024L * 1024L};
        final String alphaId, bravoId, pair;
        String activeVersionId;
        boolean critical;
        Pool pool;
        ZoneMatrixRunService service;
        Handle current;
        Mode currentMode;
        int step;
        int created;

        final PolicyCatalog catalog = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() {
                List<Map<String, Object>> out = new ArrayList<>();
                for (String p : policies) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", p);
                    m.put("name", "PLANTED-POLICY-" + p);
                    m.put("vendor", "PAN");
                    m.put("sourceId", "src-" + p);
                    m.put("sourceName", "FW-TANGO-04");
                    m.put("containerId", "dom-1");
                    m.put("containerName", "DOM-BRAVO-02");
                    m.put("collectedAt", snapshots.get(p).collectedAt().toString());
                    m.put("ruleCount", 4);
                    out.add(m);
                }
                Map<String, Object> fgt = new LinkedHashMap<>();
                fgt.put("id", FGT_POLICY);
                fgt.put("name", "PLANTED-FGT-POLICY");
                fgt.put("vendor", "X");
                fgt.put("sourceId", "src-fgt");
                fgt.put("sourceName", "FW-JULIET-06");
                fgt.put("collectedAt", T0.toString());
                out.add(fgt);
                return out;
            }

            @Override public Optional<PolicySnapshot> find(String policyId) {
                Handle h = current;
                assertNotNull(h, where() + " a snapshot was read outside a pool task");
                assertEquals(h.policy(), policyId, where() + " a task read another policy's snapshot");
                switch (currentMode) {
                    case ENGINE_ERROR -> throw new IllegalStateException("PLANTED-ERROR-" + "192.0.2.99");
                    case SNAPSHOT_MISSING -> { return Optional.empty(); }
                    case TIME_LIMIT -> lastOf(h.owner().watchdog.deadlines).fire();
                    case HEAP_MEASURED -> allocated[0] += CEILING + 1L;
                    case HEAP_WATCHDOG -> {
                        allocated[0] += CEILING + 1L;
                        lastOf(h.owner().watchdog.heapGuards).fire();
                    }
                    case HEAP_AT_CEILING -> allocated[0] += CEILING;
                    default -> { }
                }
                return Optional.of(snapshotOf(policyId, snapshots.get(policyId)));
            }
        };

        Sequence(long seed, int number, Stats stats, int policyCount) {
            this.seed = seed;
            this.number = number;
            this.stats = stats;
            this.rnd = new Random(seed * 1_000_003L + number);
            List<String> pool = new ArrayList<>(POLICY_POOL);
            java.util.Collections.shuffle(pool, rnd);
            this.policies = List.copyOf(pool.subList(0, policyCount));
            for (String p : policies) {
                snapshots.put(p, new Snap(Variant.values()[rnd.nextInt(3)], T0.minus(Duration.ofHours(1))));
            }
            matrix = new ZoneMatrixService(versions, new Principals() {
                @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
                @Override public boolean isRoot(String actor) { return false; }
            }, MAPPER, clock);
            alphaId = (String) matrix.createZone("security-1", null,
                    new ZoneInput("ZONE-ALPHA", "", "USER", List.of("192.0.2.0/25"))).get("zone_id");
            long rev = versions.draft().orElseThrow().revision();
            bravoId = (String) matrix.createZone("security-1", rev,
                    new ZoneInput("ZONE-BRAVO", "", "APPLICATION", List.of("198.51.100.0/24"))).get("zone_id");
            pair = alphaId + "->" + bravoId;
            publishNext(null);
            startService();
        }

        String where() { return "seed " + seed + " sequence " + number + " step " + step; }

        <T> T any(List<T> items) {
            assertFalse(items.isEmpty(), where());
            return items.get(rnd.nextInt(items.size()));
        }

        // ---------------------------------------------------------- fixture

        void publishNext(String rationale) {
            Long rev = versions.draft().map(v -> v.revision()).orElse(null);
            matrix.setCell("security-1", rev, new CellInput(alphaId, bravoId, "ALLOW_LISTED", List.of("tcp/443"),
                    critical ? "CRITICAL" : "HIGH", "web tier", ""));
            critical = !critical;
            var draft = versions.draft().orElseThrow();
            String id = (String) matrix.publish("compliance-1", false,
                    new PublishRequest(draft.revision(), draft.contentSha256(), rationale)).get("version_id");
            published.add(id);
            activeVersionId = id;
        }

        void startService() {
            FakeWatchdog watchdog = new FakeWatchdog();
            pool = new Pool(this, watchdog);
            service = new ZoneMatrixRunService(runs, versions, catalog, MAPPER, clock,
                    ZoneMatrixRunService.DEFAULT_TIME_LIMIT, ZoneMatrixStaleness.INTERIM_PO_2026_11_23, CEILING,
                    ZoneMatrixRunService.DEFAULT_HEAP_SAMPLE_INTERVAL, threadId -> allocated[0], pool, watchdog);
        }

        PolicySnapshot snapshotOf(String policyId, Snap snap) {
            Map<String, PolicyObject> objects = new LinkedHashMap<>();
            objects.put("obj-any", OBJ_ANY);
            objects.put("src", addr("src", "PLANTED-SRC-HOST", "192.0.2.16/28"));
            objects.put("dst", addr("dst", "PLANTED-DST-HOST", "198.51.100.77/32"));
            objects.put("https", svc("https", "tcp", "443"));
            objects.put("ssh", svc("ssh", "tcp", "22"));
            objects.put("rdp", svc("rdp", "tcp", "3389"));
            List<Rule> rules = new ArrayList<>();
            rules.add(rule("r1", 2, true, "src", "https"));
            switch (snap.variant()) {
                case A -> {
                    rules.add(rule("r2", 3, true, "src", "ssh"));
                    rules.add(rule("r3", 4, true, "missing-object", "https"));
                    rules.add(rule("r4", 5, false, "src", "ssh"));
                }
                case B -> {
                    rules.add(rule("r2", 3, true, "src", "ssh"));
                    rules.add(rule("r5", 6, true, "src", "rdp"));
                }
                case C -> { }
            }
            Rule intraDeny = new Rule("def-intra", "uid-def-intra", 1, "PLANTED-RULE-DEFAULT", true, ANY_CELL, ANY_CELL,
                    ANY_CELL, ANY_CELL, "deny", "Log", "", Map.of("rule-type", List.of("intrazone")));
            return new PolicySnapshot(
                    new Metadata(policyId, "src-" + policyId, "FW-TANGO-04", "PAN", "dom-1", "DOM-BRAVO-02",
                            "PLANTED-POLICY-" + policyId, snap.collectedAt().toString(), "art-1",
                            List.of(new Target("gw-1", "FW-TANGO-04", "vsys1", "IN_SYNC"))),
                    List.of(new Section("sec-local", "Local rules", "Local rules", null, rules),
                            new Section("sec-default", "Local default rules", "Local default rules", null,
                                    List.of(intraDeny))),
                    objects);
        }

        /** What a COMPLETE run of this snapshot stores (5.4: COMPLIANT and NOT_APPLICABLE are counted, not stored). */
        List<String> expectedFindings(Variant v) {
            List<String> out = switch (v) {
                case A -> List.of(key("uid-r2", "VIOLATION", List.of(pair)), key("uid-r3", "NOT_EVALUABLE", List.of()));
                case B -> List.of(key("uid-r2", "VIOLATION", List.of(pair)), key("uid-r5", "VIOLATION", List.of(pair)));
                case C -> List.of();
            };
            return sorted(out);
        }

        // ---------------------------------------------------------- model queries

        ModelRun runningOf(String policy) {
            ModelRun found = null;
            for (ModelRun m : model.values()) {
                if (m.policy.equals(policy) && m.running()) {
                    assertNull(found, where() + " two RUNNING runs of " + policy);
                    found = m;
                }
            }
            return found;
        }

        ModelRun latest(String policy, boolean completeOnly, String versionId, boolean finishedOnly) {
            ModelRun best = null;
            for (ModelRun m : model.values()) {
                if (!m.policy.equals(policy)) continue;
                if (completeOnly && !m.complete()) continue;
                if (finishedOnly && m.running()) continue;
                if (versionId != null && !versionId.equals(m.versionId)) continue;
                if (best == null || m.created > best.created) best = m;
            }
            return best;
        }

        // ---------------------------------------------------------- submissions

        /** One predicted submission of {@code policy} against {@code versionId}, admitted or refused by {@code shadow}. */
        Submission expectSubmission(String policy, String versionId, Shadow shadow, Submission actual) {
            ModelRun running = runningOf(policy);
            if (running != null) {
                assertTrue(actual.alreadyRunning(), where() + " a second submit for " + policy + " started a run");
                assertEquals(running.runId, actual.runId(), where() + " a second submit returned another run id");
                assertEquals(ZoneMatrixRunRepository.STATE_RUNNING, actual.state(), where());
                stats.alreadyRunning++;
                return actual;
            }
            assertFalse(actual.alreadyRunning(), where() + " " + policy + " had no RUNNING run");
            assertTrue(seenRunIds.add(actual.runId()), where() + " run id reused: " + actual.runId());
            ModelRun m = new ModelRun(actual.runId(), policy, versionId, created++, snapshots.get(policy).collectedAt());
            model.put(m.runId, m);
            if (shadow.admit()) {
                assertEquals(ZoneMatrixRunRepository.STATE_RUNNING, actual.state(), where() + " admitted run " + m.runId);
            } else {
                assertEquals(ZoneMatrixRunRepository.STATE_FAILED, actual.state(), where() + " saturated run " + m.runId);
                fail(m, "POOL_SATURATED", m.submitSnapshotAt);
                stats.saturatedSubmits++;
            }
            return actual;
        }

        void fail(ModelRun m, String reason, Instant snapshotAt) {
            m.state = ZoneMatrixRunRepository.STATE_FAILED;
            m.failureReason = reason;
            m.snapshotAt = snapshotAt;
            stats.failed(reason);
        }

        void submit(String policy, String versionArg, boolean padded) {
            String version = versionArg == null ? activeVersionId : versionArg;
            Shadow shadow = new Shadow(pool);
            Submission s = service.submit(padded ? "  " + policy + " " : policy, versionArg);
            expectSubmission(policy, version, shadow, s);
        }

        void submitPublished(String versionArg) {
            Shadow shadow = new Shadow(pool);
            List<Submission> actual = service.submitPublishedVersion(versionArg);
            if (!published.contains(versionArg)) {
                assertEquals(List.of(), actual, where() + " an unknown version started runs");
                return;
            }
            assertEquals(policies.size(), actual.size(), where() + " one submission per evaluable policy, none for FGT");
            for (int i = 0; i < policies.size(); i++) {
                assertEquals(policies.get(i), runs.rows.get(actual.get(i).runId()).policy, where() + " submission order");
                expectSubmission(policies.get(i), versionArg, shadow, actual.get(i));
            }
        }

        void collect() {
            Shadow shadow = new Shadow(pool);
            List<String> expectedPolicies = new ArrayList<>();
            for (String p : policies) {
                if (runningOf(p) != null) continue;
                ModelRun finished = latest(p, false, activeVersionId, true);
                if (finished != null && snapshots.get(p).collectedAt().equals(finished.snapshotAt)
                        && !retryExpected(p, finished)) {
                    continue;
                }
                expectedPolicies.add(p);
            }
            List<Submission> actual = service.submitCompletedCollections();
            assertEquals(expectedPolicies.size(), actual.size(), where() + " collection trigger submissions");
            for (int i = 0; i < actual.size(); i++) {
                assertEquals(expectedPolicies.get(i), runs.rows.get(actual.get(i).runId()).policy, where());
                expectSubmission(expectedPolicies.get(i), activeVersionId, shadow, actual.get(i));
            }
        }

        /** Section 5.1: one automatic retry of a saturated or interrupted run per (policy, version, snapshot). */
        boolean retryExpected(String policy, ModelRun finished) {
            if (!"POOL_SATURATED".equals(finished.failureReason) && !"INTERRUPTED_AT_STARTUP".equals(finished.failureReason)) {
                return false;
            }
            int sameSnapshot = 0;
            for (ModelRun m : model.values()) {
                if (m.policy.equals(policy) && !m.running() && m.versionId.equals(finished.versionId)
                        && finished.snapshotAt.equals(m.snapshotAt)) {
                    sameSnapshot++;
                }
            }
            return sameSnapshot < 2;
        }

        // ---------------------------------------------------------- task execution

        void runTask(Handle h, Mode mode, boolean stalePod) {
            ModelRun m = model.get(h.runId());
            assertNotNull(m, where() + " a task for an unknown run");
            assertEquals(!stalePod, m.running(), where() + " task state of " + m.runId);
            Snap atExecution = snapshots.get(h.policy());
            FakeWatchdog wd = h.owner().watchdog;
            int deadlinesBefore = wd.deadlines.size();
            int guardsBefore = wd.heapGuards.size();
            current = h;
            currentMode = mode;
            runs.failNextComplete = mode == Mode.STORE_ERROR;
            try {
                h.task().run();
            } finally {
                current = null;
                currentMode = null;
                runs.failNextComplete = false;
            }
            assertFalse(Thread.interrupted(), where() + " a task left its pool thread interrupted");
            stats.modes.merge(mode, 1, Integer::sum);

            // Section 9: one 30 s deadline and one heap guard per execution, both cancelled when the task ends.
            assertEquals(deadlinesBefore + 1, wd.deadlines.size(), where() + " deadline per run");
            FakeFuture deadline = lastOf(wd.deadlines);
            assertEquals(ZoneMatrixRunService.DEFAULT_TIME_LIMIT.toNanos(), deadline.delayNanos, where());
            assertTrue(deadline.cancelled, where() + " the deadline outlived its task");
            assertEquals(guardsBefore + 1, wd.heapGuards.size(), where() + " heap guard per run");
            assertTrue(lastOf(wd.heapGuards).cancelled, where() + " the heap guard outlived its task");
            finishedFutures.add(deadline);
            finishedFutures.add(lastOf(wd.heapGuards));

            if (stalePod) {
                stalePodTasks.remove(h);
                return; // a task of a replaced pod changes nothing: its run is already FAILED
            }
            h.owner().finished(h);
            switch (mode) {
                case OK, HEAP_AT_CEILING -> {
                    m.state = ZoneMatrixRunRepository.STATE_COMPLETE;
                    m.snapshotAt = atExecution.collectedAt();
                    m.expectedFindings = expectedFindings(atExecution.variant());
                    stats.completeRuns++;
                }
                case STORE_ERROR -> fail(m, "STORE_ERROR", atExecution.collectedAt());
                default -> fail(m, mode.failureReason(), m.submitSnapshotAt);
            }
        }

        void restart(RestartKind kind) {
            Pool old = pool;
            ZoneMatrixRunService oldService = service;
            switch (kind) {
                case ORDERLY_DRAINED -> {
                    old.drainOnAwait = true;
                    oldService.close();
                    assertTrue(old.all().isEmpty(), where());
                }
                case ORDERLY_CUT_OFF -> {
                    oldService.close();
                    assertTrue(old.all().isEmpty(), where());
                }
                case POD_KILL -> {
                    if (rnd.nextInt(4) != 0) stalePodTasks.addAll(old.all()); // the old pod lives on for a moment
                }
            }
            startService();
            List<ModelRun> running = model.values().stream().filter(ModelRun::running).toList();
            if (!running.isEmpty()) stats.recoveriesWithRunning++;
            assertEquals(running.size(), service.recoverInterrupted(), where() + " recovery count");
            for (ModelRun m : running) fail(m, "INTERRUPTED_AT_STARTUP", m.snapshotAt);
            assertEquals(0, service.recoverInterrupted(), where() + " a second recovery finds nothing");
        }

        // ---------------------------------------------------------- one random step

        Op pick() {
            int total = WEIGHTS.values().stream().mapToInt(Integer::intValue).sum();
            while (true) {
                int r = rnd.nextInt(total);
                for (var e : WEIGHTS.entrySet()) {
                    r -= e.getValue();
                    if (r < 0) {
                        if (applicable(e.getKey())) return e.getKey();
                        break;
                    }
                }
            }
        }

        boolean applicable(Op op) {
            return switch (op) {
                case COMPLETE_OK, COMPLETE_FAILED -> !pool.executing.isEmpty();
                case SATURATED_SUBMIT -> policies.stream().anyMatch(p -> runningOf(p) == null);
                case LATE_WATCHDOG -> !finishedFutures.isEmpty();
                case STALE_POD_TASK -> !stalePodTasks.isEmpty();
                default -> true;
            };
        }

        void randomStep() {
            Op op = pick();
            stats.op(op);
            switch (op) {
                case SUBMIT -> {
                    double r = rnd.nextDouble();
                    String version = r < 0.6 ? null : r < 0.8 ? activeVersionId : published.get(rnd.nextInt(published.size()));
                    submit(any(policies), version, rnd.nextInt(6) == 0);
                }
                case SUBMIT_REFUSED -> {
                    int before = runs.rows.size();
                    Refused refused;
                    String code;
                    if (rnd.nextBoolean()) {
                        refused = assertThrows(Refused.class, () -> service.submit(" ", null), where());
                        code = "INVALID_POLICY";
                    } else {
                        refused = assertThrows(Refused.class, () -> service.submit(any(policies), UNKNOWN_VERSION), where());
                        code = "NOT_FOUND";
                    }
                    assertEquals(code, refused.code, where());
                    assertEquals(before, runs.rows.size(), where() + " a refused submit created a run");
                }
                case COMPLETE_OK -> runTask(any(pool.executing), rnd.nextInt(8) == 0 ? Mode.HEAP_AT_CEILING : Mode.OK, false);
                case COMPLETE_FAILED -> runTask(any(pool.executing), any(FAILURE_MODES), false);
                case SUBMIT_PUBLISHED -> {
                    int r = rnd.nextInt(10);
                    submitPublished(r < 7 ? activeVersionId : r < 9 ? any(published) : UNKNOWN_VERSION);
                }
                case PUBLISH_NEW_VERSION -> {
                    publishNext("severity review");
                    submitPublished(activeVersionId);
                }
                case COLLECT_NEWER -> {
                    List<String> changed = new ArrayList<>(policies);
                    java.util.Collections.shuffle(changed, rnd);
                    for (String p : changed.subList(0, 1 + rnd.nextInt(changed.size()))) {
                        Variant v = rnd.nextInt(3) == 0 ? Variant.values()[rnd.nextInt(3)] : snapshots.get(p).variant();
                        snapshots.put(p, new Snap(v, clock.instant().minusSeconds(rnd.nextInt(5))));
                    }
                    collect();
                }
                case COLLECT_UNCHANGED -> collect();
                case RESTART -> restart(RestartKind.values()[rnd.nextInt(RestartKind.values().length)]);
                case SATURATED_SUBMIT -> {
                    List<String> idle = policies.stream().filter(p -> runningOf(p) == null).toList();
                    if (rnd.nextInt(3) == 0) {
                        pool.forcedRejections = 1 + rnd.nextInt(2);
                        submitPublished(activeVersionId);
                    } else {
                        pool.forcedRejections = 1;
                        String p = any(idle);
                        submit(p, null, false);
                        ModelRun m = latest(p, false, null, false);
                        assertEquals("POOL_SATURATED", m.failureReason, where() + " " + m.runId);
                    }
                    pool.forcedRejections = 0;
                }
                case LATE_WATCHDOG -> {
                    FakeFuture f = any(finishedFutures);
                    assertTrue(f.cancelled, where());
                    f.fire(); // a watchdog sample that raced its task's end: nothing may change
                    assertFalse(Thread.interrupted(), where() + " a late watchdog interrupted a thread");
                }
                case STALE_POD_TASK -> {
                    Mode mode = rnd.nextBoolean() ? Mode.OK : any(FAILURE_MODES);
                    runTask(any(stalePodTasks), mode, true);
                }
                case SUMMARY_READ -> { } // the read after every step is the operation
            }
        }

        // ---------------------------------------------------------- invariants after every step

        void verify() {
            // The run id space: the repository holds exactly the model's runs, each once.
            assertEquals(model.keySet(), runs.rows.keySet(), where() + " run ids");
            Map<String, List<FakeRuns.StoredRow>> storedByRun = new HashMap<>();
            for (FakeRuns.StoredRow sr : runs.storedRows) storedByRun.computeIfAbsent(sr.runId, k -> new ArrayList<>()).add(sr);
            Map<String, Integer> runningPerPolicy = new HashMap<>();

            for (ModelRun m : model.values()) {
                FakeRuns.Row r = runs.rows.get(m.runId);
                ZoneMatrixRunRepository.Run run = r.toRun();
                String id = where() + " run " + m.runId + " of " + m.policy;
                assertEquals(m.policy, r.policy, id);
                assertEquals(m.versionId, r.versionId, id);
                assertEquals(m.state, r.state, id + " state");
                assertEquals(m.failureReason, r.failureReason, id + " failure reason");
                assertEquals(m.snapshotAt, run.snapshotCollectedAt(), id + " snapshot collected_at");
                List<FakeRuns.StoredRow> stored = storedByRun.getOrDefault(m.runId, List.of());
                if (m.complete()) {
                    assertEquals(m.expectedFindings, keys(stored.stream().map(sr -> sr.finding).toList()), id + " findings");
                    assertEquals(m.expectedFindings, keys(runs.findingsOf(m.runId)), id + " findings view");
                    assertEquals(m.expectedFindings.size(), r.counts.findings(), id + " counted findings");
                    assertEquals("COMPLETE", r.coverage.coverage(), id + " the model needs complete coverage");
                } else {
                    assertTrue(stored.isEmpty(), id + " a " + m.state + " run holds finding rows");
                    assertTrue(runs.findingsOf(m.runId).isEmpty(), id + " a " + m.state + " run shows findings");
                    assertTrue(runs.identifiedFindingsOf(m.runId).isEmpty(), id);
                    assertNull(r.counts, id + " a " + m.state + " run carries counts");
                }
                if (m.running()) {
                    assertNull(r.finishedAt, id);
                    runningPerPolicy.merge(m.policy, 1, Integer::sum);
                } else {
                    assertNotNull(r.finishedAt, id);
                    Frozen now = new Frozen(r.state, r.failureReason, r.versionId, r.versionNumber, r.startedAt,
                            r.finishedAt, run.snapshotCollectedAt(), r.counts,
                            frozenFindings(stored.stream().map(sr -> sr.finding).toList()));
                    if (m.frozen == null) m.frozen = now;
                    else assertEquals(m.frozen, now, id + " a finished run changed");
                }
            }
            runningPerPolicy.forEach((p, n) -> assertEquals(1, n, where() + " RUNNING runs of " + p));

            // Section 9: every RUNNING run is held by the live pool (a worker or the queue), nothing else is.
            Set<String> held = new HashSet<>();
            for (Handle h : pool.all()) assertTrue(held.add(h.runId()), where() + " a run queued twice");
            Set<String> runningIds = new HashSet<>();
            model.values().stream().filter(ModelRun::running).forEach(m -> runningIds.add(m.runId));
            assertEquals(runningIds, held, where() + " RUNNING runs and pool tasks");
            assertTrue(pool.executing.size() <= ZoneMatrixRunService.THREADS, where() + " more than two in flight");
            assertTrue(pool.queue.size() <= MODEL_QUEUE_CAPACITY, where());
            if (!pool.queue.isEmpty()) {
                assertEquals(ZoneMatrixRunService.THREADS, pool.executing.size(), where() + " a run queued beside a free worker");
            }

            verifySummary();
        }

        void verifySummary() {
            StoredSummary s = service.storedSummary();
            stats.summaryReads++;
            assertEquals(activeVersionId, s.activeVersion().versionId(), where());
            assertEquals(policies.stream().sorted().toList(), s.policies().stream().map(PolicyCoverage::policyId).toList(),
                    where() + " covered policies");
            assertEquals(1, s.notEvaluated().size(), where());
            assertEquals(FGT_POLICY, s.notEvaluated().get(0).id(), where());
            assertEquals(ZoneMatrixEvaluator.POLICY_NOT_COLLECTED_REASON, s.notEvaluated().get(0).reason(), where());

            boolean anyStale = false;
            Map<String, List<String>> expectedByPolicy = new TreeMap<>();
            List<String> expectedView = new ArrayList<>();
            for (PolicyCoverage pc : s.policies()) {
                String id = where() + " policy " + pc.policyId();
                ModelRun complete = latest(pc.policyId(), true, null, false);
                ModelRun last = latest(pc.policyId(), false, null, false);
                assertEquals(complete == null ? null : complete.runId,
                        pc.latestCompleteRun() == null ? null : pc.latestCompleteRun().runId(), id + " latest COMPLETE run");
                if (pc.latestCompleteRun() != null) {
                    assertEquals(ZoneMatrixRunRepository.STATE_COMPLETE, pc.latestCompleteRun().state(), id);
                }
                assertEquals(last == null ? null : last.runId, pc.latestRun() == null ? null : pc.latestRun().runId(),
                        id + " latest run");
                if (last != null) assertEquals(last.state, pc.latestRun().state(), id);
                if (complete == null) {
                    assertEquals("INCOMPLETE", pc.coverage(), id + " no COMPLETE run is never complete coverage");
                    assertEquals(Verdict.STALE, pc.staleness().verdict(), id);
                    assertTrue(pc.staleness().reasons().contains(Reason.VERSION_NOT_ACTIVE), id);
                } else {
                    assertEquals("COMPLETE", pc.coverage(), id);
                    expectedByPolicy.put(pc.policyId(), complete.expectedFindings);
                    for (String k : complete.expectedFindings) expectedView.add(complete.runId + "|" + pc.policyId() + "|" + k);
                }
                if (last != null && ZoneMatrixRunRepository.STATE_FAILED.equals(last.state)) {
                    assertTrue(pc.staleness().reasons().contains(Reason.LAST_RUN_FAILED), id + " a failed latest run");
                }
                if (pc.staleness().verdict() == Verdict.STALE) anyStale = true;
            }

            // Stored findings come from each policy's latest COMPLETE run only, all of them, never a RUNNING or FAILED run.
            Map<String, List<ZoneMatrixRunRepository.Finding>> actualByPolicy = new TreeMap<>();
            for (StoredFinding f : s.findings()) {
                String policy = f.finding().policySourceId();
                ModelRun complete = latest(policy, true, null, false);
                assertNotNull(complete, where() + " a finding of " + policy + " without a COMPLETE run");
                assertEquals(complete.runId, f.runId(), where() + " a finding not from the latest COMPLETE run of " + policy);
                assertEquals(complete.versionId, f.versionId(), where());
                actualByPolicy.computeIfAbsent(policy, k -> new ArrayList<>()).add(f.finding());
            }
            Map<String, List<String>> actualKeys = new TreeMap<>();
            actualByPolicy.forEach((p, list) -> actualKeys.put(p, keys(list)));
            Map<String, List<String>> expectedNonEmpty = new TreeMap<>();
            expectedByPolicy.forEach((p, list) -> { if (!list.isEmpty()) expectedNonEmpty.put(p, list); });
            assertEquals(expectedNonEmpty, actualKeys, where() + " stored findings");
            if (anyStale) assertFalse(s.headline().exact(), where() + " an exact headline over a stale policy");

            // The masked findings view (route /api/v2/zone-matrix/summary as the aiview persona) agrees.
            Map<String, Object> view = ZoneMatrixSummaryView.project(s, matrix.summaryLabels(View.MASKED, false),
                    new ZoneMatrixSummaryView.Query(null, null, ZoneMatrixSummaryView.MAX_LIMIT));
            assertEquals(true, view.get("masked"), where());
            assertEquals(false, view.get("witnesses_included"), where());
            List<String> viewKeys = new ArrayList<>();
            for (Object o : (List<?>) view.get("findings")) {
                Map<?, ?> f = (Map<?, ?>) o;
                viewKeys.add(f.get("run_id") + "|" + f.get("policy_source_id") + "|" + f.get("rule_uid") + "|" + f.get("outcome"));
            }
            List<String> expectedViewShort = expectedView.stream().map(k -> k.substring(0, k.lastIndexOf('|'))).sorted().toList();
            assertEquals(expectedViewShort, viewKeys.stream().sorted().toList(), where() + " findings view");
            for (Object o : (List<?>) view.get("policies")) {
                Map<?, ?> p = (Map<?, ?>) o;
                ModelRun complete = latest((String) p.get("policy_id"), true, null, false);
                Map<?, ?> lc = (Map<?, ?>) p.get("latest_complete_run");
                assertEquals(complete != null, p.get("has_complete_run"), where());
                assertEquals(complete == null ? null : complete.runId, lc == null ? null : lc.get("run_id"), where());
            }
        }
    }

    // ------------------------------------------------------------------ the oracle

    @Test
    void runLifecycleOracle_seed20261129() {
        oracle(20261129L);
    }

    @Test
    void runLifecycleOracle_seed4242() {
        oracle(4242L);
    }

    private void oracle(long seed) {
        Stats stats = new Stats();
        Logger logger = (Logger) LoggerFactory.getLogger(ZoneMatrixRunService.class);
        Level level = logger.getLevel();
        boolean additive = logger.isAdditive();
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.INFO);
        logger.setAdditive(false);
        try {
            Random outer = new Random(seed);
            for (int n = 0; n < SEQUENCES_PER_SEED; n++) {
                appender.list.clear();
                Sequence seq = new Sequence(seed, n, stats, 1 + outer.nextInt(POLICY_POOL.size()));
                int ops = MIN_OPS + outer.nextInt(MAX_OPS - MIN_OPS + 1);
                seq.verify();
                for (seq.step = 1; seq.step <= ops; seq.step++) {
                    seq.clock.advance(Duration.ofSeconds(5 + seq.rnd.nextInt(86)));
                    seq.randomStep();
                    seq.verify();
                }
                verifyLogs(seq, appender.list);
            }
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(level);
            logger.setAdditive(additive);
        }

        String tally = "seed " + seed + " ops " + stats.ops + " failed " + stats.failedByReason + " modes " + stats.modes;
        for (Op op : Op.values()) {
            assertTrue(stats.ops.getOrDefault(op, 0) >= 100, tally + ": operation " + op + " under its floor");
        }
        assertTrue(stats.summaryReads >= 100 * Op.values().length, tally);
        assertTrue(stats.recoveriesWithRunning >= 30, tally + ": recoveries with RUNNING runs " + stats.recoveriesWithRunning);
        assertTrue(stats.saturatedSubmits >= 30, tally + ": saturated submits " + stats.saturatedSubmits);
        for (String reason : List.of("ENGINE_ERROR", "STORE_ERROR", "TIME_LIMIT", "HEAP_LIMIT")) {
            assertTrue(stats.failedByReason.getOrDefault(reason, 0) >= 50, tally + ": failed runs " + reason);
        }
        for (Mode mode : List.of(Mode.HEAP_MEASURED, Mode.HEAP_WATCHDOG, Mode.HEAP_AT_CEILING, Mode.SNAPSHOT_MISSING)) {
            assertTrue(stats.modes.getOrDefault(mode, 0) >= 25, tally + ": mode " + mode);
        }
        assertTrue(stats.failedByReason.getOrDefault("INTERRUPTED_AT_STARTUP", 0) >= 50, tally);
        assertTrue(stats.alreadyRunning >= 100, tally + ": already-running submits " + stats.alreadyRunning);
        assertTrue(stats.completeRuns >= 100, tally);
    }

    /**
     * ZM-10 over every logged line of a sequence: ids, codes and counts only, no stack trace. Section 5.1 from the log
     * side: a COMPLETE run is logged finished exactly once, a run failed by the service is logged failed exactly once,
     * and a run failed by startup recovery is never logged again by the pod that lost it.
     */
    private static void verifyLogs(Sequence seq, List<ILoggingEvent> events) {
        Map<String, Integer> finished = new HashMap<>();
        Map<String, Integer> failed = new HashMap<>();
        for (ILoggingEvent e : events) {
            String line = e.getFormattedMessage();
            assertNull(e.getThrowableProxy(), seq.where() + " a log line carries a stack trace");
            for (String planted : PLANTED) {
                assertFalse(line.contains(planted), seq.where() + " a log line carries a planted name or address");
            }
            String runId = runIdOf(line);
            if (line.startsWith("zone_matrix_run_finished ")) finished.merge(runId, 1, Integer::sum);
            if (line.startsWith("zone_matrix_run_failed ")) failed.merge(runId, 1, Integer::sum);
        }
        for (ModelRun m : seq.model.values()) {
            String id = seq.where() + " run " + m.runId;
            assertEquals(m.complete() ? 1 : 0, finished.getOrDefault(m.runId, 0), id + " finished log lines");
            boolean serviceFailed = !m.running() && !m.complete() && !"INTERRUPTED_AT_STARTUP".equals(m.failureReason);
            assertEquals(serviceFailed ? 1 : 0, failed.getOrDefault(m.runId, 0), id + " failed log lines");
        }
    }

    private static String runIdOf(String line) {
        int at = line.indexOf("run_id=");
        if (at < 0) return null;
        int end = line.indexOf(' ', at);
        return line.substring(at + "run_id=".length(), end < 0 ? line.length() : end);
    }

    // ------------------------------------------------------------------ pinned values and the settled run-lifecycle pins (retry: 2026-12-01; DEFECT_ pins name open questions)

    @Test
    void poolAndCeilingsAreTheSectionNineValues() {
        ThreadPoolExecutor pool = ZoneMatrixRunService.newPool();
        try {
            assertEquals(2, pool.getCorePoolSize());
            assertEquals(2, pool.getMaximumPoolSize());
            assertEquals(ZoneMatrixRunService.QUEUE_CAPACITY, pool.getQueue().remainingCapacity());
            assertInstanceOf(ThreadPoolExecutor.AbortPolicy.class, pool.getRejectedExecutionHandler());
        } finally {
            pool.shutdownNow();
        }
        assertEquals(64, ZoneMatrixRunService.QUEUE_CAPACITY);
        assertEquals(Duration.ofSeconds(30), ZoneMatrixRunService.DEFAULT_TIME_LIMIT);
        assertEquals(512L * 1024L * 1024L, ZoneMatrixRunService.DEFAULT_HEAP_CEILING_BYTES);
    }

    @Test
    void collectionTriggerRetriesASaturatedRunOnceAtTheNextCollection() {
        // Section 5.1 is silent; orchestrator decision 2026-12-01 (item 7 = A): one bounded retry per snapshot.
        Sequence seq = scripted(1);
        String p = seq.policies.get(0);
        seq.pool.forcedRejections = 1;
        seq.collect();
        seq.pool.forcedRejections = 0;
        seq.verify();
        ModelRun saturated = seq.latest(p, false, null, false);
        assertEquals("POOL_SATURATED", saturated.failureReason);

        seq.collect();
        seq.verify();
        ModelRun retry = seq.latest(p, false, null, false);
        assertNotSame(saturated, retry, "the saturated snapshot is retried at the next collection");
        assertTrue(retry.running());
        seq.runTask(seq.pool.executing.get(0), Mode.OK, false);
        seq.verify();
        assertTrue(seq.latest(p, false, null, false).complete(), "the retry's result is the latest run");
        seq.collect();
        seq.verify();
        assertEquals(retry.runId, seq.latest(p, false, null, false).runId, "a completed snapshot is not run again");
    }

    @Test
    void collectionTriggerDoesNotRetryASnapshotTwice() {
        Sequence seq = scripted(1);
        String p = seq.policies.get(0);
        seq.pool.forcedRejections = 2;
        seq.collect();
        seq.verify();
        seq.collect();
        seq.verify();
        seq.pool.forcedRejections = 0;
        ModelRun second = seq.latest(p, false, null, false);
        assertEquals("POOL_SATURATED", second.failureReason, "the retry was saturated too");
        seq.collect();
        seq.verify();
        assertSame(second, seq.latest(p, false, null, false), "at most one automatic retry per snapshot");

        seq.clock.advance(Duration.ofMinutes(5));
        seq.snapshots.put(p, new Snap(Variant.A, seq.clock.instant()));
        seq.collect();
        seq.verify();
        assertNotSame(second, seq.latest(p, false, null, false), "a new snapshot starts afresh");
        assertTrue(seq.latest(p, false, null, false).running());
    }

    @Test
    void collectionTriggerRetriesAnInterruptedRunOnceAfterAPodKill() {
        Sequence seq = scripted(1);
        String p = seq.policies.get(0);
        seq.collect();
        seq.restart(RestartKind.POD_KILL);
        seq.verify();
        ModelRun interrupted = seq.latest(p, false, null, false);
        assertEquals("INTERRUPTED_AT_STARTUP", interrupted.failureReason);

        seq.collect();
        seq.verify();
        ModelRun retry = seq.latest(p, false, null, false);
        assertNotSame(interrupted, retry, "the interrupted snapshot is retried");
        assertTrue(retry.running());
        seq.restart(RestartKind.POD_KILL);
        seq.verify();
        ModelRun interruptedAgain = seq.latest(p, false, null, false);
        assertEquals("INTERRUPTED_AT_STARTUP", interruptedAgain.failureReason);
        seq.collect();
        seq.verify();
        assertSame(interruptedAgain, seq.latest(p, false, null, false), "a second interruption is not retried");

        seq.submit(p, null, false);
        seq.runTask(seq.pool.executing.get(0), Mode.OK, false);
        seq.verify();
        assertTrue(seq.latest(p, false, null, false).complete(), "an on-demand submit still evaluates it");
    }

    @Test
    void collectionTriggerDoesNotRetryATimeLimitFailure() {
        Sequence seq = scripted(1);
        String p = seq.policies.get(0);
        seq.collect();
        seq.runTask(seq.pool.executing.get(0), Mode.TIME_LIMIT, false);
        seq.verify();
        ModelRun failed = seq.latest(p, false, null, false);
        assertEquals("TIME_LIMIT", failed.failureReason);
        seq.collect();
        seq.verify();
        assertSame(failed, seq.latest(p, false, null, false), "only saturation and interruption are retried");
    }

    @Test
    void collectionTriggerRunsANewVersionOfASaturatedSnapshotAsBefore() {
        Sequence seq = scripted(1);
        String p = seq.policies.get(0);
        seq.pool.forcedRejections = 2;
        seq.collect();
        seq.collect();
        seq.pool.forcedRejections = 0;
        seq.verify();
        ModelRun second = seq.latest(p, false, null, false);
        assertEquals("POOL_SATURATED", second.failureReason);
        seq.publishNext("new version");
        seq.collect();
        seq.verify();
        ModelRun next = seq.latest(p, false, null, false);
        assertNotSame(second, next, "a new active version runs the snapshot");
    }

    @Test
    void DEFECT_timeLimitCountsFromExecutionStartNotFromQueueing() {
        // DEFECT pin (orchestrator decision 2026-11-30 22:10). Open question: section 9's 30 s ceiling is not measured from
        // queueing. It is enforced from the moment a run starts executing; time spent queued behind the two workers is
        // not counted, so a run may finish more than 30 s after its RUNNING row was written. Assertions record today.
        Sequence seq = scripted(3);
        for (String p : seq.policies) seq.submit(p, null, false);
        seq.verify();
        Handle queued = seq.pool.queue.peek();
        assertNotNull(queued);
        seq.clock.advance(Duration.ofMinutes(10));
        while (!seq.pool.executing.isEmpty()) seq.runTask(seq.pool.executing.get(0), Mode.OK, false);
        seq.verify();
        FakeRuns.Row row = seq.runs.rows.get(queued.runId());
        assertEquals("COMPLETE", row.state);
        assertTrue(Duration.between(row.startedAt, row.finishedAt).compareTo(ZoneMatrixRunService.DEFAULT_TIME_LIMIT) > 0);
    }

    @Test
    void startupRecoveryFailsRunsAnotherPodIsStillExecuting() {
        // Ratified fail-closed, orchestrator decision 2026-11-30 22:10. Recovery cannot tell a killed pod from one still shutting down (rolling restart): it fails every RUNNING run;
        // the old pod's late result is then discarded and the policy keeps its previous COMPLETE run until the next trigger.
        Sequence seq = scripted(1);
        String p = seq.policies.get(0);
        seq.submit(p, null, false);
        seq.runTask(seq.pool.executing.get(0), Mode.OK, false);
        ModelRun before = seq.latest(p, true, null, false);
        seq.submit(p, null, false);
        Handle oldPodTask = seq.pool.executing.get(0);
        seq.restart(RestartKind.POD_KILL);
        if (!seq.stalePodTasks.contains(oldPodTask)) seq.stalePodTasks.add(oldPodTask);
        seq.verify();
        seq.runTask(oldPodTask, Mode.OK, true);
        seq.verify();
        assertEquals("INTERRUPTED_AT_STARTUP", seq.runs.rows.get(oldPodTask.runId()).failureReason);
        assertEquals(before.runId, seq.service.storedSummary().policies().get(0).latestCompleteRun().runId());
    }

    private Sequence scripted(int policies) {
        Sequence seq = new Sequence(7L, 0, new Stats(), policies);
        seq.verify();
        return seq;
    }

    // ------------------------------------------------------------------ helpers

    private static <T> T lastOf(List<T> list) {
        assertFalse(list.isEmpty());
        return list.get(list.size() - 1);
    }

    private static PolicyObject addr(String id, String name, String cidr) {
        return new PolicyObject(id, name, "address", List.of(), List.of("ip-netmask: " + cidr), "RESOLVED");
    }

    private static PolicyObject svc(String id, String proto, String port) {
        return new PolicyObject(id, id.toUpperCase(), "service", List.of(), List.of("protocol/" + proto + "/port: " + port),
                "RESOLVED");
    }

    private static Rule rule(String id, int number, boolean enabled, String src, String service) {
        return new Rule(id, "uid-" + id, number, "PLANTED-RULE-" + id, enabled, new PolicySnapshot.Cell(List.of(src), false),
                new PolicySnapshot.Cell(List.of("dst"), false), new PolicySnapshot.Cell(List.of(service), false), ANY_CELL,
                "allow", "Log", "", Map.of());
    }

    private static String key(String ruleUid, String outcome, List<String> pairs) {
        return ruleUid + "|" + outcome + "|" + pairs.stream().sorted().toList();
    }

    private static List<String> keys(List<ZoneMatrixRunRepository.Finding> findings) {
        return sorted(findings.stream().map(f -> key(f.ruleUid(), f.outcome(), f.violatedPairs())).toList());
    }

    private static List<String> frozenFindings(List<ZoneMatrixRunRepository.Finding> findings) {
        return sorted(findings.stream().map(f -> key(f.ruleUid(), f.outcome(), f.violatedPairs()) + "|"
                + f.firstObservedAt() + "|" + f.firstObservedAnyVersion() + "|" + f.lastObservedAt()).toList());
    }

    private static List<String> sorted(List<String> in) {
        return in.stream().sorted().toList();
    }
}

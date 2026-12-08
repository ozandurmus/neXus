package com.securityexpert.nexus.ui2.integration.privacy;

import com.securityexpert.nexus.ui2.testsupport.ScaledTimeout;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.ExecuteContext;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.impl.DefaultExecuteListener;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.service.privacy.JooqPseudonymRegistry;
import com.securityexpert.nexus.ui2.service.privacy.PseudonymRegistryExhaustedException;

/**
 * Seeded concurrency and stability oracle for {@link JooqPseudonymRegistry} on a real PostgreSQL 16 (V53/V54/V57
 * {@code pseudonym_registry}: PRIMARY KEY (kind, raw_key), UNIQUE (kind, pseudonym)).
 *
 * <p>Several registry instances over one database stand for several service pods, each with its own in-memory
 * cache; several threads drive them with synthetic raw keys (shared by all and private per thread) and generated
 * candidate lists. Invariants: (a) one raw key of a kind returns one pseudonym from every instance, on every repeat
 * and from a brand new instance (the restart case); (b) while enough candidates exist no two raw keys of a kind
 * return the same pseudonym, no call throws, and the stored rows equal the returned claims one to one; (c) the first
 * claim wins; (d) one text under two kinds is two independent claims; (e) a transaction that fails after its body
 * returned leaves no cached pseudonym the database does not hold. Exhaustion and the empty candidate list are
 * pinned as {@code OBSERVED_} behaviour (a Product Owner question), never decided here.</p>
 *
 * <p>Raw keys and pseudonyms are synthetic; the test only writes rows in its own fixture database.</p>
 */
class PseudonymRegistryPostgresOracleTest {

    private static final List<String> KINDS = List.of("cluster", "device", "domain");
    private static final List<String> WORDS = List.of("ALPHA", "BRAVO", "CHARLIE", "DELTA", "ECHO", "FOXTROT",
            "GOLF", "HOTEL", "INDIA", "JULIET", "KILO", "LIMA", "MIKE", "NOVEMBER", "OSCAR", "PAPA", "ROMEO",
            "SIERRA", "TANGO", "UNIFORM", "VICTOR", "WHISKEY", "XRAY", "YANKEE", "ZULU");

    private static final int INSTANCES = 4;
    private static final int THREADS = 8;
    private static final int SHARED_KEYS = 12;
    private static final int PRIVATE_KEYS_PER_THREAD = 6;
    private static final int DISTINCT_KEYS = SHARED_KEYS + THREADS * PRIVATE_KEYS_PER_THREAD; // 60 per kind
    private static final int POOL = 72; // longer than DISTINCT_KEYS: a full walk always holds a free candidate
    private static final int CALLS_PER_THREAD = 150;

    // ---------------------------------------------------------------------------------------------------------
    // (a) (b) (c) (d) under concurrency, then the restart case
    // ---------------------------------------------------------------------------------------------------------

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 31337L})
    @ScaledTimeout(180)
    void concurrentInstancesAgreeNeverCollideAndStoreExactlyWhatTheyReturn(long seed) throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_" + seed)) {
            List<String> shared = new ArrayList<>();
            for (int i = 0; i < SHARED_KEYS; i++) shared.add(rawKey("S", i));
            List<List<String>> privateKeys = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                List<String> own = new ArrayList<>();
                for (int i = 0; i < PRIVATE_KEYS_PER_THREAD; i++) own.add(rawKey("P" + t, i));
                privateKeys.add(own);
            }
            List<String> allKeys = new ArrayList<>(shared);
            privateKeys.forEach(allKeys::addAll);
            assertEquals(DISTINCT_KEYS, new HashSet<>(allKeys).size());

            List<JooqPseudonymRegistry> instances = new ArrayList<>();
            for (int i = 0; i < INSTANCES; i++) instances.add(new JooqPseudonymRegistry(boundary(fixture)));

            // kind|raw -> every pseudonym any instance returned for it
            Map<String, Set<String>> returned = new ConcurrentHashMap<>();
            ExecutorService pool = Executors.newFixedThreadPool(THREADS);
            CyclicBarrier start = new CyclicBarrier(THREADS);
            try {
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < THREADS; t++) {
                    final int thread = t;
                    futures.add(pool.submit(() -> {
                        Random random = new Random(seed * 31 + thread);
                        JooqPseudonymRegistry registry = instances.get(thread % INSTANCES);
                        List<String> mine = new ArrayList<>(shared);
                        mine.addAll(privateKeys.get(thread));
                        start.await(30, TimeUnit.SECONDS);
                        for (int call = 0; call < CALLS_PER_THREAD; call++) {
                            String kind = KINDS.get(random.nextInt(KINDS.size()));
                            String raw = mine.get(random.nextInt(mine.size()));
                            String pseudonym = registry.claim(kind, raw, candidateList(random, raw));
                            assertNotNull(pseudonym, "claim returned null");
                            returned.computeIfAbsent(kind + "|" + raw, k -> ConcurrentHashMap.newKeySet()).add(pseudonym);
                        }
                        return null;
                    }));
                }
                for (Future<?> future : futures) {
                    try {
                        future.get(120, TimeUnit.SECONDS); // (b) no call throws
                    } catch (ExecutionException e) {
                        // Surface the worker's own exception, so a failure on a loaded host names its real type (a bare
                        // ExecutionException hides it in the test-run summary).
                        if (e.getCause() instanceof RuntimeException cause) throw cause;
                        if (e.getCause() instanceof Error cause) throw cause;
                        throw e;
                    }
                }
            } finally {
                pool.shutdownNow();
                assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
            }

            // (a) one pseudonym per raw key across every instance and every repeat
            Map<String, String> claims = new TreeMap<>();
            returned.forEach((key, values) -> {
                assertEquals(1, values.size(), "raw key read more than one pseudonym: " + key + " -> " + values);
                claims.put(key, values.iterator().next());
            });
            assertFalse(claims.isEmpty());
            // (b) injective per kind, and the table equals the returned claims one to one
            assertInjectivePerKind(claims);
            assertEquals(claims, storedRows(fixture), "stored rows must equal the returned claims");

            // every instance answers every claimed raw key with its stored pseudonym, under any list
            Random random = new Random(seed);
            for (JooqPseudonymRegistry registry : instances) {
                for (var entry : claims.entrySet()) {
                    String[] kr = entry.getKey().split("\\|", 2);
                    assertEquals(entry.getValue(), registry.claim(kr[0], kr[1], candidateList(random, kr[1])), entry.getKey());
                }
            }
            // (c) first claim wins: a list that does not contain the held pseudonym does not move the raw key
            for (var entry : claims.entrySet()) {
                String[] kr = entry.getKey().split("\\|", 2);
                List<String> elsewhere = List.of("MOVED-" + kr[1], poolName(random.nextInt(POOL)));
                if (elsewhere.contains(entry.getValue())) continue;
                assertEquals(entry.getValue(), instances.get(random.nextInt(INSTANCES)).claim(kr[0], kr[1], elsewhere),
                        "a raw key that holds a row moved to another candidate: " + entry.getKey());
            }
            // (a) the restart case: a brand new instance reads the same pseudonyms
            JooqPseudonymRegistry restarted = new JooqPseudonymRegistry(boundary(fixture));
            for (var entry : claims.entrySet()) {
                String[] kr = entry.getKey().split("\\|", 2);
                assertEquals(entry.getValue(), restarted.claim(kr[0], kr[1], List.of("RESTART-" + kr[1])), entry.getKey());
            }
            assertEquals(claims, storedRows(fixture), "no repeat, other list or restart may add or change a row");
        }
    }

    @Test
    @ScaledTimeout(60)
    void theSameTextUnderTwoKindsIsTwoIndependentClaims() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_kinds")) {
            var first = new JooqPseudonymRegistry(boundary(fixture));
            var second = new JooqPseudonymRegistry(boundary(fixture));
            String text = "FW-TANGO-04";
            String other = "FW-JULIET-06";
            String shared = "PSN-ROMEO-01";
            // One raw text claims the same candidate under every kind: no kind sees another kind's claim.
            for (String kind : KINDS) assertEquals(shared, first.claim(kind, text, List.of(shared, "PSN-FALLBACK-" + kind)));
            // Another raw text asks for it under every kind and is refused under every kind, from another instance too.
            for (String kind : KINDS) assertEquals("PSN-OTHER-" + kind, second.claim(kind, other, List.of(shared, "PSN-OTHER-" + kind)));
            // A raw text claimed under one kind is unclaimed under a kind it never asked in.
            var third = new JooqPseudonymRegistry(boundary(fixture));
            assertEquals("PSN-BRAVO-02", third.claim("cluster", "CLS-ROMEO-01", List.of("PSN-BRAVO-02")));
            assertEquals("PSN-BRAVO-02", third.claim("device", "CLS-ROMEO-01", List.of("PSN-BRAVO-02")));
            Map<String, String> expected = new TreeMap<>();
            for (String kind : KINDS) {
                expected.put(kind + "|" + text, shared);
                expected.put(kind + "|" + other, "PSN-OTHER-" + kind);
            }
            expected.put("cluster|CLS-ROMEO-01", "PSN-BRAVO-02");
            expected.put("device|CLS-ROMEO-01", "PSN-BRAVO-02");
            assertEquals(expected, storedRows(fixture));
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // (e) rollback stability: the transaction fails after its body returned
    // ---------------------------------------------------------------------------------------------------------

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 31337L})
    @ScaledTimeout(120)
    void aFailedCommitLeavesNoCachedPseudonymTheDatabaseDoesNotHold(long seed) {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_rollback_" + seed)) {
            Random random = new Random(seed);
            List<CommitFailingBoundary> boundaries = new ArrayList<>();
            List<JooqPseudonymRegistry> instances = new ArrayList<>();
            for (int i = 0; i < 3; i++) {
                var b = new CommitFailingBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
                boundaries.add(b);
                instances.add(new JooqPseudonymRegistry(b));
                // warm up: the first call loads the table; it is never the failing one
                instances.get(i).claim("cluster", "FW-WARM-0" + i, List.of("CLS-WARM-0" + i));
            }
            List<String> keys = new ArrayList<>();
            for (int i = 0; i < 24; i++) keys.add(rawKey("R", i));
            int failures = 0;
            Map<String, Set<String>> failedOn = new HashMap<>(); // instance index -> kind|raw it saw fail
            for (int call = 0; call < 240; call++) {
                int index = random.nextInt(instances.size());
                String kind = KINDS.get(random.nextInt(KINDS.size()));
                String raw = keys.get(random.nextInt(keys.size()));
                List<String> candidates = candidateList(random, raw);
                boolean armed = random.nextInt(4) == 0;
                if (armed) boundaries.get(index).failNextCommit();
                try {
                    String pseudonym = instances.get(index).claim(kind, raw, candidates);
                    // every value any instance returns is the stored row of that raw key
                    assertEquals(Optional.of(pseudonym), storedPseudonym(fixture, kind, raw),
                            "instance " + index + " returned a pseudonym the database does not hold for " + kind + "|" + raw
                                    + (failedOn.getOrDefault("" + index, Set.of()).contains(kind + "|" + raw)
                                    ? " (this instance saw a failed commit for it)" : ""));
                } catch (RuntimeException e) {
                    assertTrue(armed && isSimulated(e), () -> "unexpected failure: " + e);
                    failures++;
                    failedOn.computeIfAbsent("" + index, k -> new HashSet<>()).add(kind + "|" + raw);
                } finally {
                    boundaries.get(index).disarm();
                }
            }
            assertTrue(failures > 0, "the seeded subset must contain failed commits");
            assertTrue(failedOn.values().stream().mapToInt(Set::size).sum() > 0);

            // After the failures: every instance, the failed ones included, and a fresh instance read one value per
            // raw key, that value is stored, and no two raw keys of a kind share it.
            Map<String, String> stored = storedRows(fixture);
            assertInjectivePerKind(stored);
            JooqPseudonymRegistry fresh = new JooqPseudonymRegistry(boundary(fixture));
            Map<String, String> finalClaims = new TreeMap<>();
            for (String kind : KINDS) {
                for (String raw : keys) {
                    String fromFresh = fresh.claim(kind, raw, candidateList(random, raw));
                    for (int i = 0; i < instances.size(); i++) {
                        assertEquals(fromFresh, instances.get(i).claim(kind, raw, candidateList(random, raw)),
                                "instance " + i + " and a fresh instance disagree on " + kind + "|" + raw);
                    }
                    finalClaims.put(kind + "|" + raw, fromFresh);
                }
            }
            assertInjectivePerKind(finalClaims);
            Map<String, String> after = storedRows(fixture);
            finalClaims.forEach((k, v) -> assertEquals(v, after.get(k), "returned but not stored: " + k));
        }
    }

    /** Named regression for (e): the exact V54-kind instability on one key, no seed needed. */
    @Test
    @ScaledTimeout(60)
    void aCommitFailureOnTheWinningInsertIsNotRememberedByTheInstance() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_commit_fail")) {
            var failing = new CommitFailingBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var podA = new JooqPseudonymRegistry(failing);
            var podB = new JooqPseudonymRegistry(boundary(fixture));
            List<String> candidates = List.of("CLS-LIMA-07", "CLS-DELTA-02");
            podA.claim("cluster", "FW-WARM-00", List.of("CLS-WARM-00")); // load the table before arming
            failing.failNextCommit();
            RuntimeException thrown = assertThrows(RuntimeException.class, () -> podA.claim("cluster", "FW-TANGO-04", candidates));
            assertTrue(isSimulated(thrown));
            assertEquals(Map.of(), storedRows(fixture), "the failed commit stored nothing");
            // Another pod now claims the same candidate for another raw key.
            assertEquals("CLS-LIMA-07", podB.claim("cluster", "FW-JULIET-06", candidates));
            // The pod that saw the failure must not still report CLS-LIMA-07 for FW-TANGO-04.
            String afterFailure = podA.claim("cluster", "FW-TANGO-04", candidates);
            assertEquals("CLS-DELTA-02", afterFailure);
            assertEquals("CLS-LIMA-07", podA.claim("cluster", "FW-JULIET-06", candidates));
            assertEquals(afterFailure, new JooqPseudonymRegistry(boundary(fixture)).claim("cluster", "FW-TANGO-04", candidates));
            assertEquals(Map.of("cluster|FW-JULIET-06", "CLS-LIMA-07", "cluster|FW-TANGO-04", "CLS-DELTA-02"), storedRows(fixture));
        }
    }

    /**
     * Named regression: a concurrent pod commits a row for the same raw key between this pod's lookup and its insert.
     * The insert then conflicts on the primary key, not on the candidate; the candidate is still free and must not be
     * remembered as taken (otherwise a later raw key that asks only for it falls through to the exhaustion answer and
     * reads a pseudonym that is stored for nobody, then for somebody else).
     */
    @Test
    @ScaledTimeout(60)
    void aRaceOnTheRawKeyDoesNotMarkTheLosingCandidateTaken() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_pk_race")) {
            var podB = new JooqPseudonymRegistry(boundary(fixture));
            AtomicBoolean armed = new AtomicBoolean();
            DSLContext dsl = DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES);
            dsl.configuration().set(new DefaultExecuteListener() {
                @Override public void executeStart(ExecuteContext context) {
                    if (context.sql() != null && context.sql().startsWith("insert into pseudonym_registry")
                            && armed.compareAndSet(true, false)) {
                        // podB commits FW-TANGO-04 -> CLS-ECHO-05 on its own connection before podA's insert runs
                        assertEquals("CLS-ECHO-05", podB.claim("cluster", "FW-TANGO-04", List.of("CLS-ECHO-05")));
                    }
                }
            });
            var podA = new JooqPseudonymRegistry(new JooqTransactionBoundary(dsl));
            podA.claim("cluster", "FW-WARM-00", List.of("CLS-WARM-00")); // load the table before arming
            armed.set(true);
            assertEquals("CLS-ECHO-05", podA.claim("cluster", "FW-TANGO-04", List.of("CLS-KILO-03", "CLS-ECHO-05")));
            assertFalse(armed.get(), "the race must have been injected");
            // CLS-KILO-03 is free in the database: the next raw key that asks only for it gets it, stored.
            String kilo = podA.claim("cluster", "FW-JULIET-06", List.of("CLS-KILO-03"));
            assertEquals(Optional.of(kilo), storedPseudonym(fixture, "cluster", "FW-JULIET-06"),
                    "podA returned a pseudonym the database does not hold");
            assertEquals("CLS-KILO-03", kilo);
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // OBSERVED_: exhaustion and the empty list (Product Owner questions; pinned, not decided)
    // ---------------------------------------------------------------------------------------------------------

    /** PO decision 2026-11-30: when every candidate belongs to another raw key the claim fails closed; nothing is stored. */
    @Test
    @ScaledTimeout(60)
    void exhaustedCandidatesFailClosedAndStoreNothing() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_exhaust")) {
            var podA = new JooqPseudonymRegistry(boundary(fixture));
            assertEquals("DOM-ALPHA-01", podA.claim("domain", "FW-TANGO-04", List.of("DOM-ALPHA-01")));
            assertEquals("DOM-BRAVO-02", podA.claim("domain", "FW-JULIET-06", List.of("DOM-BRAVO-02")));
            List<String> exhausted = List.of("DOM-ALPHA-01", "DOM-BRAVO-02");
            var refused = assertThrows(PseudonymRegistryExhaustedException.class,
                    () -> podA.claim("domain", "FW-BRAVO-02", exhausted));
            assertTrue(refused.getMessage().contains(PseudonymRegistryExhaustedException.CODE));
            assertFalse(refused.getMessage().contains("FW-BRAVO-02"));
            assertThrows(PseudonymRegistryExhaustedException.class,
                    () -> new JooqPseudonymRegistry(boundary(fixture)).claim("domain", "FW-BRAVO-02", exhausted));
            assertEquals(Optional.empty(), storedPseudonym(fixture, "domain", "FW-BRAVO-02"));
            // Nothing was stored, so the same raw key later claims a free candidate once one is offered.
            assertEquals("DOM-CHARLIE-03", podA.claim("domain", "FW-BRAVO-02", List.of("DOM-ALPHA-01", "DOM-CHARLIE-03")));
            assertEquals(Optional.of("DOM-CHARLIE-03"), storedPseudonym(fixture, "domain", "FW-BRAVO-02"));
        }
    }

    /** PO decision 2026-11-30: an empty candidate list fails closed for a raw key without a row; a row is still read. */
    @Test
    @ScaledTimeout(60)
    void anEmptyCandidateListFailsClosedForAnUnclaimedRawKey() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("pseudonym_oracle_empty")) {
            var pod = new JooqPseudonymRegistry(boundary(fixture));
            assertThrows(PseudonymRegistryExhaustedException.class, () -> pod.claim("device", "FW-TANGO-04", List.of()));
            assertEquals(Map.of(), storedRows(fixture));
            assertEquals("FW-ALPHA-01", pod.claim("device", "FW-JULIET-06", List.of("FW-ALPHA-01")));
            assertEquals("FW-ALPHA-01", pod.claim("device", "FW-JULIET-06", List.of()));
            assertEquals("FW-ALPHA-01", new JooqPseudonymRegistry(boundary(fixture)).claim("device", "FW-JULIET-06", List.of()));
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // generators and table reads
    // ---------------------------------------------------------------------------------------------------------

    private static String rawKey(String group, int i) {
        return "FW-" + WORDS.get(i % WORDS.size()) + "-" + group + String.format("%02d", i);
    }

    private static String poolName(int i) {
        return "PSN-" + WORDS.get(i % WORDS.size()) + "-" + String.format("%02d", i);
    }

    /** The raw key's own fallback: no other raw key's list ever holds it, so short lists always hold a free name. */
    private static String fallback(String raw) {
        return "PSN-KEYED-" + raw;
    }

    /**
     * Generated lists: a full walk longer than the number of keys from one of three shared offsets (overlapping
     * prefixes, shared first candidates), a short shared prefix closed by the keyed fallback, or the fallback alone.
     */
    private static List<String> candidateList(Random random, String raw) {
        switch (random.nextInt(3)) {
            case 0 -> {
                int offset = random.nextInt(3);
                List<String> walk = new ArrayList<>(POOL);
                for (int i = 0; i < POOL; i++) walk.add(poolName((offset + i) % POOL));
                return walk;
            }
            case 1 -> {
                Set<String> list = new LinkedHashSet<>();
                int length = 1 + random.nextInt(7);
                for (int i = 0; i < length; i++) list.add(poolName(random.nextInt(4) == 0 ? random.nextInt(POOL) : i));
                list.add(fallback(raw));
                return List.copyOf(list);
            }
            default -> {
                return List.of(fallback(raw));
            }
        }
    }

    private static void assertInjectivePerKind(Map<String, String> claims) {
        Map<String, String> owner = new HashMap<>();
        claims.forEach((key, pseudonym) -> {
            String kind = key.substring(0, key.indexOf('|'));
            String previous = owner.putIfAbsent(kind + "|" + pseudonym, key);
            if (previous != null) fail("two raw keys read one pseudonym: " + previous + " and " + key + " -> " + pseudonym);
        });
    }

    private static TransactionBoundary boundary(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static Map<String, String> storedRows(Ui2PostgresFixture fixture) {
        Map<String, String> rows = new TreeMap<>();
        boundary(fixture).inTransaction(dsl -> {
            for (var r : dsl.fetch("select kind, raw_key, pseudonym from pseudonym_registry")) {
                String kind = r.get(0, String.class);
                String raw = r.get(1, String.class);
                if (!raw.startsWith("FW-WARM-")) rows.put(kind + "|" + raw, r.get(2, String.class));
            }
            return null;
        });
        return rows;
    }

    private static Optional<String> storedPseudonym(Ui2PostgresFixture fixture, String kind, String raw) {
        return boundary(fixture).inTransaction(dsl -> dsl.fetchOptional(
                "select pseudonym from pseudonym_registry where kind = {0} and raw_key = {1}", kind, raw)
                .map(r -> r.get(0, String.class)));
    }

    private static boolean isSimulated(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) if (t instanceof SimulatedCommitFailure) return true;
        return false;
    }

    private static final class SimulatedCommitFailure extends RuntimeException {
        SimulatedCommitFailure() {
            super("simulated commit failure after the transaction body returned");
        }
    }

    /** Runs the body in a real transaction; when armed, fails it after the body returned, so jOOQ rolls it back. */
    private static final class CommitFailingBoundary implements TransactionBoundary {
        private final DSLContext dsl;
        private final AtomicBoolean failNext = new AtomicBoolean();

        CommitFailingBoundary(DSLContext dsl) {
            this.dsl = dsl;
        }

        void failNextCommit() {
            failNext.set(true);
        }

        void disarm() {
            failNext.set(false);
        }

        @Override
        public <T> T inTransaction(Function<DSLContext, T> work) {
            return dsl.transactionResult(configuration -> {
                T result = work.apply(configuration.dsl());
                if (failNext.compareAndSet(true, false)) throw new SimulatedCommitFailure();
                return result;
            });
        }
    }
}

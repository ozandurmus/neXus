package com.securityexpert.nexus.ui2.worker.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;
import com.securityexpert.nexus.ui2.accesspath.SourceTypes;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;

class AccessPathRunnerTest {

    private static final PathAnswer OPEN = new PathAnswer(List.of(new PathAnswer.Device("FW-TANGO-04", "mgmt", "Checkpoint",
            List.of(), List.of(new PathAnswer.NextHop("NET-SERVERS", List.of())),
            List.of(new PathAnswer.RuleList("Network", List.of(new PathAnswer.Rule("1", "uid-1", "synthetic", List.of("Any"), false,
                    List.of("Any"), false, List.of("Any"), false, List.of(), List.of("Any"), List.of(), "Accept")))))));

    /** Only what the runner uses. */
    private static final class Store implements AccessPathStore {
        private Settings settings = new Settings("tufin.example", 443, true, "cred-1", Instant.EPOCH);
        private final Map<Integer, Pair> saved = new LinkedHashMap<>();
        private final List<String> finished = new ArrayList<>();
        private int proceedsLeft = Integer.MAX_VALUE;
        private int size = 3;

        @Override public Optional<Settings> settings() {
            return Optional.of(settings);
        }

        @Override public Optional<Claim> claim(Duration lease) {
            return Optional.of(new Claim("run-1", "token", "any"));
        }

        @Override public synchronized boolean proceed(Claim claim, Duration lease) {
            return proceedsLeft-- > 0;
        }

        @Override public List<PendingPair> pendingPairs(String runId) {
            return java.util.stream.IntStream.rangeClosed(1, size).filter(n -> !saved.containsKey(n))
                    .mapToObj(n -> new PendingPair(n, "192.0.2." + n, "198.51.100.20", "any")).toList();
        }

        @Override public synchronized boolean savePair(Claim claim, Pair pair) {
            saved.put(pair.pairNo(), pair);
            return true;
        }

        @Override public void finish(Claim claim, String state, String failureCode) {
            finished.add(state + (failureCode == null ? "" : ":" + failureCode));
        }

        @Override public void release(Claim claim) {
            finished.add("RELEASED");
        }

        @Override public void saveSettings(String actor, String host, int port, boolean enabled, String credentialReferenceId) {
            throw new UnsupportedOperationException();
        }

        @Override public List<Query> queries() {
            throw new UnsupportedOperationException();
        }

        @Override public Optional<Query> query(String queryId) {
            throw new UnsupportedOperationException();
        }

        @Override public String create(String actor, String name, List<String> sources, List<String> destinations, String service,
                String accessesJson, List<Integer> unreadableLines) {
            throw new UnsupportedOperationException();
        }

        @Override public boolean update(String actor, String queryId, String name, List<String> sources, List<String> destinations,
                String service, String accessesJson, List<Integer> unreadableLines) {
            throw new UnsupportedOperationException();
        }

        @Override public void markUnsaved(String actor, String queryId) {
        }

        @Override public boolean retire(String actor, String queryId) {
            throw new UnsupportedOperationException();
        }

        @Override public Optional<String> queueRun(String actor, String queryId, String source) {
            throw new UnsupportedOperationException();
        }

        @Override public boolean resumeRun(String actor, String queryId, String runId) {
            throw new UnsupportedOperationException();
        }

        @Override public Optional<String> openRun(String queryId) {
            throw new UnsupportedOperationException();
        }

        @Override public List<Run> runs(String queryId) {
            throw new UnsupportedOperationException();
        }

        @Override public Optional<Run> run(String runId) {
            throw new UnsupportedOperationException();
        }

        @Override public List<Pair> pairs(String runId, int offset, int limit) {
            throw new UnsupportedOperationException();
        }

        @Override public boolean cancel(String actor, String runId) {
            throw new UnsupportedOperationException();
        }
    }

    private interface Answers {
        PathAnswer answer(String sourceIp) throws AccessPathEngine.Failure, InterruptedException;
    }

    private final List<String> asked = java.util.Collections.synchronizedList(new ArrayList<>());

    private AccessPathRunner runner(Store store, Answers answers) {
        return runner(store, answers, 1);
    }

    private AccessPathRunner runner(Store store, Answers answers, int parallel) {
        AccessPathEngine engine = new AccessPathEngine() {
            @Override public String source() {
                return "TUFIN";
            }

            @Override public PathAnswer path(String sourceIp, String destinationIp, String service)
                    throws Failure, InterruptedException {
                asked.add(sourceIp);
                return answers.answer(sourceIp);
            }
        };
        return new AccessPathRunner(store, settings -> engine, () -> SourceTypes.NONE,
                Clock.fixed(Instant.parse("2026-12-23T10:00:00Z"), ZoneOffset.UTC), parallel);
    }

    @Test
    void aFailedPairStaysUnknownAndTheOthersAreStillAsked() {
        Store store = new Store();
        runner(store, source -> {
            if (source.equals("192.0.2.2")) throw new AccessPathEngine.Failure("TIMEOUT", false);
            return OPEN;
        }).runOnce();
        assertEquals(List.of("192.0.2.1", "192.0.2.2", "192.0.2.3"), asked);
        assertEquals("FAILED", store.saved.get(2).state());
        assertEquals("UNKNOWN", store.saved.get(2).verdict());
        assertEquals("TIMEOUT", store.saved.get(2).failureCode());
        assertEquals("OPEN_ROUTE", store.saved.get(1).verdict());
        assertEquals(1, store.saved.get(1).rules().size());
        assertEquals(List.of("DONE"), store.finished);
    }

    @Test
    void aCancelStopsBeforeTheNextPairAndAResumeSkipsFinishedPairs() {
        Store store = new Store();
        store.proceedsLeft = 1;
        AccessPathRunner runner = runner(store, source -> OPEN);
        runner.runOnce();
        assertEquals(List.of("192.0.2.1"), asked);
        assertEquals(List.of("CANCELLED"), store.finished);
        store.proceedsLeft = Integer.MAX_VALUE;
        runner.runOnce();
        assertEquals(List.of("192.0.2.1", "192.0.2.2", "192.0.2.3"), asked);
        assertEquals(List.of("CANCELLED", "DONE"), store.finished);
    }

    @Test
    void aRefusedCredentialEndsTheRun() {
        Store store = new Store();
        runner(store, source -> {
            throw new AccessPathEngine.Failure("AUTH_REFUSED", true);
        }).runOnce();
        assertEquals(1, asked.size());
        assertEquals(List.of("FAILED:AUTH_REFUSED"), store.finished);
    }

    @Test
    void aSwitchedOffConnectionAsksNothing() {
        Store store = new Store();
        store.settings = new AccessPathStore.Settings("tufin.example", 443, false, "cred-1", Instant.EPOCH);
        runner(store, source -> OPEN).runOnce();
        assertTrue(asked.isEmpty());
        assertEquals(List.of("FAILED:TUFIN_DISABLED"), store.finished);
    }

    @Test
    void theFirstPairIsAskedAloneAndThenFourAtATime() {
        Store store = new Store();
        store.size = 9;
        var inFlight = new java.util.concurrent.atomic.AtomicInteger();
        var most = new java.util.concurrent.atomic.AtomicInteger();
        var four = new java.util.concurrent.CyclicBarrier(4);
        runner(store, source -> {
            int now = inFlight.incrementAndGet();
            most.accumulateAndGet(now, Math::max);
            try {
                if (source.equals("192.0.2.1")) assertEquals(List.of("192.0.2.1"), List.copyOf(asked));
                else four.await(20, java.util.concurrent.TimeUnit.SECONDS);
            } catch (java.util.concurrent.BrokenBarrierException | java.util.concurrent.TimeoutException notTogether) {
                throw new AccessPathEngine.Failure("NOT_TOGETHER", false);
            } finally {
                inFlight.decrementAndGet();
            }
            return OPEN;
        }, 4).runOnce();
        assertEquals(4, most.get());
        assertEquals(9, store.saved.size());
        assertTrue(store.saved.values().stream().allMatch(p -> p.state().equals("DONE")));
        assertEquals(List.of("DONE"), store.finished);
    }

    @Test
    void aRefusedLoginIsSentOnceAndACancelEndsAParallelRunOnce() {
        Store refused = new Store();
        refused.size = 9;
        runner(refused, source -> {
            throw new AccessPathEngine.Failure("AUTH_REFUSED", true);
        }, 4).runOnce();
        assertEquals(1, asked.size());
        assertEquals(List.of("FAILED:AUTH_REFUSED"), refused.finished);
        asked.clear();
        Store cancelled = new Store();
        cancelled.size = 9;
        cancelled.proceedsLeft = 3;
        runner(cancelled, source -> OPEN, 4).runOnce();
        assertEquals(3, cancelled.saved.size());
        assertEquals(List.of("CANCELLED"), cancelled.finished);
    }

    @Test
    void theNumberOfParallelPairsCanOnlyBeLowered() {
        assertEquals(4, AccessPathRunner.parallel(null));
        assertEquals(1, AccessPathRunner.parallel("1"));
        assertEquals(4, AccessPathRunner.parallel("12"));
        assertEquals(1, AccessPathRunner.parallel("0"));
        assertEquals(4, AccessPathRunner.parallel("x"));
    }
}

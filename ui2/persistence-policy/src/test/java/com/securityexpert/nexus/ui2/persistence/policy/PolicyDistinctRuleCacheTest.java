package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.policy.PolicyDistinctRules;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import org.junit.jupiter.api.Test;

/**
 * The distinct-rule summary is counted off the request path, once per set of snapshot versions: a request never waits, the first
 * answer is NOT_COUNTED_YET, the last good summary keeps its own time, and a failed pass is retried at the next version change only.
 */
class PolicyDistinctRuleCacheTest {
    static final Instant AT = Instant.parse("2026-12-10T08:00:00Z");
    final Queue<Runnable> queued = new ArrayDeque<>();
    final List<Instant> passTimes = new ArrayList<>();
    boolean failing;
    int rules = 1;
    Instant now = AT;
    final PolicyDistinctRuleCache cache = new PolicyDistinctRuleCache(countedAt -> {
        passTimes.add(countedAt);
        if (failing) throw new IllegalStateException("PASS_FAILED");
        var counter = new PolicyDistinctRules.Counter();
        counter.add("src-1", "CP", "L", "CP access layer", "u1", rules);
        return counter.finish(countedAt);
    }, queued::add, new Clock() {
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    });

    void drain() { while (!queued.isEmpty()) queued.remove().run(); }

    @Test void theFirstRequestAnswersNotCountedYetAndNeverWaitsForThePass() {
        assertEquals(PolicyDistinctRules.State.NOT_COUNTED_YET, cache.answer().state());
        cache.want("v1");
        assertEquals(1, queued.size(), "the pass is only queued");
        assertEquals(PolicyDistinctRules.State.NOT_COUNTED_YET, cache.answer().state());
        assertTrue(passTimes.isEmpty());
        drain();
        var answer = cache.answer();
        assertEquals(PolicyDistinctRules.State.COUNTED, answer.state());
        assertFalse(answer.stale());
        assertEquals(1, answer.summary().entries().size());
    }

    @Test void thePassTakesItsTimeFromTheCallersClock() {
        now = Instant.parse("2026-12-10T09:30:00Z");
        cache.want("v1");
        drain();
        assertEquals(List.of(now), passTimes);
        assertEquals(now, cache.answer().summary().countedAt());
    }

    @Test void theSameFingerprintIsNotRecountedAChangedOneIs() {
        cache.want("v1");
        drain();
        cache.want("v1");
        cache.want("v1");
        assertTrue(queued.isEmpty());
        assertEquals(1, passTimes.size());
        now = AT.plusSeconds(3600);
        rules = 5;
        cache.want("v2");
        // stale while revalidating: the old summary with its own time
        var meanwhile = cache.answer();
        assertTrue(meanwhile.stale());
        assertEquals(AT, meanwhile.summary().countedAt());
        assertEquals(1, meanwhile.summary().entries().get(0).stored());
        drain();
        assertEquals(2, passTimes.size());
        var fresh = cache.answer();
        assertFalse(fresh.stale());
        assertEquals(AT.plusSeconds(3600), fresh.summary().countedAt());
        assertEquals(5, fresh.summary().entries().get(0).stored());
    }

    @Test void aFingerprintThatChangesWhileAPassRunsIsCountedRightAfter() {
        cache.want("v1");
        var running = queued.remove();
        cache.want("v2");
        assertTrue(queued.isEmpty(), "one pass at a time");
        running.run();
        assertEquals(1, queued.size(), "the newer set is counted as soon as the running pass ends");
        drain();
        assertEquals(2, passTimes.size());
        assertFalse(cache.answer().stale());
    }

    @Test void aFailedPassWithNothingCountedAnswersUnknownWithAReasonAndIsRetriedOnlyAtTheNextVersion() {
        failing = true;
        cache.want("v1");
        drain();
        var answer = cache.answer();
        assertEquals(PolicyDistinctRules.State.UNKNOWN, answer.state());
        assertEquals(PolicyDistinctRules.COUNT_FAILED, answer.reason());
        assertNull(answer.summary());
        cache.want("v1");
        assertTrue(queued.isEmpty(), "the same versions are not retried on every request");
        failing = false;
        cache.want("v2");
        drain();
        assertEquals(PolicyDistinctRules.State.COUNTED, cache.answer().state());
        assertEquals(2, passTimes.size());
    }

    @Test void aFailedPassKeepsTheLastGoodSummaryWithItsTimeAndSaysTheRecountFailed() {
        cache.want("v1");
        drain();
        failing = true;
        now = AT.plusSeconds(7200);
        cache.want("v2");
        drain();
        var answer = cache.answer();
        assertEquals(PolicyDistinctRules.State.COUNTED, answer.state());
        assertEquals(AT, answer.summary().countedAt(), "the age of the evidence is that of the last good pass");
        assertTrue(answer.stale());
        assertTrue(answer.lastPassFailed());
    }

    @Test void aRefusedExecutorLeavesTheCacheAbleToTryAgain() {
        var refusing = new PolicyDistinctRuleCache(countedAt -> new PolicyDistinctRules.Counter().finish(countedAt),
            task -> { throw new java.util.concurrent.RejectedExecutionException("full"); }, Clock.fixed(AT, ZoneOffset.UTC));
        refusing.want("v1");
        refusing.want("v1");
        assertEquals(PolicyDistinctRules.State.NOT_COUNTED_YET, refusing.answer().state());
    }
}

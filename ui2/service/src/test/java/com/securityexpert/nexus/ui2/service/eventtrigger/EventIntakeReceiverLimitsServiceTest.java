package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeLimitStore.LimitRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.Limits;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.Refusal;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.Source;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService.WriteResult;

/**
 * The receiver's rate caps: tighten-only (every value from 1 up to the shipped value), absent keys keep their stored value, a
 * same-value write stores nothing, a lowering write warns and is never refused, the live receiver follows at once, and an
 * unreadable store leaves the receiver on the shipped values.
 */
class EventIntakeReceiverLimitsServiceTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);
    private static final String ACTOR = "actor-synthetic";
    private static final String REASON = "tighten during the pilot";

    private final InMemoryEventIntakeLimitStore store = new InMemoryEventIntakeLimitStore();
    private final List<DirectSyslogReceiverRuntime> runtimes = new ArrayList<>();

    @AfterEach
    void close() {
        runtimes.forEach(DirectSyslogReceiverRuntime::close);
    }

    private DirectSyslogReceiverRuntime runtime(boolean withKey) {
        byte[] key = withKey ? new byte[32] : null;
        if (withKey) new SecureRandom().nextBytes(key);
        var runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress());
        runtimes.add(runtime);
        return runtime;
    }

    private EventIntakeReceiverLimitsService service(DirectSyslogReceiverRuntime runtime) {
        return new EventIntakeReceiverLimitsService(store, runtime);
    }

    private static Map<String, Object> values(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    private static Limits effective(DirectSyslogReceiverRuntime runtime) {
        int[] v = runtime.effectiveRateLimits().orElseThrow();
        return new Limits(v[0], v[1], v[2], v[3]);
    }

    @Test
    void noRowMeansTheShippedValuesAndTheCeilingsAreTheShippedValues() {
        var runtime = runtime(true);
        var view = service(runtime).read();
        assertEquals(Source.DEFAULT, view.source());
        assertEquals(new Limits(50, 500, 2000, 2000), view.stored());
        assertEquals(Limits.defaults(), view.stored());
        assertEquals(Optional.of(new Limits(50, 500, 2000, 2000)), view.effective());
        assertNull(view.updatedAt());
    }

    @Test
    void aTighterWriteIsStoredAuditedAppliedAtOnceAndWarns() {
        var runtime = runtime(true);
        var service = service(runtime);
        WriteResult result = service.write(ACTOR, values("per_source_rate_per_sec", 5, "per_source_burst", 10), "  " + REASON + "  ");
        assertTrue(result.ok(), String.valueOf(result.refusal()));
        assertTrue(result.changed());
        assertEquals(EventIntakeReceiverLimitsService.LOWERING_WARNING, result.warning());
        assertEquals(Source.STORED, result.view().source());
        assertEquals(new Limits(5, 10, 2000, 2000), result.view().stored());
        assertEquals(List.of("event_intake_limits_set|actor-synthetic|5|10|2000|2000|" + REASON), store.calls);
        assertEquals(new Limits(5, 10, 2000, 2000), effective(runtime), "the live receiver follows without a restart");
        assertEquals(Optional.of(new Limits(5, 10, 2000, 2000)), result.view().effective());
    }

    @Test
    void absentKeysKeepTheirStoredValue() {
        var runtime = runtime(true);
        var service = service(runtime);
        service.write(ACTOR, values("per_source_rate_per_sec", 5, "global_burst", 300), REASON);
        WriteResult second = service.write(ACTOR, values("global_rate_per_sec", 100), REASON);
        assertTrue(second.ok());
        assertEquals(new Limits(5, 500, 100, 300), second.view().stored());
        assertEquals(new Limits(5, 500, 100, 300), effective(runtime));
    }

    @Test
    void raisingAValueBackTowardsTheCeilingIsAllowedWithoutAWarning() {
        var service = service(runtime(true));
        service.write(ACTOR, values("per_source_burst", 10), REASON);
        WriteResult raised = service.write(ACTOR, values("per_source_burst", 400), REASON);
        assertTrue(raised.ok());
        assertNull(raised.warning(), "a value that is not lower than the stored one carries no warning");
        assertEquals(400, raised.view().stored().perSourceBurst());
    }

    @Test
    void aSameValueWriteIsANoOpThatStoresAndAuditsNothing() {
        var runtime = runtime(true);
        var service = service(runtime);
        WriteResult atDefault = service.write(ACTOR, values("per_source_rate_per_sec", 50), REASON);
        assertTrue(atDefault.ok());
        assertFalse(atDefault.changed());
        assertTrue(store.calls.isEmpty(), "nothing is written while the stored values equal the shipped ones");
        service.write(ACTOR, values("per_source_rate_per_sec", 5), REASON);
        WriteResult same = service.write(ACTOR, values("per_source_rate_per_sec", 5), REASON);
        assertTrue(same.ok());
        assertFalse(same.changed());
        assertNull(same.warning());
        assertEquals(1, store.calls.size());
    }

    @Test
    void unknownKeyNonNumbersFractionsAndOutOfRangeValuesAreRefusedWithTheirKey() {
        var service = service(runtime(true));
        assertEquals(Refusal.LIMIT_UNKNOWN_KEY, service.write(ACTOR, values("per_source_rate", 5), REASON).refusal());
        assertEquals(Refusal.LIMIT_UNKNOWN_KEY, service.write(ACTOR, values("global_burst", 5, "queue_slots", 5), REASON).refusal());
        for (Object bad : new Object[] {"5", null, 5.5, true, List.of(5), Double.NaN, 1e30}) {
            WriteResult result = service.write(ACTOR, values("global_rate_per_sec", bad), REASON);
            assertEquals(Refusal.LIMIT_NOT_A_WHOLE_NUMBER, result.refusal(), String.valueOf(bad));
            assertEquals(EventIntakeReceiverLimitsService.Key.GLOBAL_RATE_PER_SEC, result.refusedKey());
        }
        assertEquals(Refusal.LIMIT_BELOW_MINIMUM, service.write(ACTOR, values("global_burst", 0), REASON).refusal());
        assertEquals(Refusal.LIMIT_BELOW_MINIMUM, service.write(ACTOR, values("global_burst", -3), REASON).refusal());
        assertEquals(Refusal.BODY_INVALID, service.write(ACTOR, values(), REASON).refusal());
        assertEquals(Refusal.BODY_INVALID, service.write(ACTOR, null, REASON).refusal());
        assertTrue(store.calls.isEmpty());
        assertTrue(service.write(ACTOR, values("global_rate_per_sec", 100.0), REASON).ok(), "a whole number written with a fraction part of zero");
    }

    @Test
    void everyValueAboveItsCeilingIsRefusedAndTheCeilingItselfIsAllowed() {
        var service = service(runtime(true));
        var expected = Map.of("per_source_rate_per_sec", 50, "per_source_burst", 500, "global_rate_per_sec", 2000, "global_burst", 2000);
        for (var entry : expected.entrySet()) {
            WriteResult above = service.write(ACTOR, values(entry.getKey(), entry.getValue() + 1), REASON);
            assertEquals(Refusal.LIMIT_ABOVE_CEILING, above.refusal(), entry.getKey());
            assertEquals(entry.getKey(), above.refusedKey().key());
            assertEquals(entry.getValue(), above.refusedKey().ceiling());
            assertTrue(service.write(ACTOR, values(entry.getKey(), entry.getValue()), REASON).ok(), entry.getKey() + " at its ceiling");
        }
        assertTrue(store.calls.isEmpty());
    }

    @Test
    void theReasonIsRequiredLikeTheListenerWrite() {
        var service = service(runtime(true));
        assertEquals(Refusal.REASON_TOO_SHORT, service.write(ACTOR, values("global_burst", 5), "short").refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.write(ACTOR, values("global_burst", 5), null).refusal());
        assertEquals(Refusal.REASON_TOO_SHORT, service.write(ACTOR, values("global_burst", 5), "   short  ").refusal());
        assertEquals(Refusal.REASON_TOO_LONG, service.write(ACTOR, values("global_burst", 5), "x".repeat(501)).refusal());
        assertTrue(service.write(ACTOR, values("global_burst", 5), "x".repeat(500)).ok());
    }

    @Test
    void aFailingStoreRefusesAWriteAndChangesNothing() {
        var runtime = runtime(true);
        var service = service(runtime);
        store.writeFailure = new IllegalStateException("db down");
        assertEquals(Refusal.STORE_UNAVAILABLE, service.write(ACTOR, values("global_burst", 5), REASON).refusal());
        assertEquals(Limits.defaults(), effective(runtime));
        store.writeFailure = null;
        store.readFailure = new IllegalStateException("db down");
        assertEquals(Refusal.STORE_UNAVAILABLE, service.write(ACTOR, values("global_burst", 5), REASON).refusal());
        assertEquals(Limits.defaults(), effective(runtime));
    }

    @Test
    void aFailingReadFallsBackToTheShippedValuesAndTheReceiverKeepsRunning() {
        var runtime = runtime(true);
        var service = service(runtime);
        store.row = new LimitRow(5, 10, 100, 200, REASON, ACTOR, InMemoryEventIntakeLimitStore.AT);
        assertTrue(service.sync());
        assertEquals(new Limits(5, 10, 100, 200), effective(runtime), "the stored caps are applied at start");

        store.readFailure = new IllegalStateException("db down");
        assertFalse(service.sync(), "the pass reports that the store was not readable");
        assertEquals(Limits.defaults(), effective(runtime), "an unreadable table means the shipped values");
        assertEquals(Source.UNKNOWN, service.read().source(), "and the read says UNKNOWN, never a default it did not read");
        assertNull(service.read().stored());

        store.readFailure = null;
        assertTrue(service.sync());
        assertEquals(new Limits(5, 10, 100, 200), effective(runtime), "the next successful pass follows the stored value again");
    }

    @Test
    void theSyncIsANoOpWhenTheCapsAreAlreadyInForceSoThePeriodicPassNeverRefillsTheBuckets() {
        var runtime = runtime(true);
        var service = service(runtime);
        store.row = new LimitRow(5, 10, 100, 200, REASON, ACTOR, InMemoryEventIntakeLimitStore.AT);
        service.sync();
        assertTrue(runtime.applyRateLimits(5, 10, 100, 200));
        assertEquals(new Limits(5, 10, 100, 200), effective(runtime));
    }

    @Test
    void aPodWithoutAReceiverStillStoresAndReadsAndShowsNoEffectiveValues() {
        var runtime = runtime(false);
        var service = service(runtime);
        assertEquals(Optional.empty(), service.read().effective());
        WriteResult result = service.write(ACTOR, values("per_source_burst", 20), REASON);
        assertTrue(result.ok());
        assertEquals(Optional.empty(), result.view().effective());
        assertEquals(20, service.read().stored().perSourceBurst());
        assertTrue(service.sync(), "no receiver is not a read failure");
    }
}

package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

/** The stage gate (design 2026-12-18 section 3.4): PASS only when every check passed; a hold wins over an unknown. */
class PolicyCleanupGateTest {
    private static final Instant OBSERVED = Instant.parse("2026-12-01T00:00:00Z");
    private static final PolicyCleanupGate.Pin PIN = new PolicyCleanupGate.Pin("rule", "objects", false, 5L, "2026-08-01T00:00:00Z");

    private static PolicyCleanupGate.Current current(int days, Boolean enabled, Long hits, String lastHit, boolean targetMissing,
            String vendor) {
        return new PolicyCleanupGate.Current(true, OBSERVED.plus(Duration.ofDays(days)), true, false, enabled, "rule", "objects", hits,
                lastHit, targetMissing, vendor);
    }

    private static PolicyCleanupGate.Result gate(PolicyCleanupGate.Current current) {
        return PolicyCleanupGate.evaluate("DISABLE_OBSERVED", OBSERVED, 7, PIN, current);
    }

    private static void is(String result, String reason, PolicyCleanupGate.Result actual) {
        assertEquals(result, actual.result(), actual.toString());
        assertEquals(reason, actual.reason(), actual.toString());
    }

    @Test
    void everyCheckMustPass() {
        is("PASS", null, gate(current(7, false, 5L, "2026-08-01T00:00:00Z", false, "CP")));
        is("HOLD", "WAITING_PERIOD", gate(current(6, false, 5L, null, false, "CP")));
        is("HOLD", "NEW_HITS", gate(current(8, false, 6L, null, false, "CP")));
        is("HOLD", "NEW_HITS", gate(current(8, false, 5L, "2026-12-02T00:00:00Z", false, "CP")));
        is("HOLD", "RE_ENABLED", gate(current(8, true, 5L, null, false, "CP")));
        is("UNKNOWN", "NO_COUNTER", gate(current(8, false, null, null, false, "CP")));
        is("UNKNOWN", "UNREADABLE_LAST_HIT", gate(current(8, false, 5L, "last week", false, "CP")));
        is("UNKNOWN", "TARGET_NOT_ANSWERED", gate(current(8, false, 5L, null, true, "PAN")));
        is("UNKNOWN", "COUNTER_RESET_POSSIBLE", gate(current(8, false, 1L, null, false, "PAN")));
    }

    @Test
    void aLowerCheckPointCountIsNotedAndIsNotAReset() {
        var result = gate(current(8, false, 1L, null, false, "CP"));
        is("PASS", null, result);
        assertEquals("COUNT_DECREASED", result.note());
        assertEquals(OBSERVED.plus(Duration.ofDays(7)), result.earliestNextStage());
    }

    @Test
    void nothingIsConcludedWithoutAnObservationACompleteCollectionOrTheRule() {
        var now = current(8, false, 5L, null, false, "CP");
        is("HOLD", "NOT_OBSERVED_YET", PolicyCleanupGate.evaluate("PENDING", null, 7, null, now));
        is("HOLD", "DRIFTED", PolicyCleanupGate.evaluate("DRIFTED", OBSERVED, 7, PIN, now));
        is("UNKNOWN", "NO_OBSERVATION_PIN", PolicyCleanupGate.evaluate("DISABLE_OBSERVED", OBSERVED, 7, null, now));
        is("HOLD", "CHANGED_BEYOND_DISABLE", PolicyCleanupGate.evaluate("DISABLE_OBSERVED", OBSERVED, 7,
                new PolicyCleanupGate.Pin("rule", "objects", true, 5L, null), now));
        is("UNKNOWN", "INCOMPLETE_COLLECTION", gate(new PolicyCleanupGate.Current(false, OBSERVED, false, false, null, null, null,
                null, null, false, "CP")));
        is("HOLD", "ALREADY_REMOVED", gate(new PolicyCleanupGate.Current(true, OBSERVED, false, false, null, null, null, null, null,
                false, "CP")));
    }
}

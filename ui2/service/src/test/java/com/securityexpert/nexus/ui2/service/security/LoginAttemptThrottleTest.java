package com.securityexpert.nexus.ui2.service.security;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;

import org.junit.jupiter.api.Test;

/** M-13 (2026-12-15): at the tracked-entry cap the oldest entries are evicted; nobody is refused for the table's sake. */
class LoginAttemptThrottleTest {

    private static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");

    @Test
    void aFullTableAdmitsANewSourceAndIdentityByEvictingTheOldest() {
        var throttle = new LoginAttemptThrottle(3);
        for (int i = 1; i <= 3; i++) assertTrue(throttle.admit("source-" + i, "identity-" + i, NOW));
        // The table is full: the old behaviour refused this login, and every other new one, until entries expired.
        assertTrue(throttle.admit("source-4", "identity-4", NOW));
        assertTrue(throttle.admit("source-5", "identity-5", NOW));
        assertTrue(throttle.admit("source-6", "identity-6", NOW));
    }

    @Test
    void aFloodOfManySourcesNeverLocksOutALaterLegitimateLogin() {
        var throttle = new LoginAttemptThrottle(50);
        for (int i = 0; i < 5_000; i++) assertTrue(throttle.admit("flood-source-" + i, "flood-identity-" + i, NOW), "flood " + i);
        assertTrue(throttle.admit("operator-source", "operator-identity", NOW));
    }

    @Test
    void theNewestEntriesAreKeptSoTheirLimitsStillApplyAfterEviction() {
        var throttle = new LoginAttemptThrottle(3);
        for (int i = 1; i <= 3; i++) assertTrue(throttle.admit("source-" + i, "identity-" + i, NOW));
        for (int i = 0; i < 5; i++) assertTrue(throttle.admit("source-4", "identity-4", NOW), "attempt " + i);
        assertFalse(throttle.admit("source-4", "identity-4", NOW), "five identity attempts is the ceiling");
        assertTrue(throttle.admit("source-9", "identity-9", NOW));
        assertFalse(throttle.admit("source-4", "identity-4", NOW), "an entry newer than the eviction point keeps its count");
    }

    @Test
    void anEvictedKeyStartsAgainAndATrackedKeyIsNotEvictedByItsOwnRepeatAttempts() {
        var throttle = new LoginAttemptThrottle(2);
        assertTrue(throttle.admit("source-a", "identity-a", NOW));
        assertTrue(throttle.admit("source-a", "identity-a", NOW));
        assertTrue(throttle.admit("source-a", "identity-a", NOW));
        assertTrue(throttle.admit("source-b", "identity-b", NOW));
        // identity-a was admitted three times and is still tracked (a repeat does not evict anything): two more reach 5.
        assertTrue(throttle.admit("source-a", "identity-a", NOW));
        assertTrue(throttle.admit("source-a", "identity-a", NOW));
        assertFalse(throttle.admit("source-a", "identity-a", NOW));
    }

    @Test
    void theSourceAndIdentityCeilingsAreUnchanged() {
        var throttle = new LoginAttemptThrottle();
        for (int i = 0; i < 10; i++) assertTrue(throttle.admit("source", "identity-" + i, NOW));
        assertFalse(throttle.admit("source", "identity-new", NOW), "ten per source per minute");
        assertTrue(throttle.admit("source", "identity-new", NOW.plusSeconds(60)));
    }

    @Test
    void aCapBelowOneIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new LoginAttemptThrottle(0));
    }
}

package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLiveness.LivenessInput;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLiveness.LivenessState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLiveness.MdsLogExporterHealth;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLiveness.SilenceAssessment;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLiveness.TransportKind;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EventSourceLivenessTest {

    private static final Instant NOW = Instant.parse("2026-11-26T12:00:00Z");

    private final EventSourceLiveness classifier =
            new EventSourceLiveness(Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void classifiesAllSevenLivenessStates() {
        // 1. NOT_ENROLLED
        assertEquals(LivenessState.NOT_ENROLLED, classifier.classify(LivenessInput.notEnrolled(), NOW));

        // 2. CONNECTED (persistent TLS_MUTUAL, >= 1 open session, MDS healthy)
        var connected = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.CONNECTED, classifier.classify(connected, NOW));

        // 3. HEARTBEAT_OK (RELAY_HTTPS with fresh canary <= 15m)
        var hbOk = new LivenessInput(
                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minus(Duration.ofMinutes(10)),
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_OK, classifier.classify(hbOk, NOW));

        // 4. DISCONNECTED (TLS_MUTUAL with 0 sessions > 5m grace)
        var disconnected = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofMinutes(6)), null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.DISCONNECTED, classifier.classify(disconnected, NOW));

        // 5. HEARTBEAT_STALE (RELAY_HTTPS > 15m)
        var hbStale = new LivenessInput(
                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minus(Duration.ofMinutes(16)),
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(hbStale, NOW));

        // 6. PASSIVE_NO_HEARTBEAT (UDP_LEGACY or one-shot webhook without heartbeat)
        var passiveUdp = new LivenessInput(
                true, TransportKind.UDP_LEGACY, false, 0, null, null,
                MdsLogExporterHealth.NOT_APPLICABLE, false, false, false, false);
        assertEquals(LivenessState.PASSIVE_NO_HEARTBEAT, classifier.classify(passiveUdp, NOW));

        var passiveWebhook = new LivenessInput(
                true, TransportKind.WEBHOOK_ONE_SHOT, false, 0, null, null,
                MdsLogExporterHealth.NOT_APPLICABLE, false, false, false, false);
        assertEquals(LivenessState.PASSIVE_NO_HEARTBEAT, classifier.classify(passiveWebhook, NOW));

        // 7. DEGRADED
        var degraded = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null,
                MdsLogExporterHealth.HEALTHY, true, false, false, false);
        assertEquals(LivenessState.DEGRADED, classifier.classify(degraded, NOW));
    }

    @Test
    void degradedTakesPrecedenceForEveryDegradationCondition() {
        assertEquals(
                LivenessState.DEGRADED,
                classifier.classify(
                        new LivenessInput(
                                true, TransportKind.TLS_MUTUAL, false, 2, null, null,
                                MdsLogExporterHealth.HEALTHY, true, false, false, false),
                        NOW));
        assertEquals(
                LivenessState.DEGRADED,
                classifier.classify(
                        new LivenessInput(
                                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW,
                                MdsLogExporterHealth.HEALTHY, false, true, false, false),
                        NOW));
        assertEquals(
                LivenessState.DEGRADED,
                classifier.classify(
                        new LivenessInput(
                                true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofHours(1)), null,
                                MdsLogExporterHealth.STOPPED, false, false, true, false),
                        NOW));
        assertEquals(
                LivenessState.DEGRADED,
                classifier.classify(
                        new LivenessInput(
                                true, TransportKind.UDP_LEGACY, false, 0, null, null,
                                MdsLogExporterHealth.NOT_APPLICABLE, false, false, false, true),
                        NOW));
    }

    @Test
    void tlsMutualFiveMinuteReconnectGraceBoundary() {
        // Exactly 5 minutes disconnected -> still within grace (CONNECTED)
        var atGrace = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofMinutes(5)), null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.CONNECTED, classifier.classify(atGrace, NOW));

        // 5 minutes + 1 second -> DISCONNECTED
        var pastGrace = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 0,
                NOW.minus(Duration.ofMinutes(5)).minusSeconds(1), null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.DISCONNECTED, classifier.classify(pastGrace, NOW));

        // 0 sessions with unknown disconnectedSince -> fail-closed DISCONNECTED
        var unknownDisconnect = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 0, null, null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.DISCONNECTED, classifier.classify(unknownDisconnect, NOW));
    }

    @Test
    void relayFifteenMinuteHeartbeatBoundary() {
        // Exactly 15 minutes old -> HEARTBEAT_OK
        var atBoundary = new LivenessInput(
                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minus(Duration.ofMinutes(15)),
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_OK, classifier.classify(atBoundary, NOW));

        // 15 minutes + 1 second -> HEARTBEAT_STALE
        var pastBoundary = new LivenessInput(
                true, TransportKind.RELAY_HTTPS, true, 0, null,
                NOW.minus(Duration.ofMinutes(15)).minusSeconds(1),
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(pastBoundary, NOW));

        // Missing heartbeat -> HEARTBEAT_STALE
        var missingHb = new LivenessInput(
                true, TransportKind.RELAY_SYSLOG_HEARTBEAT, true, 0, null, null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(missingHb, NOW));
    }

    @ParameterizedTest
    @EnumSource(
            value = MdsLogExporterHealth.class,
            names = {"STOPPED", "STALE"})
    void unhealthyMdsLogExporterTransitionsToHeartbeatStale(MdsLogExporterHealth unhealthy) {
        // Even with an open TLS_MUTUAL session
        var tls = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null,
                unhealthy, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(tls, NOW));

        // Even with a fresh relay heartbeat
        var relay = new LivenessInput(
                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minusSeconds(30),
                unhealthy, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(relay, NOW));
    }

    @ParameterizedTest
    @EnumSource(LivenessState.class)
    void fourteenDaySilenceWordingNeverEmitsNoChangesAndClassifiesHealthAccurately(
            LivenessState livenessState) {
        Instant fourteenDaysAgo = NOW.minus(Duration.ofDays(14));
        var silent = classifier.evaluateSilence(livenessState, fourteenDaysAgo, NOW);

        assertTrue(silent.silent());
        assertEquals(14, silent.thresholdDays());
        assertEquals(14L, silent.silentDays());
        assertEquals("No policy-install events received for 14 days", silent.message());
        assertFalse(silent.message().toLowerCase(Locale.ROOT).contains("no changes"));

        if (livenessState == LivenessState.CONNECTED || livenessState == LivenessState.HEARTBEAT_OK) {
            assertTrue(silent.isHealthySilence());
            assertEquals(SilenceAssessment.HEALTHY_QUIET, silent.assessment());
        } else if (livenessState == LivenessState.PASSIVE_NO_HEARTBEAT
                || livenessState == LivenessState.NOT_ENROLLED) {
            assertFalse(silent.isHealthySilence());
            assertEquals(SilenceAssessment.UNMEASURABLE, silent.assessment());
        } else {
            assertFalse(silent.isHealthySilence());
            assertEquals(SilenceAssessment.UNHEALTHY_PIPELINE, silent.assessment());
        }

        // Recent event (13 days ago) is not silent and also never emits "no changes"
        var recent = classifier.evaluateSilence(livenessState, NOW.minus(Duration.ofDays(13)), NOW);
        assertFalse(recent.silent());
        assertFalse(recent.message().toLowerCase(Locale.ROOT).contains("no changes"));
    }

    @Test
    void missingMdsHealthIsUnreadableAndNeverHealthy() {
        var input = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null,
                null, false, false, false, false);
        assertEquals(MdsLogExporterHealth.UNREADABLE, input.mdsLogExporterHealth());
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(input, NOW));
    }

    @Test
    void missingLastChangeTimestampIsNotFabricatedSilence() {
        var s = classifier.evaluateSilence(LivenessState.CONNECTED, null, NOW);
        assertFalse(s.silent());
        assertFalse(s.isHealthySilence());
        assertEquals(SilenceAssessment.UNMEASURABLE, s.assessment());
    }

    @Test
    void recentEventIsNeverHealthySilence() {
        var s = classifier.evaluateSilence(LivenessState.CONNECTED, NOW.minusSeconds(60), NOW);
        assertFalse(s.silent());
        assertFalse(s.isHealthySilence());
    }

    @Test
    void operatorWindowsMoveTheBoundariesAndTheShippedOnesReproduceTodaysStates() {
        var hb20 = new LivenessInput(
                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minus(Duration.ofMinutes(20)),
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(hb20, NOW));
        assertEquals(LivenessState.HEARTBEAT_STALE, classifier.classify(hb20, NOW, EventLivenessWindows.SHIPPED));
        assertEquals(LivenessState.HEARTBEAT_OK, classifier.classify(hb20, NOW, new EventLivenessWindows(30, 5)));
        var gap3 = new LivenessInput(
                true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofMinutes(3)), null,
                MdsLogExporterHealth.HEALTHY, false, false, false, false);
        assertEquals(LivenessState.CONNECTED, classifier.classify(gap3, NOW));
        assertEquals(LivenessState.DISCONNECTED, classifier.classify(gap3, NOW, new EventLivenessWindows(15, 2)));
        assertEquals(java.time.Duration.ofMinutes(15), EventSourceLiveness.HEARTBEAT_THRESHOLD);
        assertEquals(java.time.Duration.ofMinutes(5), EventSourceLiveness.RECONNECT_GRACE);
    }
}

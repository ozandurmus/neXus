package com.securityexpert.nexus.ui2.service.eventintake.liveness;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.ActivityStatus;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.ActivitySummary;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.DegradationCounters;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.MdsExporterHealth;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.SourceSnapshot;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.TransportKind;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.UnitLiveness;
import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.VendorCoverage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EventPipelineLivenessEvaluatorTest {

    private static final Instant NOW = Instant.parse("2026-11-27T12:00:00Z");

    private final EventPipelineLivenessEvaluator evaluator = new EventPipelineLivenessEvaluator();

    @Test
    void unenrolledSourceEvaluatesToNotEnrolled() {
        assertEquals(
                EventPipelineLivenessState.NOT_ENROLLED,
                evaluator.evaluate(SourceSnapshot.notEnrolled(), NOW)
        );
    }

    @Test
    void tlsMutualConnectedAndReconnectGraceBoundary() {
        SourceSnapshot active = new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null,
                MdsExporterHealth.HEALTHY, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.CONNECTED, evaluator.evaluate(active, NOW));

        // Exactly 5 minutes disconnected stays CONNECTED within reconnect grace.
        SourceSnapshot atGraceBoundary = new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 0,
                NOW.minus(Duration.ofMinutes(5)), null,
                MdsExporterHealth.HEALTHY, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.CONNECTED, evaluator.evaluate(atGraceBoundary, NOW));

        // 5 minutes + 1 second disconnected transitions to DISCONNECTED.
        SourceSnapshot pastGraceBoundary = new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 0,
                NOW.minus(Duration.ofMinutes(5).plusSeconds(1)), null,
                MdsExporterHealth.HEALTHY, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.DISCONNECTED, evaluator.evaluate(pastGraceBoundary, NOW));

        // Never connected (openSessions == 0, disconnectedSince == null) -> DISCONNECTED.
        SourceSnapshot neverConnected = new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.DISCONNECTED, evaluator.evaluate(neverConnected, NOW));
    }

    @ParameterizedTest
    @EnumSource(value = TransportKind.class, names = {"RELAY_HTTPS", "SYSLOG_RELAY"})
    void relayHeartbeatFreshnessBoundary(TransportKind relayTransport) {
        // Exactly 15 minutes old -> HEARTBEAT_OK.
        SourceSnapshot atThreshold = new SourceSnapshot(
                true, relayTransport, true, 0, null,
                NOW.minus(Duration.ofMinutes(15)),
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.HEARTBEAT_OK, evaluator.evaluate(atThreshold, NOW));

        // 15 minutes + 1 second old -> HEARTBEAT_STALE.
        SourceSnapshot pastThreshold = new SourceSnapshot(
                true, relayTransport, true, 0, null,
                NOW.minus(Duration.ofMinutes(15).plusSeconds(1)),
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(pastThreshold, NOW));

        // No heartbeat ever received -> HEARTBEAT_STALE.
        SourceSnapshot missingHeartbeat = new SourceSnapshot(
                true, relayTransport, true, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(missingHeartbeat, NOW));
    }

    @ParameterizedTest
    @EnumSource(value = MdsExporterHealth.class, names = {"STOPPED", "STALE", "UNREADABLE"})
    void unhealthyMdsLogExporterForcesHeartbeatStale(MdsExporterHealth unhealthyExporter) {
        SourceSnapshot tlsSource = new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 2, null, null,
                unhealthyExporter, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(tlsSource, NOW));

        SourceSnapshot relaySource = new SourceSnapshot(
                true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minusSeconds(30),
                unhealthyExporter, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(relaySource, NOW));
    }

    @Test
    void passiveTransportsWithoutHeartbeatEvaluateToPassiveNoHeartbeat() {
        SourceSnapshot oneShotWebhook = new SourceSnapshot(
                true, TransportKind.ONE_SHOT_WEBHOOK, false, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT, evaluator.evaluate(oneShotWebhook, NOW));

        SourceSnapshot udpLegacy = new SourceSnapshot(
                true, TransportKind.UDP_LEGACY, false, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT, evaluator.evaluate(udpLegacy, NOW));

        SourceSnapshot relayWithoutHeartbeat = new SourceSnapshot(
                true, TransportKind.RELAY_HTTPS, false, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO
        );
        assertEquals(EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT, evaluator.evaluate(relayWithoutHeartbeat, NOW));
    }

    @Test
    void anySevenDayDegradationCounterForcesDegradedOverHealthyStates() {
        List<DegradationCounters> nonZeroCounters = List.of(
                new DegradationCounters(1, 0, 0, 0, 0, 0),
                new DegradationCounters(0, 1, 0, 0, 0, 0),
                new DegradationCounters(0, 0, 1, 0, 0, 0),
                new DegradationCounters(0, 0, 0, 1, 0, 0),
                new DegradationCounters(0, 0, 0, 0, 1, 0),
                new DegradationCounters(0, 0, 0, 0, 0, 1)
        );

        for (DegradationCounters counters : nonZeroCounters) {
            SourceSnapshot tlsHealthy = new SourceSnapshot(
                    true, TransportKind.TLS_MUTUAL, false, 1, null, null,
                    MdsExporterHealth.HEALTHY, counters
            );
            assertEquals(EventPipelineLivenessState.DEGRADED, evaluator.evaluate(tlsHealthy, NOW));

            SourceSnapshot relayHealthy = new SourceSnapshot(
                    true, TransportKind.RELAY_HTTPS, true, 0, null, NOW.minusSeconds(10),
                    MdsExporterHealth.HEALTHY, counters
            );
            assertEquals(EventPipelineLivenessState.DEGRADED, evaluator.evaluate(relayHealthy, NOW));
        }
    }

    @ParameterizedTest
    @EnumSource(EventPipelineLivenessState.class)
    void noChangeEventsWordingDecoupledAcrossAllSevenLivenessStates(EventPipelineLivenessState state) {
        Instant fifteenDaysAgo = NOW.minus(Duration.ofDays(15));
        ActivitySummary quietSummary = evaluator.evaluateActivity(state, fifteenDaysAgo, NOW);

        assertFalse(
                quietSummary.operatorMessage().toLowerCase(Locale.ROOT).contains("no changes"),
                "Wording must never claim 'no changes' for state " + state
        );

        if (state == EventPipelineLivenessState.CONNECTED || state == EventPipelineLivenessState.HEARTBEAT_OK) {
            assertEquals(ActivityStatus.NO_CHANGE_EVENTS_N_DAYS, quietSummary.status());
            assertTrue(quietSummary.informationalOnly());
            assertEquals("No policy-install events received for 14 days", quietSummary.operatorMessage());

            ActivitySummary recentSummary = evaluator.evaluateActivity(state, NOW.minus(Duration.ofDays(3)), NOW);
            assertEquals(ActivityStatus.RECENT_EVENTS, recentSummary.status());
            assertTrue(recentSummary.informationalOnly());
        } else {
            assertEquals(ActivityStatus.LIVENESS_UNVERIFIED, quietSummary.status());
            assertFalse(quietSummary.informationalOnly());
        }
    }

    @Test
    void nullHealthOrCountersAreRejected() {
        org.junit.jupiter.api.Assertions.assertThrows(NullPointerException.class, () -> new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null, null, DegradationCounters.ZERO));
        org.junit.jupiter.api.Assertions.assertThrows(NullPointerException.class, () -> new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 1, null, null, MdsExporterHealth.HEALTHY, null));
    }

    @Test
    void degradationDoesNotMaskLiveOutages() {
        DegradationCounters some = new DegradationCounters(0, 1, 0, 0, 0, 0);
        assertEquals(EventPipelineLivenessState.DISCONNECTED, evaluator.evaluate(new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 0, null, null, MdsExporterHealth.HEALTHY, some), NOW));
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(new SourceSnapshot(
                true, TransportKind.RELAY_HTTPS, true, 0, null, null, MdsExporterHealth.HEALTHY, some), NOW));
    }

    @ParameterizedTest
    @EnumSource(value = TransportKind.class)
    void unhealthyMdsExporterIsReportedOnEveryTransport(TransportKind transport) {
        SourceSnapshot s = new SourceSnapshot(
                true, transport, false, 1, null, null, MdsExporterHealth.STOPPED, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(s, NOW));
    }

    @Test
    void futureDisconnectedSinceFailsClosed() {
        SourceSnapshot s = new SourceSnapshot(
                true, TransportKind.TLS_MUTUAL, false, 0, NOW.plusSeconds(60), null,
                MdsExporterHealth.HEALTHY, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.DISCONNECTED, evaluator.evaluate(s, NOW));
    }

    @Test
    void missingOrFutureLastEventTimeMakesNoSilenceClaim() {
        for (Instant bad : new Instant[] {null, NOW.plusSeconds(3600)}) {
            ActivitySummary healthy = evaluator.evaluateActivity(EventPipelineLivenessState.CONNECTED, bad, NOW);
            assertEquals(ActivityStatus.EVENT_TIME_UNKNOWN, healthy.status());
            assertEquals(null, healthy.daysSinceLastEvent());
            assertFalse(healthy.operatorMessage().contains("received for"));
            assertFalse(healthy.informationalOnly());
            ActivitySummary down = evaluator.evaluateActivity(EventPipelineLivenessState.DISCONNECTED, bad, NOW);
            assertEquals(ActivityStatus.LIVENESS_UNVERIFIED, down.status());
            assertFalse(down.operatorMessage().contains("received for"));
            assertFalse(down.informationalOnly());
        }
    }

    @Test
    void connectedWithPastLastEventTimeStaysInformationalOk() {
        ActivitySummary recent = evaluator.evaluateActivity(
                EventPipelineLivenessState.CONNECTED, NOW.minus(Duration.ofDays(1)), NOW);
        assertEquals(ActivityStatus.RECENT_EVENTS, recent.status());
        assertTrue(recent.informationalOnly());
    }

    @Test
    void fleetCoverageCountsHealthyOverTotalPerVendor() {
        List<UnitLiveness> units = List.of(
                new UnitLiveness("checkpoint", EventPipelineLivenessState.CONNECTED),
                new UnitLiveness("checkpoint", EventPipelineLivenessState.HEARTBEAT_OK),
                new UnitLiveness("checkpoint", EventPipelineLivenessState.DISCONNECTED),
                new UnitLiveness("checkpoint", EventPipelineLivenessState.HEARTBEAT_STALE),
                new UnitLiveness("checkpoint", EventPipelineLivenessState.DEGRADED),
                new UnitLiveness("paloalto", EventPipelineLivenessState.HEARTBEAT_OK),
                new UnitLiveness("paloalto", EventPipelineLivenessState.NOT_ENROLLED),
                new UnitLiveness("cisco_asa", EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT)
        );

        Map<String, VendorCoverage> coverage = evaluator.summarizeFleetCoverage(units);

        assertEquals(3, coverage.size());
        assertEquals(new VendorCoverage("checkpoint", 2, 5), coverage.get("checkpoint"));
        assertEquals(new VendorCoverage("paloalto", 1, 2), coverage.get("paloalto"));
        assertEquals(new VendorCoverage("cisco_asa", 0, 1), coverage.get("cisco_asa"));
    }

    private static final EventLivenessWindows THIRTY_MINUTES = new EventLivenessWindows(30, 5);
    private static final EventLivenessWindows TWO_MINUTE_GRACE = new EventLivenessWindows(15, 2);

    @Test
    void theShippedWindowsGiveTodaysStatesAndTheConstantsAreTheirDefaults() {
        assertEquals(Duration.ofMinutes(15), EventPipelineLivenessEvaluator.HEARTBEAT_FRESHNESS_THRESHOLD);
        assertEquals(Duration.ofMinutes(5), EventPipelineLivenessEvaluator.RECONNECT_GRACE);
        SourceSnapshot relay20 = new SourceSnapshot(true, TransportKind.RELAY_HTTPS, true, 0, null,
                NOW.minus(Duration.ofMinutes(20)), MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(relay20, NOW));
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(relay20, NOW, EventLivenessWindows.SHIPPED));
        SourceSnapshot tls3 = new SourceSnapshot(true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofMinutes(3)), null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.CONNECTED, evaluator.evaluate(tls3, NOW));
        assertEquals(EventPipelineLivenessState.CONNECTED, evaluator.evaluate(tls3, NOW, EventLivenessWindows.SHIPPED));
    }

    @Test
    void aThirtyMinuteWindowTurnsATwentyMinuteOldHeartbeatFromStaleToOk() {
        SourceSnapshot relay20 = new SourceSnapshot(true, TransportKind.SYSLOG_RELAY, true, 0, null,
                NOW.minus(Duration.ofMinutes(20)), MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.HEARTBEAT_OK, evaluator.evaluate(relay20, NOW, THIRTY_MINUTES));
        SourceSnapshot relay31 = new SourceSnapshot(true, TransportKind.SYSLOG_RELAY, true, 0, null,
                NOW.minus(Duration.ofMinutes(31)), MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.HEARTBEAT_STALE, evaluator.evaluate(relay31, NOW, THIRTY_MINUTES));
    }

    @Test
    void aTwoMinuteGraceTurnsAThreeMinuteGapIntoDisconnected() {
        SourceSnapshot tls3 = new SourceSnapshot(true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofMinutes(3)), null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.DISCONNECTED, evaluator.evaluate(tls3, NOW, TWO_MINUTE_GRACE));
        SourceSnapshot tls8 = new SourceSnapshot(true, TransportKind.TLS_MUTUAL, false, 0, NOW.minus(Duration.ofMinutes(8)), null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationCounters.ZERO);
        assertEquals(EventPipelineLivenessState.CONNECTED, evaluator.evaluate(tls8, NOW, new EventLivenessWindows(15, 10)));
    }
}

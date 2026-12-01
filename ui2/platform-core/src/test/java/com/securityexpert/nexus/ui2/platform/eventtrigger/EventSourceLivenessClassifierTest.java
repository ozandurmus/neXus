package com.securityexpert.nexus.ui2.platform.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.ChangeActivityAssessment;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.ChangeActivityCode;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.DegradationSignals;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.LivenessInput;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.LivenessState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.MdsExporterHealth;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.SourceMode;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EventSourceLivenessClassifierTest {

    private static final Instant NOW = Instant.parse("2026-11-26T12:00:00Z");

    @Test
    void classifiesAllSevenOrthogonalLivenessStates() {
        assertEquals(LivenessState.NOT_ENROLLED,
                EventSourceLivenessClassifier.classify(LivenessInput.notEnrolled(), NOW));

        LivenessInput connected = new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 1, null, null,
                MdsExporterHealth.HEALTHY, DegradationSignals.NONE);
        assertEquals(LivenessState.CONNECTED, EventSourceLivenessClassifier.classify(connected, NOW));

        LivenessInput heartbeatOk = new LivenessInput(
                true, SourceMode.HEARTBEAT_RELAY, 0, null, NOW.minus(Duration.ofMinutes(5)),
                MdsExporterHealth.NOT_APPLICABLE, DegradationSignals.NONE);
        assertEquals(LivenessState.HEARTBEAT_OK, EventSourceLivenessClassifier.classify(heartbeatOk, NOW));

        LivenessInput disconnected = new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 0, NOW.minus(Duration.ofMinutes(6)), null,
                MdsExporterHealth.HEALTHY, DegradationSignals.NONE);
        assertEquals(LivenessState.DISCONNECTED, EventSourceLivenessClassifier.classify(disconnected, NOW));

        LivenessInput heartbeatStale = new LivenessInput(
                true, SourceMode.HEARTBEAT_RELAY, 0, null, NOW.minus(Duration.ofMinutes(16)),
                MdsExporterHealth.NOT_APPLICABLE, DegradationSignals.NONE);
        assertEquals(LivenessState.HEARTBEAT_STALE, EventSourceLivenessClassifier.classify(heartbeatStale, NOW));

        LivenessInput passive = new LivenessInput(
                true, SourceMode.PASSIVE_NO_HEARTBEAT, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, DegradationSignals.NONE);
        assertEquals(LivenessState.PASSIVE_NO_HEARTBEAT, EventSourceLivenessClassifier.classify(passive, NOW));

        LivenessInput degraded = new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 1, null, null,
                MdsExporterHealth.HEALTHY, new DegradationSignals(false, true, false, false));
        assertEquals(LivenessState.DEGRADED, EventSourceLivenessClassifier.classify(degraded, NOW));
    }

    @Test
    void fiveMinuteDisconnectGraceBoundary() {
        LivenessInput atExactlyFiveMin = new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 0, NOW.minus(Duration.ofMinutes(5)), null,
                MdsExporterHealth.HEALTHY, DegradationSignals.NONE);
        assertEquals(LivenessState.CONNECTED, EventSourceLivenessClassifier.classify(atExactlyFiveMin, NOW));

        LivenessInput pastFiveMin = new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 0, NOW.minus(Duration.ofMinutes(5)).minusSeconds(1), null,
                MdsExporterHealth.HEALTHY, DegradationSignals.NONE);
        assertEquals(LivenessState.DISCONNECTED, EventSourceLivenessClassifier.classify(pastFiveMin, NOW));

        LivenessInput neverConnected = new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 0, null, null,
                MdsExporterHealth.HEALTHY, DegradationSignals.NONE);
        assertEquals(LivenessState.DISCONNECTED, EventSourceLivenessClassifier.classify(neverConnected, NOW));
    }

    @Test
    void fifteenMinuteHeartbeatStaleThresholdAndMdsExporterHealth() {
        LivenessInput atExactlyFifteenMin = new LivenessInput(
                true, SourceMode.HEARTBEAT_RELAY, 0, null, NOW.minus(Duration.ofMinutes(15)),
                MdsExporterHealth.NOT_APPLICABLE, DegradationSignals.NONE);
        assertEquals(LivenessState.HEARTBEAT_OK, EventSourceLivenessClassifier.classify(atExactlyFifteenMin, NOW));

        LivenessInput pastFifteenMin = new LivenessInput(
                true, SourceMode.HEARTBEAT_RELAY, 0, null, NOW.minus(Duration.ofMinutes(15)).minusSeconds(1),
                MdsExporterHealth.NOT_APPLICABLE, DegradationSignals.NONE);
        assertEquals(LivenessState.HEARTBEAT_STALE, EventSourceLivenessClassifier.classify(pastFifteenMin, NOW));

        // Even with an open TLS session, an unhealthy MDS Log Exporter reports HEARTBEAT_STALE.
        for (MdsExporterHealth badHealth : new MdsExporterHealth[] {
                MdsExporterHealth.STOPPED, MdsExporterHealth.STALE, MdsExporterHealth.UNREADABLE }) {
            LivenessInput stalledExporter = new LivenessInput(
                    true, SourceMode.PERSISTENT_TLS_MUTUAL, 1, null, null,
                    badHealth, DegradationSignals.NONE);
            assertEquals(LivenessState.HEARTBEAT_STALE, EventSourceLivenessClassifier.classify(stalledExporter, NOW));
        }
    }

    @Test
    void degradedTakesPrecedenceOverEveryEnrolledLivenessState() {
        DegradationSignals floodFuse = new DegradationSignals(true, false, false, false);
        DegradationSignals identityProblem = new DegradationSignals(false, false, true, false);
        DegradationSignals missedEvent = new DegradationSignals(false, false, false, true);

        // Flood fuse closes the socket (0 sessions, past grace), yet MUST classify as DEGRADED.
        assertEquals(LivenessState.DEGRADED, EventSourceLivenessClassifier.classify(new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 0, NOW.minus(Duration.ofMinutes(20)), null,
                MdsExporterHealth.STOPPED, floodFuse), NOW));

        assertEquals(LivenessState.DEGRADED, EventSourceLivenessClassifier.classify(new LivenessInput(
                true, SourceMode.HEARTBEAT_RELAY, 0, null, NOW.minus(Duration.ofMinutes(1)),
                MdsExporterHealth.NOT_APPLICABLE, identityProblem), NOW));

        assertEquals(LivenessState.DEGRADED, EventSourceLivenessClassifier.classify(new LivenessInput(
                true, SourceMode.PASSIVE_NO_HEARTBEAT, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, missedEvent), NOW));

        // Unenrolled always stays NOT_ENROLLED.
        assertEquals(LivenessState.NOT_ENROLLED, EventSourceLivenessClassifier.classify(new LivenessInput(
                false, null, 0, null, null,
                MdsExporterHealth.NOT_APPLICABLE, floodFuse), NOW));
    }

    @Test
    void noChangeEventsFourteenDayRuleIsInformationalOnly() {
        ChangeActivityAssessment recent = EventSourceLivenessClassifier.classifyChangeActivity(
                LivenessState.CONNECTED, NOW.minus(Duration.ofDays(13)), NOW);
        assertEquals(ChangeActivityCode.RECENT_EVENTS, recent.code());
        assertTrue(recent.informationalOnly());
        assertTrue(recent.livenessVerified());

        ChangeActivityAssessment silentConnected = EventSourceLivenessClassifier.classifyChangeActivity(
                LivenessState.CONNECTED, NOW.minus(Duration.ofDays(14)), NOW);
        assertEquals(ChangeActivityCode.NO_CHANGE_EVENTS_N_DAYS, silentConnected.code());
        assertTrue(silentConnected.informationalOnly());
        assertTrue(silentConnected.livenessVerified());
        assertTrue(silentConnected.operatorMessage().startsWith("No policy-install events received for 14 days"));
    }

    @ParameterizedTest
    @EnumSource(value = LivenessState.class,
            names = {"DISCONNECTED", "HEARTBEAT_STALE", "PASSIVE_NO_HEARTBEAT", "DEGRADED", "NOT_ENROLLED"})
    void silenceWordingNeverClaimsNoChangesWhenLivenessIsNotHealthy(LivenessState unverifiedState) {
        ChangeActivityAssessment assessment = EventSourceLivenessClassifier.classifyChangeActivity(
                unverifiedState, NOW.minus(Duration.ofDays(21)), NOW);
        assertEquals(ChangeActivityCode.NO_CHANGE_EVENTS_N_DAYS, assessment.code());
        assertTrue(assessment.informationalOnly());
        assertFalse(assessment.livenessVerified());
        assertFalse(assessment.operatorMessage().toLowerCase(Locale.ROOT).contains("no changes"),
                "Wording must never claim 'no changes' when liveness is " + unverifiedState);
        assertTrue(assessment.operatorMessage().contains("No policy-install events received"));
        assertTrue(assessment.operatorMessage().contains(unverifiedState.name()));
    }

    @Test
    void missingEventHistoryIsUnknownNotFabricatedSilence() {
        ChangeActivityAssessment none = EventSourceLivenessClassifier.classifyChangeActivity(
                LivenessState.CONNECTED, null, NOW);
        assertEquals(ChangeActivityCode.NO_EVENT_HISTORY, none.code());
        assertFalse(none.operatorMessage().contains("14"));

        ChangeActivityAssessment young = EventSourceLivenessClassifier.classifyChangeActivity(
                LivenessState.CONNECTED, null, NOW, 14, NOW.minus(Duration.ofDays(2)));
        assertEquals(ChangeActivityCode.NO_EVENT_HISTORY, young.code());

        ChangeActivityAssessment old = EventSourceLivenessClassifier.classifyChangeActivity(
                LivenessState.CONNECTED, null, NOW, 14, NOW.minus(Duration.ofDays(20)));
        assertEquals(ChangeActivityCode.NO_CHANGE_EVENTS_N_DAYS, old.code());
        assertEquals(20L, old.daysSinceLastEvent());
    }

    @Test
    void missingExporterHealthOrDegradationInputFailsClosed() {
        assertThrows(NullPointerException.class, () -> new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 1, null, null, null, DegradationSignals.NONE));
        assertThrows(NullPointerException.class, () -> new LivenessInput(
                true, SourceMode.PERSISTENT_TLS_MUTUAL, 1, null, null, MdsExporterHealth.HEALTHY, null));
    }
}

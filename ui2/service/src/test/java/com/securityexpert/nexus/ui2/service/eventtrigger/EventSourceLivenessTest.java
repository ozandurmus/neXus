package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;
import static org.assertj.core.api.Assertions.assertThat;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.ExporterHealth;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class EventSourceLivenessTest {

    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");

    private static SourceStatus tls(Integer sessions, Instant noSessionSince, ExporterHealth exporter, Boolean degraded) {
        return new SourceStatus("src-1", "checkpoint", Transport.TLS_MUTUAL, sessions, noSessionSince, false, null,
                exporter, degraded, null);
    }

    private static SourceStatus relay(Transport transport, boolean heartbeat, Instant lastHeartbeat, Boolean degraded) {
        return new SourceStatus("src-2", "checkpoint", transport, null, null, heartbeat, lastHeartbeat,
                ExporterHealth.NOT_MONITORED, degraded, null);
    }

    @Test
    void openTlsSessionIsConnected() {
        assertThat(EventSourceLiveness.derive(tls(2, null, ExporterHealth.OK, false), NOW)).isEqualTo("CONNECTED");
        assertThat(EventSourceLiveness.derive(tls(1, null, ExporterHealth.NOT_MONITORED, null), NOW))
                .isEqualTo("CONNECTED");
    }

    @Test
    void unknownSessionCountIsUnknownNeverConnected() {
        assertThat(EventSourceLiveness.derive(tls(null, null, ExporterHealth.OK, false), NOW)).isEqualTo("UNKNOWN");
    }

    @Test
    void noSessionPastTheGraceIsDisconnectedAndInsideTheGraceIsUnknown() {
        assertThat(EventSourceLiveness.derive(
                tls(0, NOW.minus(Duration.ofMinutes(6)), ExporterHealth.OK, false), NOW)).isEqualTo("DISCONNECTED");
        assertThat(EventSourceLiveness.derive(
                tls(0, NOW.minus(Duration.ofMinutes(4)), ExporterHealth.OK, false), NOW)).isEqualTo("UNKNOWN");
        assertThat(EventSourceLiveness.derive(tls(0, null, ExporterHealth.OK, false), NOW)).isEqualTo("UNKNOWN");
    }

    @Test
    void unhealthyLogExporterWithAnOpenSessionIsHeartbeatStaleNeverConnected() {
        assertThat(EventSourceLiveness.derive(tls(1, null, ExporterHealth.UNHEALTHY, false), NOW))
                .isEqualTo("HEARTBEAT_STALE");
    }

    @Test
    void freshRelayHeartbeatIsOkAndAStaleOneIsStaleNeverOk() {
        assertThat(EventSourceLiveness.derive(
                relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(15)), false), NOW))
                .isEqualTo("HEARTBEAT_OK");
        assertThat(EventSourceLiveness.derive(
                relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(16)), false), NOW))
                .isEqualTo("HEARTBEAT_STALE");
        assertThat(EventSourceLiveness.derive(relay(Transport.RELAY_HTTPS, true, null, false), NOW))
                .isEqualTo("HEARTBEAT_STALE");
    }

    @Test
    void aHeartbeatDatedInTheFutureCannotBeProvenAndIsUnknown() {
        assertThat(EventSourceLiveness.derive(
                relay(Transport.RELAY_HTTPS, true, NOW.plus(Duration.ofMinutes(3)), false), NOW))
                .isEqualTo("UNKNOWN");
    }

    @Test
    void sourceWithoutHeartbeatIsPassive() {
        assertThat(EventSourceLiveness.derive(relay(Transport.UDP_LEGACY, false, null, null), NOW))
                .isEqualTo("PASSIVE_NO_HEARTBEAT");
    }

    @Test
    void observedDropsGiveDegradedOverAHealthyOrPassiveState() {
        assertThat(EventSourceLiveness.derive(tls(1, null, ExporterHealth.OK, true), NOW)).isEqualTo("DEGRADED");
        assertThat(EventSourceLiveness.derive(
                relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(1)), true), NOW)).isEqualTo("DEGRADED");
        assertThat(EventSourceLiveness.derive(relay(Transport.UDP_LEGACY, false, null, true), NOW))
                .isEqualTo("DEGRADED");
    }

    @Test
    void dropsDoNotHideADisconnectOrAStalePipeline() {
        assertThat(EventSourceLiveness.derive(
                tls(0, NOW.minus(Duration.ofHours(1)), ExporterHealth.OK, true), NOW)).isEqualTo("DISCONNECTED");
        assertThat(EventSourceLiveness.derive(
                relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofHours(1)), true), NOW))
                .isEqualTo("HEARTBEAT_STALE");
    }

    @Test
    void missingOrRejectedTransportIsUnknown() {
        assertThat(EventSourceLiveness.derive(
                new SourceStatus("src-3", "checkpoint", null, 1, null, false, null, ExporterHealth.OK, false, null), NOW))
                .isEqualTo("UNKNOWN");
        assertThat(EventSourceLiveness.derive(relay(Transport.TCP_PLAIN_REJECTED, false, null, false), NOW))
                .isEqualTo("UNKNOWN");
    }

    private static final EventLivenessWindows THIRTY_MINUTES = new EventLivenessWindows(30, 5);
    private static final EventLivenessWindows TWO_MINUTE_GRACE = new EventLivenessWindows(15, 2);

    @Test
    void theShippedWindowsGiveTodaysStatesAtTheBoundaries() {
        assertThat(EventLivenessWindows.SHIPPED).isEqualTo(new EventLivenessWindows(15, 5));
        for (long minutes : new long[] {0, 14, 15, 16, 60}) {
            SourceStatus relay = relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(minutes)), false);
            assertThat(EventSourceLiveness.derive(relay, NOW, EventLivenessWindows.SHIPPED))
                    .as("heartbeat %d min old", minutes)
                    .isEqualTo(EventSourceLiveness.derive(relay, NOW))
                    .isEqualTo(minutes <= 15 ? "HEARTBEAT_OK" : "HEARTBEAT_STALE");
        }
        for (long minutes : new long[] {1, 5, 6, 30}) {
            SourceStatus tls = tls(0, NOW.minus(Duration.ofMinutes(minutes)), ExporterHealth.OK, false);
            assertThat(EventSourceLiveness.derive(tls, NOW, EventLivenessWindows.SHIPPED))
                    .as("no session for %d min", minutes)
                    .isEqualTo(EventSourceLiveness.derive(tls, NOW))
                    .isEqualTo(minutes > 5 ? "DISCONNECTED" : "UNKNOWN");
        }
    }

    @Test
    void aThirtyMinuteWindowTurnsATwentyMinuteOldHeartbeatFromStaleToOk() {
        SourceStatus relay = relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(20)), false);
        assertThat(EventSourceLiveness.derive(relay, NOW)).isEqualTo("HEARTBEAT_STALE");
        assertThat(EventSourceLiveness.derive(relay, NOW, THIRTY_MINUTES)).isEqualTo("HEARTBEAT_OK");
        SourceStatus beyond = relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(31)), false);
        assertThat(EventSourceLiveness.derive(beyond, NOW, THIRTY_MINUTES)).isEqualTo("HEARTBEAT_STALE");
        SourceStatus atEdge = relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(30)), false);
        assertThat(EventSourceLiveness.derive(atEdge, NOW, THIRTY_MINUTES)).isEqualTo("HEARTBEAT_OK");
    }

    @Test
    void aTwoMinuteGraceTurnsAThreeMinuteGapIntoDisconnected() {
        SourceStatus gap = tls(0, NOW.minus(Duration.ofMinutes(3)), ExporterHealth.OK, false);
        assertThat(EventSourceLiveness.derive(gap, NOW)).isEqualTo("UNKNOWN");
        assertThat(EventSourceLiveness.derive(gap, NOW, TWO_MINUTE_GRACE)).isEqualTo("DISCONNECTED");
        SourceStatus sixMinutes = tls(0, NOW.minus(Duration.ofMinutes(6)), ExporterHealth.OK, false);
        assertThat(EventSourceLiveness.derive(sixMinutes, NOW, new EventLivenessWindows(15, 10))).isEqualTo("UNKNOWN");
    }

    @Test
    void theWindowNoteNamesTheNumberThatDecidedWithTheAgeOfTheEvidence() {
        SourceStatus stale = relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(20)), false);
        assertThat(EventSourceLiveness.windowNote(stale, NOW, EventLivenessWindows.SHIPPED, false))
                .isEqualTo("No heartbeat for 20 min, window 15 min");
        assertThat(EventSourceLiveness.windowNote(stale, NOW, THIRTY_MINUTES, false))
                .isEqualTo("Last heartbeat 20 min ago, window 30 min");
        assertThat(EventSourceLiveness.windowNote(relay(Transport.RELAY_HTTPS, true, null, false), NOW, THIRTY_MINUTES, false))
                .isEqualTo("No heartbeat received, window 30 min");
        assertThat(EventSourceLiveness.windowNote(tls(0, NOW.minus(Duration.ofMinutes(7)), ExporterHealth.OK, false), NOW,
                EventLivenessWindows.SHIPPED, false)).isEqualTo("No session for 7 min, reconnect grace 5 min");
    }

    @Test
    void noWindowNoteWhereNoWindowDecidedAndTheUnreadableSettingIsSaid() {
        assertThat(EventSourceLiveness.windowNote(relay(Transport.UDP_LEGACY, false, null, null), NOW, THIRTY_MINUTES, false)).isNull();
        assertThat(EventSourceLiveness.windowNote(tls(2, null, ExporterHealth.OK, false), NOW, THIRTY_MINUTES, false)).isNull();
        assertThat(EventSourceLiveness.windowNote(tls(null, null, ExporterHealth.OK, false), NOW, THIRTY_MINUTES, false)).isNull();
        assertThat(EventSourceLiveness.windowNote(relay(Transport.RELAY_HTTPS, true, NOW.plus(Duration.ofMinutes(3)), false), NOW, THIRTY_MINUTES, false)).isNull();
        SourceStatus stale = relay(Transport.RELAY_HTTPS, true, NOW.minus(Duration.ofMinutes(20)), false);
        assertThat(EventSourceLiveness.windowNote(stale, NOW, EventLivenessWindows.SHIPPED, true))
                .isEqualTo("No heartbeat for 20 min, window 15 min; default in use (setting unreadable)");
    }
}

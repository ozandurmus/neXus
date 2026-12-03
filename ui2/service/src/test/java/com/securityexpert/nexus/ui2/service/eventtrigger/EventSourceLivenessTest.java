package com.securityexpert.nexus.ui2.service.eventtrigger;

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
}

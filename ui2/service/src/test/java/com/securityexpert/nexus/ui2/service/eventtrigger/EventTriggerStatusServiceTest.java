package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.PendingDeferState;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitKind;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.ExporterHealth;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.TrafficCounters;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class EventTriggerStatusServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final SettingsSnapshot ALL_ON =
            new SettingsSnapshot(true, Map.of("checkpoint", true), Map.of("src-1", true));

    private TopologyNamePseudonymizer pseudonymizer;
    private ObjectMapper json;

    @BeforeEach
    void setUp() {
        pseudonymizer = new TopologyNamePseudonymizer("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8));
        json = new ObjectMapper().registerModule(new JavaTimeModule());
    }

    private EventTriggerStatusService service(Supplier<SettingsSnapshot> settings, EventTriggerStatusSource source) {
        return new EventTriggerStatusService(settings, source, pseudonymizer, CLOCK);
    }

    private static EventTriggerStatusSource fake(
            List<SourceStatus> sources, List<UnitActivity> units, Optional<TrafficCounters> traffic) {
        return new EventTriggerStatusSource() {
            @Override
            public List<SourceStatus> sources() {
                return sources;
            }

            @Override
            public List<UnitActivity> units() {
                return units;
            }

            @Override
            public Optional<TrafficCounters> traffic() {
                return traffic;
            }
        };
    }

    private static SourceStatus tls(String id, int sessions) {
        return new SourceStatus(id, "checkpoint", Transport.TLS_MUTUAL, sessions, null, false, null,
                ExporterHealth.OK, false, NOW.minus(Duration.ofMinutes(3)));
    }

    private static UnitActivity unit(UnitKind kind, String raw, String liveness, PendingDeferState pending) {
        return new UnitActivity(kind, raw, "checkpoint", liveness, NOW.minus(Duration.ofMinutes(5)),
                NOW.minus(Duration.ofMinutes(4)), NOW.minus(Duration.ofHours(1)), pending,
                pending == PendingDeferState.DEBOUNCING ? NOW.plus(Duration.ofSeconds(90)) : null);
    }

    @Test
    void noSourceConfiguredSaysSoInWordsAndIsNeverGreen() {
        EventTriggerStatusResponse response = service(() -> null, EventTriggerStatusSource.none()).status(false);

        assertThat(response.eventSourceConfigured()).isFalse();
        assertThat(response.sourceStatusAvailable()).isTrue();
        assertThat(response.emptyStateMessage())
                .isEqualTo("No event source is configured; policy is collected on the 6-hourly schedule only");
        assertThat(response.sources()).isEmpty();
        assertThat(response.projection().units()).isEmpty();
        assertThat(response.traffic()).isNull();
        assertThat(response.fallbackMessage()).contains("00:00, 06:00, 12:00 and 18:00").contains("fallback");
    }

    @Test
    void unreadableSettingsAreFailClosedAndNothingSaysEnabled() {
        List<Supplier<SettingsSnapshot>> unreadable = List.of(
                () -> null,
                () -> {
                    throw new IllegalStateException("store down");
                },
                () -> new SettingsSnapshot(true, null, null));
        for (Supplier<SettingsSnapshot> settings : unreadable) {
            EventTriggerStatusResponse response = service(settings, EventTriggerStatusSource.none()).status(false);
            assertThat(response.killSwitch().failClosedUnknown()).isTrue();
            assertThat(response.killSwitch().globalEnabled()).isFalse();
            assertThat(response.emptyStateMessage()).doesNotContainIgnoringCase("enabled");
            assertThat(response.fallbackMessage()).doesNotContainIgnoringCase("enabled");
        }
        assertThat(service(null, EventTriggerStatusSource.none()).status(false).killSwitch().failClosedUnknown())
                .isTrue();
    }

    @Test
    void readableSettingsAreSummarised() {
        EventTriggerStatusResponse response = service(
                () -> new SettingsSnapshot(true, Map.of("checkpoint", true, "paloalto", false), Map.of("src-1", false)),
                fake(List.of(tls("src-1", 1)), List.of(), Optional.empty())).status(false);
        assertThat(response.killSwitch().failClosedUnknown()).isFalse();
        assertThat(response.killSwitch().haltedVendors()).containsExactly("paloalto");
        assertThat(response.killSwitch().haltedSources()).containsExactly("src-1");
    }

    @Test
    void aRemovedSourcesSwitchRowIsNotAHaltedSource() {
        EventTriggerStatusResponse response = service(
                () -> new SettingsSnapshot(true, Map.of("checkpoint", true), Map.of("src-1", false, "src-removed", false)),
                fake(List.of(tls("src-1", 1)), List.of(), Optional.empty())).status(false);
        assertThat(response.killSwitch().haltedSources()).containsExactly("src-1");
        assertThat(response.killSwitch().haltedSourcesMore()).isZero();
    }

    @Test
    void anUnreadableEnrolledListListsEveryHaltedSourceRow() {
        EventTriggerStatusSource unreadable = new EventTriggerStatusSource() {
            @Override
            public List<SourceStatus> sources() {
                throw new IllegalStateException("store down");
            }

            @Override
            public List<UnitActivity> units() {
                return List.of();
            }

            @Override
            public Optional<TrafficCounters> traffic() {
                return Optional.empty();
            }
        };
        EventTriggerStatusService service = service(
                () -> new SettingsSnapshot(true, Map.of("checkpoint", true), Map.of("src-1", false, "src-removed", false)), unreadable);
        assertThat(service.status(false).killSwitch().haltedSources()).containsExactly("src-1", "src-removed");
        assertThat(service.enrolledSourceIds()).isNull();
    }

    @Test
    void everyLivenessStateProjectsOnSourcesAndUnits() {
        List<SourceStatus> sources = List.of(
                tls("src-connected", 1),
                new SourceStatus("src-hb-ok", "checkpoint", Transport.RELAY_HTTPS, null, null, true,
                        NOW.minus(Duration.ofMinutes(2)), ExporterHealth.NOT_MONITORED, false, null),
                new SourceStatus("src-disc", "checkpoint", Transport.TLS_MUTUAL, 0, NOW.minus(Duration.ofHours(1)), false,
                        null, ExporterHealth.OK, false, null),
                new SourceStatus("src-stale", "checkpoint", Transport.RELAY_HTTPS, null, null, true,
                        NOW.minus(Duration.ofHours(2)), ExporterHealth.NOT_MONITORED, false, null),
                new SourceStatus("src-passive", "paloalto", Transport.UDP_LEGACY, null, null, false, null,
                        ExporterHealth.NOT_MONITORED, null, null),
                new SourceStatus("src-degraded", "checkpoint", Transport.TLS_MUTUAL, 1, null, false, null,
                        ExporterHealth.OK, true, null),
                new SourceStatus("src-unknown", "checkpoint", Transport.TLS_MUTUAL, null, null, false, null,
                        ExporterHealth.OK, false, null));
        List<UnitActivity> units = new ArrayList<>();
        for (String state : List.of("CONNECTED", "HEARTBEAT_OK", "DISCONNECTED", "HEARTBEAT_STALE",
                "PASSIVE_NO_HEARTBEAT", "DEGRADED", "NOT_ENROLLED", "nonsense")) {
            units.add(unit(UnitKind.DEVICE, "unit-" + state, state, PendingDeferState.NONE));
        }

        EventTriggerStatusResponse response =
                service(() -> ALL_ON, fake(sources, units, Optional.empty())).status(false);

        assertThat(response.eventSourceConfigured()).isTrue();
        assertThat(response.emptyStateMessage()).isNull();
        Map<String, String> bySource = new HashMap<>();
        response.sources().forEach(row -> bySource.put(row.sourceRef(), row.livenessState()));
        assertThat(bySource).containsEntry("src-connected", "CONNECTED")
                .containsEntry("src-hb-ok", "HEARTBEAT_OK")
                .containsEntry("src-disc", "DISCONNECTED")
                .containsEntry("src-stale", "HEARTBEAT_STALE")
                .containsEntry("src-passive", "PASSIVE_NO_HEARTBEAT")
                .containsEntry("src-degraded", "DEGRADED")
                .containsEntry("src-unknown", "UNKNOWN");
        assertThat(response.sources()).filteredOn(row -> row.livenessHealthy()).extracting(r -> r.sourceRef())
                .containsExactlyInAnyOrder("src-connected", "src-hb-ok");
        // Unhealthy sources are listed first.
        assertThat(response.sources().get(0).livenessHealthy()).isFalse();
        assertThat(response.projection().units()).extracting(row -> row.livenessState())
                .containsExactlyInAnyOrder("CONNECTED", "HEARTBEAT_OK", "DISCONNECTED", "HEARTBEAT_STALE",
                        "PASSIVE_NO_HEARTBEAT", "DEGRADED", "NOT_ENROLLED", "UNKNOWN");
    }

    @Test
    void aStaleHeartbeatIsHeartbeatStaleNeverConnected() {
        SourceStatus stale = new SourceStatus("src-1", "checkpoint", Transport.RELAY_HTTPS, null, null, true,
                NOW.minus(Duration.ofMinutes(40)), ExporterHealth.NOT_MONITORED, false, NOW.minus(Duration.ofMinutes(1)));
        EventTriggerStatusResponse response =
                service(() -> ALL_ON, fake(List.of(stale), List.of(), Optional.empty())).status(false);
        assertThat(response.sources()).singleElement().satisfies(row -> {
            assertThat(row.livenessState()).isEqualTo("HEARTBEAT_STALE");
            assertThat(row.livenessHealthy()).isFalse();
            assertThat(row.lastHeartbeatAt()).isEqualTo(NOW.minus(Duration.ofMinutes(40)));
        });
    }

    @Test
    void unitStatesIncludeDispatchedAndCoolingDownWithWords() {
        List<UnitActivity> units = List.of(
                unit(UnitKind.DOMAIN, "dom-a", "CONNECTED", PendingDeferState.DEBOUNCING),
                unit(UnitKind.DOMAIN, "dom-b", "CONNECTED", PendingDeferState.DISPATCHED),
                unit(UnitKind.DOMAIN, "dom-c", "CONNECTED", PendingDeferState.COOLING_DOWN),
                unit(UnitKind.DOMAIN, "dom-d", "CONNECTED", PendingDeferState.DEFERRED_BACKUP_WINDOW),
                unit(UnitKind.DOMAIN, "dom-e", "CONNECTED", PendingDeferState.DEFERRED_SOURCE_BUSY),
                unit(UnitKind.DOMAIN, "dom-f", "CONNECTED", PendingDeferState.NONE));
        EventTriggerStatusResponse response =
                service(() -> ALL_ON, fake(List.of(), units, Optional.empty())).status(false);
        assertThat(response.projection().units()).extracting(row -> row.pendingDeferState().name())
                .contains("DEBOUNCING", "DISPATCHED", "COOLING_DOWN", "DEFERRED_BACKUP_WINDOW",
                        "DEFERRED_SOURCE_BUSY", "NONE");
        assertThat(response.projection().units())
                .filteredOn(row -> row.pendingDeferState() == PendingDeferState.DISPATCHED)
                .singleElement().satisfies(row -> assertThat(row.pendingStatusText()).contains("dispatched"));
        // Rows with a pending state come before idle rows.
        List<EventTriggerOperatorProjection.ProjectedUnitRow> rows = response.projection().units();
        assertThat(rows.get(rows.size() - 1).pendingDeferState()).isEqualTo(PendingDeferState.NONE);
        assertThat(response.eventSourceConfigured()).isTrue();
    }

    @Test
    void anUnreadableSourceProviderIsUnknownAndDoesNotClaimNoSourceIsConfigured() {
        EventTriggerStatusSource failing = new EventTriggerStatusSource() {
            @Override
            public List<SourceStatus> sources() {
                throw new IllegalStateException("provider down");
            }

            @Override
            public List<UnitActivity> units() {
                return List.of();
            }

            @Override
            public Optional<TrafficCounters> traffic() {
                return Optional.empty();
            }
        };
        EventTriggerStatusResponse response = service(() -> ALL_ON, failing).status(false);
        assertThat(response.sourceStatusAvailable()).isFalse();
        assertThat(response.eventSourceConfigured()).isFalse();
        assertThat(response.emptyStateMessage()).isNull();
    }

    @Test
    void trafficCountersAreCarriedAndAbsentCountersAreNullNotZero() {
        TrafficCounters counters = new TrafficCounters(NOW.minus(Duration.ofHours(3)), 4, 5, 6, 7, 8, 9);
        EventTriggerStatusResponse measured =
                service(() -> ALL_ON, fake(List.of(tls("src-1", 1)), List.of(), Optional.of(counters))).status(false);
        assertThat(measured.traffic().unenrolledRfc1918()).isEqualTo(4);
        assertThat(measured.traffic().unenrolledOtherIpv4()).isEqualTo(5);
        assertThat(measured.traffic().unenrolledIpv6()).isEqualTo(6);
        assertThat(measured.traffic().refusedRateLimited()).isEqualTo(7);
        assertThat(measured.traffic().refusedQueueFull()).isEqualTo(8);
        assertThat(measured.traffic().refusedFloodFuse()).isEqualTo(9);
        assertThat(measured.traffic().countedSince()).isEqualTo(NOW.minus(Duration.ofHours(3)));

        EventTriggerStatusResponse notMeasured =
                service(() -> ALL_ON, fake(List.of(tls("src-1", 1)), List.of(), Optional.empty())).status(false);
        assertThat(notMeasured.traffic()).isNull();
    }

    @Test
    void listsAreCappedAndTheRestIsACount() {
        List<UnitActivity> units = new ArrayList<>();
        List<SourceStatus> sources = new ArrayList<>();
        for (int i = 0; i < EventTriggerStatusService.MAX_UNIT_ROWS + 13; i++) {
            units.add(unit(UnitKind.DEVICE, String.format("unit-%04d", i), "CONNECTED", PendingDeferState.NONE));
        }
        for (int i = 0; i < EventTriggerStatusService.MAX_SOURCE_ROWS + 4; i++) {
            sources.add(tls(String.format("src-%03d", i), 1));
        }
        EventTriggerStatusResponse response =
                service(() -> ALL_ON, fake(sources, units, Optional.empty())).status(false);
        assertThat(response.projection().units()).hasSize(EventTriggerStatusService.MAX_UNIT_ROWS);
        assertThat(response.unitsMore()).isEqualTo(13);
        assertThat(response.sources()).hasSize(EventTriggerStatusService.MAX_SOURCE_ROWS);
        assertThat(response.sourcesMore()).isEqualTo(4);
        // Coverage counts every unit, not the capped list.
        assertThat(response.projection().fleetCoverageByVendor().get("checkpoint").totalUnits())
                .isEqualTo(EventTriggerStatusService.MAX_UNIT_ROWS + 13);
    }

    @Test
    void maskedOutputHasNoRawNameAddressKeyOrSourceId() throws Exception {
        String rawDomain = "corp-edge-cma-prod";
        String rawDevice = "fw-perimeter-east-01";
        String rawCluster = "core-payments-ha";
        String rawSource = "src-raw-ident-7";
        String address = "192.0.2.77";
        List<UnitActivity> units = List.of(
                unit(UnitKind.DOMAIN, rawDomain, "CONNECTED", PendingDeferState.DEBOUNCING),
                unit(UnitKind.DEVICE, rawDevice, "DISCONNECTED", PendingDeferState.NONE),
                unit(UnitKind.CLUSTER, rawCluster, "HEARTBEAT_OK", PendingDeferState.NONE),
                unit(UnitKind.DEVICE, address, "CONNECTED", PendingDeferState.NONE));
        SettingsSnapshot snapshot = new SettingsSnapshot(true, Map.of("checkpoint", true), Map.of(rawSource, false));

        EventTriggerStatusResponse response =
                service(() -> snapshot, fake(List.of(tls(rawSource, 1)), units, Optional.empty())).status(true);
        String body = json.writeValueAsString(response);

        assertThat(response.masked()).isTrue();
        assertThat(response.projection().masked()).isTrue();
        assertThat(body).doesNotContain(rawDomain).doesNotContain(rawDevice).doesNotContain(rawCluster)
                .doesNotContain(rawSource).doesNotContain(address);
        assertThat(response.projection().units()).extracting(row -> row.displayName())
                .anyMatch(name -> name.startsWith("DOM-"))
                .anyMatch(name -> name.startsWith("FW-"))
                .anyMatch(name -> name.startsWith("CLS-"));
        assertThat(response.sources()).singleElement().satisfies(row -> assertThat(row.sourceRef()).startsWith("EVSRC-"));
        assertThat(response.killSwitch().haltedSources()).singleElement()
                .isEqualTo(response.sources().get(0).sourceRef());
    }

    @Test
    void operatorViewKeepsTheNamesAndIsNotMasked() {
        EventTriggerStatusResponse response = service(() -> ALL_ON,
                fake(List.of(tls("src-1", 1)),
                        List.of(unit(UnitKind.DOMAIN, "dom-visible", "CONNECTED", PendingDeferState.NONE)),
                        Optional.empty())).status(false);
        assertThat(response.masked()).isFalse();
        assertThat(response.projection().units().get(0).displayName()).isEqualTo("dom-visible");
        assertThat(response.sources().get(0).sourceRef()).isEqualTo("src-1");
    }

    @Test
    void decisionOutcomeCountsAreShownIdenticallyMaskedAndUnmaskedAndAbsentWhenNotMeasured() throws Exception {
        var log = new EventTriggerDecisionLog(NOW.minus(Duration.ofHours(30)));
        log.record(EventTriggerSubmitDecisionService.Outcome.SUBMIT, NOW.minus(Duration.ofHours(1)));
        log.record(EventTriggerSubmitDecisionService.Outcome.DEFERRED_BACKUP_WINDOW, NOW.minus(Duration.ofHours(2)));
        log.record(EventTriggerSubmitDecisionService.Outcome.DEFERRED_BACKUP_WINDOW, NOW.minus(Duration.ofHours(3)));
        log.record(EventTriggerSubmitDecisionService.Outcome.DEBOUNCED, NOW.minus(Duration.ofHours(25)));
        var withLog = new EventTriggerStatusService(() -> ALL_ON, EventTriggerStatusSource.none(), pseudonymizer, CLOCK, log);

        var masked = withLog.status(true);
        var open = withLog.status(false);
        assertThat(masked.decisionOutcomes().last24h())
                .containsEntry("SUBMIT", 1L).containsEntry("DEFERRED_BACKUP_WINDOW", 2L).containsEntry("DEBOUNCED", 0L);
        assertThat(open.decisionOutcomes()).isEqualTo(masked.decisionOutcomes());
        String body = json.writeValueAsString(masked);
        assertThat(body).contains("\"decisionOutcomes\"").contains("\"DEFERRED_BACKUP_WINDOW\":2");
        // counts only: no target, source or event identity can be in the outcome block
        assertThat(json.writeValueAsString(masked.decisionOutcomes())).doesNotContain("src-").doesNotContain("domain");

        assertThat(service(() -> ALL_ON, EventTriggerStatusSource.none()).status(true).decisionOutcomes()).isNull();
    }

    private static SourceStatus relayHeartbeat(String id, Duration age) {
        return new SourceStatus(id, "checkpoint", Transport.RELAY_HTTPS, null, null, true, NOW.minus(age),
                ExporterHealth.NOT_MONITORED, false, NOW.minus(Duration.ofMinutes(3)));
    }

    private EventTriggerStatusService withWindows(EventTriggerStatusSource source, Supplier<EffectiveLivenessWindows> windows) {
        return new EventTriggerStatusService(() -> ALL_ON, source, pseudonymizer, CLOCK, null, () -> 14, windows);
    }

    @Test
    void theSourcesTableStateFollowsTheStoredWindowsAndNamesTheNumberInUse() {
        var source = fake(List.of(relayHeartbeat("src-1", Duration.ofMinutes(20))), List.of(), Optional.empty());
        var shipped = service(() -> ALL_ON, source).status(false).sources().get(0);
        assertThat(shipped.livenessState()).isEqualTo("HEARTBEAT_STALE");
        assertThat(shipped.livenessWindowNote()).isEqualTo("No heartbeat for 20 min, window 15 min");
        var widened = withWindows(source, () -> new EffectiveLivenessWindows(
                new com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows(30, 5), false)).status(false).sources().get(0);
        assertThat(widened.livenessState()).isEqualTo("HEARTBEAT_OK");
        assertThat(widened.livenessHealthy()).isTrue();
        assertThat(widened.livenessWindowNote()).isEqualTo("Last heartbeat 20 min ago, window 30 min");
    }

    @Test
    void anUnreadableWindowSettingUsesTheShippedWindowsAndTheRowSaysSo() {
        var source = fake(List.of(relayHeartbeat("src-1", Duration.ofMinutes(20))), List.of(), Optional.empty());
        var row = withWindows(source, () -> { throw new IllegalStateException("store down"); }).status(false).sources().get(0);
        assertThat(row.livenessState()).isEqualTo("HEARTBEAT_STALE");
        assertThat(row.livenessWindowNote()).isEqualTo("No heartbeat for 20 min, window 15 min; default in use (setting unreadable)");
        var flagged = withWindows(source, () -> new EffectiveLivenessWindows(
                com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows.SHIPPED, true)).status(true).sources().get(0);
        assertThat(flagged.livenessWindowNote()).endsWith("default in use (setting unreadable)");
    }

    private static SourceStatus degradedPassive(String id) {
        return new SourceStatus(id, "checkpoint", Transport.UDP_LEGACY, null, null, false, null,
                ExporterHealth.NOT_MONITORED, true, NOW.minus(Duration.ofMinutes(3)));
    }

    private EventTriggerStatusService withLookback(EventTriggerStatusSource source, Supplier<EffectiveDegradedLookback> lookback) {
        return new EventTriggerStatusService(() -> ALL_ON, source, pseudonymizer, CLOCK, null, () -> 14,
                () -> EffectiveLivenessWindows.SHIPPED, lookback);
    }

    @Test
    void theDegradedLookbackIsInTheResponseAndTheDegradedRowNamesTheLiveNumber() {
        var source = fake(List.of(degradedPassive("src-1")), List.of(), Optional.empty());
        var shipped = service(() -> ALL_ON, source).status(false);
        assertThat(shipped.degradedLookbackDays()).isEqualTo(7);
        assertThat(shipped.degradedLookbackLimitedByRetention()).isFalse();
        assertThat(shipped.degradedLookbackSettingUnreadable()).isFalse();
        assertThat(shipped.sources().get(0).livenessState()).isEqualTo("DEGRADED");
        assertThat(shipped.sources().get(0).livenessWindowNote()).isEqualTo("Dropped or unmatched frames in the last 7 days");

        var fourteen = withLookback(source, () -> EffectiveDegradedLookback.of(14, 90, false)).status(false);
        assertThat(fourteen.degradedLookbackDays()).isEqualTo(14);
        assertThat(fourteen.sources().get(0).livenessWindowNote()).isEqualTo("Dropped or unmatched frames in the last 14 days");
        var one = withLookback(source, () -> EffectiveDegradedLookback.of(1, 90, false)).status(false);
        assertThat(one.sources().get(0).livenessWindowNote()).isEqualTo("Dropped or unmatched frames in the last 1 day");
    }

    @Test
    void aLookbackCutByTheCounterRetentionSaysSo() {
        var source = fake(List.of(degradedPassive("src-1")), List.of(), Optional.empty());
        var cut = withLookback(source, () -> EffectiveDegradedLookback.of(14, 10, false)).status(false);
        assertThat(cut.degradedLookbackDays()).isEqualTo(10);
        assertThat(cut.degradedLookbackLimitedByRetention()).isTrue();
        assertThat(cut.sources().get(0).livenessWindowNote())
                .isEqualTo("Dropped or unmatched frames in the last 10 days; lookback limited by counter retention");
    }

    @Test
    void anUnreadableLookbackSettingShowsTheShippedSevenDaysAndSaysSoOnceNeverASilentGuess() {
        var source = fake(List.of(degradedPassive("src-1")), List.of(), Optional.empty());
        var thrown = withLookback(source, () -> { throw new IllegalStateException("store down"); }).status(true);
        assertThat(thrown.degradedLookbackDays()).isEqualTo(7);
        assertThat(thrown.degradedLookbackSettingUnreadable()).isTrue();
        assertThat(thrown.sources().get(0).livenessWindowNote())
                .isEqualTo("Dropped or unmatched frames in the last 7 days; default in use (setting unreadable)");
        // Both settings come from the same row: when the windows say it already, the note does not repeat it.
        var relay = new SourceStatus("src-1", "checkpoint", Transport.RELAY_HTTPS, null, null, true, NOW.minus(Duration.ofMinutes(2)),
                ExporterHealth.NOT_MONITORED, true, NOW.minus(Duration.ofMinutes(3)));
        var both = new EventTriggerStatusService(() -> ALL_ON, fake(List.of(relay), List.of(), Optional.empty()), pseudonymizer, CLOCK, null,
                () -> 14, () -> new EffectiveLivenessWindows(
                        com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows.SHIPPED, true),
                () -> new EffectiveDegradedLookback(7, 7, false, true)).status(false);
        String note = both.sources().get(0).livenessWindowNote();
        assertThat(note).contains("in the last 7 days");
        assertThat(note.split("default in use \\(setting unreadable\\)", -1)).hasSize(2);
    }

    @Test
    void aSourceThatIsNotDegradedKeepsItsWindowNoteWithoutTheLookback() {
        var source = fake(List.of(relayHeartbeat("src-1", Duration.ofMinutes(20))), List.of(), Optional.empty());
        var row = withLookback(source, () -> EffectiveDegradedLookback.of(14, 90, false)).status(false).sources().get(0);
        assertThat(row.livenessWindowNote()).isEqualTo("No heartbeat for 20 min, window 15 min");
    }

    @Test
    void theLastReceivedTimeIsPerSourceInBothViewsAndStaysNullWhenNothingArrived() {
        Instant received = NOW.minus(Duration.ofMinutes(4));
        SourceStatus heard = new SourceStatus("src-1", "PALO_ALTO", Transport.UDP_LEGACY, null, null, false, null,
                ExporterHealth.NOT_MONITORED, null, null, null, null, null, "UDP", null, received);
        SourceStatus silent = new SourceStatus("src-2", "CISCO_ASA", Transport.UDP_LEGACY, null, null, false, null,
                ExporterHealth.NOT_MONITORED, null, null, null, null, null, "UDP");
        var source = fake(List.of(heard, silent), List.of(), Optional.empty());

        var open = service(() -> ALL_ON, source).status(false);
        assertThat(open.sources()).extracting(EventTriggerStatusResponse.SourceRow::lastReceivedAt)
                .containsExactlyInAnyOrder(received, null);
        var masked = service(() -> ALL_ON, source).status(true);
        assertThat(masked.sources()).extracting(EventTriggerStatusResponse.SourceRow::lastReceivedAt)
                .containsExactlyInAnyOrder(received, null);
        assertThat(masked.sources()).allSatisfy(row -> assertThat(row.sourceRef()).startsWith("EVSRC-"));
    }

    @Test
    void theOutcomeWindowPassesThroughAndTheMaskedViewCarriesTheSameCounts() {
        EventTriggerStatusSource.OutcomeWindow window = new EventTriggerStatusSource.OutcomeWindow(
                14, Map.of("ACCEPTED", 0L, "NOT_ALLOWLISTED", 9L), true, NOW.minus(Duration.ofHours(1)));
        SourceStatus withWindow = new SourceStatus("src-1", "checkpoint", Transport.UDP_LEGACY, null, null, false, null,
                ExporterHealth.NOT_MONITORED, null, null, null, null, null, "UDP", window);
        SourceStatus without = new SourceStatus("src-2", "checkpoint", Transport.UDP_LEGACY, null, null, false, null,
                ExporterHealth.NOT_MONITORED, null, null, null, null, null, "UDP");
        var open = service(() -> ALL_ON, fake(List.of(withWindow, without), List.of(), Optional.empty())).status(false);
        var masked = service(() -> ALL_ON, fake(List.of(withWindow, without), List.of(), Optional.empty())).status(true);
        assertThat(open.sources().stream().filter(r -> r.sourceRef().equals("src-1")).findFirst().orElseThrow().outcomeWindow())
                .isEqualTo(window);
        assertThat(open.sources().stream().filter(r -> r.sourceRef().equals("src-2")).findFirst().orElseThrow().outcomeWindow())
                .as("not measured stays null, never zeros").isNull();
        assertThat(masked.sources().stream().map(EventTriggerStatusResponse.SourceRow::outcomeWindow).filter(w -> w != null).toList())
                .containsExactly(window);
    }
}

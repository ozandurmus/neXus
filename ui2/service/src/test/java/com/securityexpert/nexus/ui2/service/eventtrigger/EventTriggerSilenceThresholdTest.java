package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore.SettingRow;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventSilenceDays;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.PendingDeferState;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.ProjectedUnitRow;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.Projection;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitKind;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * The informational silent-source notice follows the stored day count (PO decision record 2026-11-26 Q4; setting
 * {@code event_trigger_silence_setting}): the projection takes the threshold, the old signature keeps today's 14, the answer
 * carries the threshold so the browser holds no number of its own, and the status read never depends on the setting. Fixed instants only.
 */
class EventTriggerSilenceThresholdTest {

    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");
    private static final TopologyNamePseudonymizer PSEUDO =
            new TopologyNamePseudonymizer("01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8));

    private static UnitActivity unit(String name, String liveness, Instant lastReceivedAt) {
        return new UnitActivity(UnitKind.DEVICE, name, "checkpoint", liveness, lastReceivedAt, lastReceivedAt,
                NOW.minus(Duration.ofHours(2)), PendingDeferState.NONE, null);
    }

    private static Instant daysAgo(long days) {
        return NOW.minus(Duration.ofDays(days));
    }

    @Test
    void aSourceHeardThirteenDaysAgoIsNotFlaggedAtTheDefaultAndIsFlaggedAtAStoredTen() {
        List<UnitActivity> input = List.of(unit("FW-TANGO-04", "CONNECTED", daysAgo(13)));

        ProjectedUnitRow atDefault = EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO).units().get(0);
        assertThat(atDefault.noChangeEventsFlag()).isFalse();
        assertThat(atDefault.noChangeEventsMessage()).isNull();

        ProjectedUnitRow atTen = EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO, 10).units().get(0);
        assertThat(atTen.noChangeEventsFlag()).isTrue();
        assertThat(atTen.noChangeEventsCode()).isEqualTo("NO_CHANGE_EVENTS_N_DAYS");
        assertThat(atTen.noChangeEventsMessage()).isEqualTo("No policy-install events received for 13 days");
        assertThat(atTen.noChangeEventsAlarm()).isFalse();
        assertThat(atTen.noChangeEventsMessage()).doesNotContainIgnoringCase("no changes");
    }

    @Test
    void theBoundaryIsTheStoredDayCountItself() {
        List<UnitActivity> input = List.of(unit("FW-JULIET-06", "HEARTBEAT_OK", daysAgo(3)));
        assertThat(EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO, 4).units().get(0).noChangeEventsFlag()).isFalse();
        ProjectedUnitRow flagged = EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO, 3).units().get(0);
        assertThat(flagged.noChangeEventsFlag()).isTrue();
        assertThat(flagged.noChangeEventsMessage()).isEqualTo("No policy-install events received for 3 days");
        // a longer stored value moves the boundary the other way: 20 silent days are not flagged at 30
        List<UnitActivity> long20 = List.of(unit("FW-JULIET-06", "CONNECTED", daysAgo(20)));
        assertThat(EventTriggerOperatorProjection.project(long20, NOW, true, PSEUDO, 30).units().get(0).noChangeEventsFlag()).isFalse();
        assertThat(EventTriggerOperatorProjection.project(long20, NOW, true, PSEUDO).units().get(0).noChangeEventsFlag()).isTrue();
    }

    @Test
    void theFlagNeverAppearsForNotEnrolledOrWithoutALastReceivedTimeAtAnyThreshold() {
        List<UnitActivity> input = List.of(
                unit("FW-BRAVO-02", "NOT_ENROLLED", daysAgo(80)),
                unit("FW-BRAVO-03", "CONNECTED", null),
                unit("FW-BRAVO-05", "HEARTBEAT_STALE", null));
        for (int days : new int[] {1, 14, 90}) {
            for (ProjectedUnitRow row : EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO, days).units()) {
                assertThat(row.noChangeEventsFlag()).as(row.livenessState() + "@" + days).isFalse();
                assertThat(row.noChangeEventsCode()).isNull();
                assertThat(row.noChangeEventsMessage()).isNull();
            }
        }
    }

    @Test
    void theOldSignatureGivesTodaysResultsAndTheShippedThreshold() {
        List<UnitActivity> input = List.of(
                unit("FW-TANGO-04", "CONNECTED", daysAgo(13)),
                unit("FW-JULIET-06", "CONNECTED", daysAgo(14)),
                unit("FW-BRAVO-02", "DISCONNECTED", daysAgo(40)));
        Projection old = EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO);
        Projection explicit = EventTriggerOperatorProjection.project(input, NOW, true, PSEUDO, EventSilenceDays.SHIPPED_DAYS);
        assertThat(old).isEqualTo(explicit);
        assertThat(old.silenceThresholdDays()).isEqualTo(14);
        assertThat(old.units()).extracting(ProjectedUnitRow::noChangeEventsFlag).containsExactly(false, true, true);
    }

    @Test
    void theProjectedAnswerCarriesTheThresholdAlsoWhenThereAreNoUnits() throws Exception {
        assertThat(EventTriggerOperatorProjection.project(List.of(), NOW, true, PSEUDO, 21).silenceThresholdDays()).isEqualTo(21);
        Projection projection = EventTriggerOperatorProjection.project(
                List.of(unit("FW-TANGO-04", "CONNECTED", daysAgo(2))), NOW, true, PSEUDO, 21);
        JsonNode json = new ObjectMapper().registerModule(new JavaTimeModule()).valueToTree(projection);
        assertThat(json.get("silenceThresholdDays").asInt()).isEqualTo(21);
        assertThatThrownBy(() -> EventTriggerOperatorProjection.project(List.of(), NOW, true, PSEUDO, 0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theStatusAnswerFollowsTheStoredSettingWithinTheCacheWindowAndFallsBackToFourteen() {
        var store = new InMemoryEventTriggerSilenceSettingStore();
        var mutable = new Instant[] {NOW};
        Clock clock = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return mutable[0];
            }
        };
        var settings = new EventTriggerSilenceSettingsService(store, clock);
        List<UnitActivity> units = List.of(unit("FW-TANGO-04", "CONNECTED", daysAgo(13)));
        var service = new EventTriggerStatusService(() -> null, sourceOf(units), PSEUDO, clock, null, settings::effectiveDays);

        var atDefault = service.status(true).projection();
        assertThat(atDefault.silenceThresholdDays()).isEqualTo(14);
        assertThat(atDefault.units().get(0).noChangeEventsFlag()).isFalse();

        store.row = new SettingRow(10, "quiet domain, shorter notice", "actor-synthetic", NOW);
        mutable[0] = NOW.plusSeconds(61);
        var atTen = service.status(true).projection();
        assertThat(atTen.silenceThresholdDays()).isEqualTo(10);
        assertThat(atTen.units().get(0).noChangeEventsFlag()).isTrue();

        store.failReads = true;
        mutable[0] = NOW.plusSeconds(200);
        var unreadable = service.status(true).projection();
        assertThat(unreadable.silenceThresholdDays()).isEqualTo(14);
        assertThat(unreadable.units().get(0).noChangeEventsFlag()).isFalse();

        // a supplier that throws or answers out of range never breaks the status read
        var throwing = new EventTriggerStatusService(() -> null, sourceOf(units), PSEUDO, clock, null,
                () -> { throw new IllegalStateException("down"); });
        assertThat(throwing.status(true).projection().silenceThresholdDays()).isEqualTo(14);
        var outOfRange = new EventTriggerStatusService(() -> null, sourceOf(units), PSEUDO, clock, null, () -> 0);
        assertThat(outOfRange.status(true).projection().silenceThresholdDays()).isEqualTo(14);
        // the constructors without the supplier keep the shipped value
        assertThat(new EventTriggerStatusService(() -> null, sourceOf(units), PSEUDO, clock).status(true).projection().silenceThresholdDays())
                .isEqualTo(14);
    }

    @Test
    void theOneSharedConstantIsTheDefaultOfEveryCopy() {
        assertThat(EventSilenceDays.SHIPPED_DAYS).isEqualTo(14);
        assertThat(com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLiveness.DEFAULT_SILENCE_DAYS).isEqualTo(EventSilenceDays.SHIPPED_DAYS);
        assertThat(com.securityexpert.nexus.ui2.platform.eventtrigger.EventSourceLivenessClassifier.DEFAULT_NO_CHANGE_EVENTS_DAYS)
                .isEqualTo(EventSilenceDays.SHIPPED_DAYS);
        assertThat(com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessEvaluator.DEFAULT_NO_CHANGE_EVENTS_DAYS)
                .isEqualTo(EventSilenceDays.SHIPPED_DAYS);
        assertThat(EventTriggerOperatorProjection.NO_CHANGE_EVENTS_THRESHOLD_DAYS).isEqualTo(EventSilenceDays.SHIPPED_DAYS);
        assertThat(EventTriggerSilenceSettingsService.DEFAULT_DAYS).isEqualTo(EventSilenceDays.SHIPPED_DAYS);
    }

    private static EventTriggerStatusSource sourceOf(List<UnitActivity> units) {
        return new EventTriggerStatusSource() {
            @Override
            public List<SourceStatus> sources() {
                return List.of();
            }

            @Override
            public List<UnitActivity> units() {
                return units;
            }

            @Override
            public Optional<TrafficCounters> traffic() {
                return Optional.empty();
            }
        };
    }
}

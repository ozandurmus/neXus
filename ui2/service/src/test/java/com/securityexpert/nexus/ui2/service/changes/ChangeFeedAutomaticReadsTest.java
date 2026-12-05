package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.schedule.ScheduledJobFamilyRepository;
import com.securityexpert.nexus.ui2.persistence.schedule.ScheduledJobFamilyRepository.Row;
import com.securityexpert.nexus.ui2.platform.BusinessHours;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedServiceTest.FakeRepository;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobSwitches;

/** The {@code automatic_reads} block: next windows from an explicit instant, the switch state, and the policy read mode. */
class ChangeFeedAutomaticReadsTest {
    /** 2026-12-05 10:00 GMT+3. */
    private static final Instant MORNING = Instant.parse("2026-12-05T07:00:00Z");
    /** 2026-12-05 23:30 GMT+3: the next window of both families is 00:00 of the next day. */
    private static final Instant LATE = Instant.parse("2026-12-05T20:30:00Z");
    /** 2026-12-06 00:30 GMT+3: inside the 00:00 window; the next policy read is the 06:00 one. */
    private static final Instant JUST_AFTER_MIDNIGHT = Instant.parse("2026-12-05T21:30:00Z");
    private static final Instant CHANGED = Instant.parse("2026-12-01T09:00:00Z");

    private final ScheduledJobFamilyRepository repository = mock(ScheduledJobFamilyRepository.class);
    private final ChangeFeedService.Permissions all = new ChangeFeedService.Permissions(true);

    private ScheduledJobSwitches switches(ScheduledJobSwitches.Deployment deployment) {
        Clock clock = Clock.fixed(MORNING, JobWindowPolicy.ZONE_ID);
        return new ScheduledJobSwitches(repository, deployment, new JobWindowPolicy(clock, 60),
                new BusinessHours(LocalTime.of(8, 0), LocalTime.of(20, 0)), clock, () -> Optional.of(true));
    }

    private ChangeFeedService service(ScheduledJobSwitches switches) {
        ChangeFeedService s = new ChangeFeedService(new FakeRepository(), mock(PolicyChangesService.class),
                new ChunkTextReader(mock(ArtefactStore.class)), FeedFixtures::plain, FeedFixtures::masked,
                new FakeDeviceConfigurationRepository());
        return switches == null ? s : s.withSchedule(switches);
    }

    private void rows(boolean configuration, boolean discovery) {
        Map<String, Row> rows = new LinkedHashMap<>();
        rows.put("configuration_refresh", new Row("configuration_refresh", configuration, "Synthetic", "admin-synthetic", CHANGED));
        rows.put("discovery_refresh", new Row("discovery_refresh", discovery, "Synthetic", "admin-synthetic", CHANGED));
        when(repository.readAll()).thenReturn(rows);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> item(Map<String, Object> block, String family) {
        return ((List<Map<String, Object>>) block.get("items")).stream().filter(i -> family.equals(i.get("family"))).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> modes(Map<String, Object> item) {
        return (Map<String, Object>) item.get("next_window_reads");
    }

    private ChangeFeedService on() {
        rows(true, true);
        return service(switches(new ScheduledJobSwitches.Deployment(true, true, false)));
    }

    @Test
    void bothFamiliesOnGiveTheNextWindowsAtTenInTheMorning() {
        Map<String, Object> block = on().automaticReads(MORNING);
        assertEquals("2026-12-05T07:00:00Z", block.get("as_of"));
        assertEquals(ChangeFeedService.AUTOMATIC_NOTE, block.get("note"));
        Map<String, Object> config = item(block, "configuration_refresh");
        assertEquals("ON", config.get("state"));
        assertEquals(Boolean.TRUE, config.get("will_run"));
        assertEquals("2026-12-06T00:00+03:00", config.get("next_window_at"));
        assertEquals(ChangeFeedService.FEEDS_CONFIGURATION, config.get("feeds"));
        assertFalse(config.containsKey("next_window_reads"));
        Map<String, Object> discovery = item(block, "discovery_refresh");
        assertEquals("ON", discovery.get("state"));
        assertEquals(Boolean.TRUE, discovery.get("will_run"));
        assertEquals("2026-12-05T12:00+03:00", discovery.get("next_window_at"));
        assertEquals(ChangeFeedService.FEEDS_POLICY, discovery.get("feeds"));
        assertEquals(2, ((List<?>) block.get("items")).size());
    }

    @Test
    void theNextWindowAcrossTheLateEveningBoundaryIsMidnightForBoth() {
        Map<String, Object> block = on().automaticReads(LATE);
        assertEquals("2026-12-06T00:00+03:00", item(block, "configuration_refresh").get("next_window_at"));
        assertEquals("2026-12-06T00:00+03:00", item(block, "discovery_refresh").get("next_window_at"));
    }

    @Test
    void checkPointPolicyReadsFullAtTheMidnightWindowAndChangedOnlyAtTheOthers() {
        ChangeFeedService s = on();
        Map<String, Object> atMidnight = modes(item(s.automaticReads(LATE), "discovery_refresh"));
        assertEquals("FULL", atMidnight.get("check_point"));
        assertEquals("FULL", atMidnight.get("palo_alto"), "Panorama is read in full every window");
        Map<String, Object> atNoon = modes(item(s.automaticReads(MORNING), "discovery_refresh"));
        assertEquals("CHANGED_ONLY", atNoon.get("check_point"));
        assertEquals("FULL", atNoon.get("palo_alto"));
        Map<String, Object> atSix = modes(item(s.automaticReads(JUST_AFTER_MIDNIGHT), "discovery_refresh"));
        assertEquals("CHANGED_ONLY", atSix.get("check_point"));
    }

    @Test
    void aSwitchedOffFamilyIsNotGoingToRun() {
        rows(false, true);
        Map<String, Object> block = service(switches(new ScheduledJobSwitches.Deployment(true, true, false))).automaticReads(MORNING);
        Map<String, Object> config = item(block, "configuration_refresh");
        assertEquals("OFF", config.get("state"));
        assertEquals(Boolean.FALSE, config.get("will_run"));
        assertEquals("ON", item(block, "discovery_refresh").get("state"), "the other family is judged by its own row");
    }

    @Test
    void aMissingRowIsOffLikeTheScheduler() {
        when(repository.readAll()).thenReturn(Map.of());
        Map<String, Object> block = service(switches(new ScheduledJobSwitches.Deployment(true, true, false))).automaticReads(MORNING);
        assertEquals("OFF", item(block, "configuration_refresh").get("state"));
        assertEquals(Boolean.FALSE, item(block, "discovery_refresh").get("will_run"));
    }

    @Test
    void theDeploymentMasterSwitchLocksBothWhateverTheRowsSay() {
        rows(true, true);
        Map<String, Object> block = service(switches(new ScheduledJobSwitches.Deployment(false, true, false))).automaticReads(MORNING);
        for (String family : List.of("configuration_refresh", "discovery_refresh")) {
            assertEquals("LOCKED", item(block, family).get("state"));
            assertEquals(Boolean.FALSE, item(block, family).get("will_run"));
            assertNotNull(item(block, family).get("next_window_at"), "the window stays; the screen says nothing is read");
        }
    }

    @Test
    void anUnreadableSwitchIsUnknownNeverOn() {
        when(repository.readAll()).thenThrow(new IllegalStateException("database down"));
        Map<String, Object> block = service(switches(new ScheduledJobSwitches.Deployment(true, true, false))).automaticReads(MORNING);
        for (String family : List.of("configuration_refresh", "discovery_refresh")) {
            Map<String, Object> item = item(block, family);
            assertEquals("UNKNOWN", item.get("state"));
            assertNull(item.get("will_run"));
            assertNull(item.get("next_window_at"));
        }
        assertNull(modes(item(block, "discovery_refresh")), "no read mode is promised when the schedule state is unknown");
    }

    @Test
    void noScheduleServiceMeansNoBlockAndTheRestOfTheAnswerIsUnchanged() {
        ChangeFeedService s = service(null);
        ChangeFeedResponse response = s.feed(new ChangeFeedService.Request(MORNING.minusSeconds(3600).toString(), MORNING.toString(),
                "", "", "", "", 10), false, all, MORNING);
        assertTrue(response.body().containsKey("automatic_reads"));
        assertNull(response.body().get("automatic_reads"));
        assertTrue(response.body().containsKey("coverage_by_device"));
    }

    @Test
    void theFeedAnswerCarriesTheBlockOnceASwitchServiceIsWiredAndItIsTheSameForTheMaskedView() {
        ChangeFeedService s = on();
        ChangeFeedService.Request request = new ChangeFeedService.Request(MORNING.minusSeconds(3600).toString(), MORNING.toString(),
                "", "", "", "", 10);
        Object plain = s.feed(request, false, all, MORNING).body().get("automatic_reads");
        Object masked = s.feed(request, true, all, MORNING).body().get("automatic_reads");
        assertNotNull(plain);
        assertEquals(plain, masked, "closed words, family keys, booleans and instants: nothing to mask");
    }
}

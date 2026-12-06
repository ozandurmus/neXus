package com.securityexpert.nexus.ui2.service.changes;

import static com.securityexpert.nexus.ui2.service.changes.ChangeFeedConfigDeviationTest.byDevice;
import static com.securityexpert.nexus.ui2.service.changes.ChangeFeedConfigDeviationTest.row;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ChangeState;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedServiceTest.FakeRepository;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;

/**
 * The stale-read window of {@code coverage_by_device} as a setting: no stored value or a failing read is today's 48
 * hours and says {@code DEFAULT}; a stored value moves the verdict, the stale count and the hours the answer names, all
 * from one read; the setting is cached for 60 seconds against an injected clock. Synthetic devices only; the clock is
 * injected and {@code now} is the parameter the feed is asked with.
 */
class ChangeFeedStaleWindowTest {
    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");
    private static final String CP = FeedFixtures.CP_DEVICE;
    private static final String PAN = FeedFixtures.PAN_DEVICE;

    final FakeRepository repository = new FakeRepository();
    final FakeDeviceConfigurationRepository configRepo = new FakeDeviceConfigurationRepository();
    final PolicyChangesService policy = mock(PolicyChangesService.class);
    final ChunkTextReader reader = new ChunkTextReader(mock(ArtefactStore.class));
    final ChangeFeedService.Permissions all = new ChangeFeedService.Permissions(true);
    final FakeChangeFeedSettingsRepository stored = new FakeChangeFeedSettingsRepository();
    final MutableClock clock = new MutableClock(NOW);

    static final class MutableClock extends Clock {
        Instant at;

        MutableClock(Instant at) {
            this.at = at;
        }

        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return at; }
    }

    ChangeFeedService service(Supplier<StaleWindow> window) {
        var inventory = ChangeFeedConfigDeviationTest.inventory();
        return new ChangeFeedService(repository, policy, reader,
                () -> new DefaultProjection(false, inventory, FeedFixtures.names(), null, null),
                () -> new DefaultProjection(true, inventory, FeedFixtures.names(), null, null), configRepo, window);
    }

    void read(String deviceId, String vendor, String runId, Duration age) {
        configRepo.recordRun(new ConfigurationRun(runId, deviceId, "job-" + runId, NOW.minus(age), vendor, "primary", true, "h-" + runId,
                "r-" + runId, 10, "art-" + runId, 0, java.util.Optional.empty(), ChangeState.UNCHANGED, List.of(), List.of(),
                java.util.Optional.empty()), null, "fp", "act");
    }

    ChangeFeedResponse feed(ChangeFeedService service) {
        return service.feed(new ChangeFeedService.Request(NOW.minus(Duration.ofHours(24)).toString(), NOW.toString(), "USER", "", "", "", 50),
                false, all, NOW);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> counts(ChangeFeedResponse r) {
        return (Map<String, Object>) byDevice(r).get("counts");
    }

    @Test
    void noStoredRowAndTheSeededRowAreTheDefaultOfFortyEightHours() {
        read(CP, "check_point", "cp-1", Duration.ofHours(47));
        read(PAN, "palo_alto", "pan-1", Duration.ofHours(49));
        for (FakeChangeFeedSettingsRepository repo : List.of(stored, new FakeChangeFeedSettingsRepository().seeded())) {
            ChangeFeedResponse response = feed(service(new ChangeFeedSettingsService(repo, clock)));
            assertEquals(48L, byDevice(response).get("stale_after_hours"));
            assertEquals("DEFAULT", byDevice(response).get("stale_after_source"));
            assertEquals(false, row(response, CP).get("stale"));
            assertEquals(true, row(response, PAN).get("stale"));
            assertEquals(1, counts(response).get("stale"));
        }
        // the constructor without a window is the same behaviour
        ChangeFeedResponse plain = feed(new ChangeFeedService(repository, policy, reader,
                () -> new DefaultProjection(false, ChangeFeedConfigDeviationTest.inventory(), FeedFixtures.names(), null, null),
                () -> new DefaultProjection(true, ChangeFeedConfigDeviationTest.inventory(), FeedFixtures.names(), null, null), configRepo));
        assertEquals(48L, byDevice(plain).get("stale_after_hours"));
        assertEquals("DEFAULT", byDevice(plain).get("stale_after_source"));
    }

    @Test
    void aFailingReadIsTheDefaultAndNeverFailsTheFeed() {
        read(PAN, "palo_alto", "pan-1", Duration.ofHours(49));
        stored.failRead = true;
        ChangeFeedResponse response = feed(service(new ChangeFeedSettingsService(stored, clock)));
        assertEquals("OK", byDevice(response).get("state"));
        assertEquals(48L, byDevice(response).get("stale_after_hours"));
        assertEquals("DEFAULT", byDevice(response).get("stale_after_source"));
        assertEquals(true, row(response, PAN).get("stale"));
        // even a supplier that throws is the default
        ChangeFeedResponse thrown = feed(service(() -> { throw new IllegalStateException("boom"); }));
        assertEquals(48L, byDevice(thrown).get("stale_after_hours"));
        assertEquals("DEFAULT", byDevice(thrown).get("stale_after_source"));
    }

    @Test
    void twelveHoursMakesAThirteenHourReadStaleAndAnElevenHourReadNot() {
        stored.set(12);
        read(CP, "check_point", "cp-1", Duration.ofHours(13));
        read(PAN, "palo_alto", "pan-1", Duration.ofHours(11));
        ChangeFeedResponse response = feed(service(new ChangeFeedSettingsService(stored, clock)));
        assertEquals(12L, byDevice(response).get("stale_after_hours"));
        assertEquals("SETTING", byDevice(response).get("stale_after_source"));
        assertEquals(true, row(response, CP).get("stale"));
        assertEquals(false, row(response, PAN).get("stale"));
        assertEquals(1, counts(response).get("stale"));
    }

    @Test
    void sevenDaysKeepsAHundredHourReadFresh() {
        stored.set(168);
        read(CP, "check_point", "cp-1", Duration.ofHours(100));
        ChangeFeedResponse response = feed(service(new ChangeFeedSettingsService(stored, clock)));
        assertEquals(168L, byDevice(response).get("stale_after_hours"));
        assertEquals(false, row(response, CP).get("stale"));
        assertEquals(0, counts(response).get("stale"));
    }

    @Test
    void aDeviceNeverReadStaysNeverReadWhateverTheWindow() {
        stored.set(6);
        read(CP, "check_point", "cp-1", Duration.ofHours(7));
        ChangeFeedResponse response = feed(service(new ChangeFeedSettingsService(stored, clock)));
        assertEquals("NEVER_READ", row(response, PAN).get("state"));
        assertEquals(false, row(response, PAN).get("stale"), "a device that was never read has no age to call stale");
        assertNull(row(response, PAN).get("newest_read_at"));
        assertEquals(true, row(response, CP).get("stale"));
    }

    @Test
    void theHoursTheAnswerNamesAreTheOnesTheVerdictUsedEvenWhenTheSettingChangesBetweenCalls() {
        read(CP, "check_point", "cp-1", Duration.ofHours(30));
        AtomicInteger calls = new AtomicInteger();
        // the first call says 24 h, any later call 100 h: one answer reads the supplier once
        ChangeFeedService service = service(() -> new StaleWindow(Duration.ofHours(calls.incrementAndGet() == 1 ? 24 : 100), "SETTING"));
        ChangeFeedResponse first = feed(service);
        assertEquals(24L, byDevice(first).get("stale_after_hours"));
        assertEquals(true, row(first, CP).get("stale"));
        assertEquals(1, calls.get());
        ChangeFeedResponse second = feed(service);
        assertEquals(100L, byDevice(second).get("stale_after_hours"));
        assertEquals(false, row(second, CP).get("stale"));
    }

    @Test
    void theSettingIsCachedForSixtySecondsAndAWriteDropsTheCache() {
        stored.set(24);
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored, clock);
        assertEquals(Duration.ofHours(24), settings.get().value());
        assertEquals(Duration.ofHours(24), settings.get().value());
        assertEquals(1, stored.reads, "the second read inside the minute is the cache");
        clock.at = NOW.plusSeconds(59);
        settings.get();
        assertEquals(1, stored.reads);
        clock.at = NOW.plusSeconds(60);
        stored.set(36);
        assertEquals(Duration.ofHours(36), settings.get().value());
        assertEquals(2, stored.reads, "after sixty seconds the stored value is read again");
        settings.update("actor-synthetic", Map.of("stale_after_hours", 72));
        assertEquals(Duration.ofHours(72), settings.get().value(), "a write is visible at once");
    }

    @Test
    void aFailedReadIsCachedAsTheDefaultForTheSameMinuteAndRecoversAfterIt() {
        stored.set(24);
        stored.failRead = true;
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored, clock);
        assertEquals("DEFAULT", settings.get().source());
        assertEquals(Duration.ofHours(48), settings.get().value());
        assertEquals(1, stored.reads);
        stored.failRead = false;
        clock.at = NOW.plusSeconds(61);
        assertEquals(Duration.ofHours(24), settings.get().value());
        assertEquals("SETTING", settings.get().source());
    }

    @Test
    void anUpdateRefusesWhatIsNotAWholeNumberInTheRangeAndStoresNothing() {
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored, clock);
        for (Object bad : new Object[] {5, 721, 0, -1, "abc", "48", 12.5, true, null}) {
            Map<String, Object> body = new java.util.HashMap<>();
            body.put("stale_after_hours", bad);
            ChangeFeedService.RefusedException e = assertThrows(ChangeFeedService.RefusedException.class,
                    () -> settings.update("actor-synthetic", body), String.valueOf(bad));
            assertEquals(400, e.refusal.status());
            assertEquals("CHANGE_FEED_SETTINGS_INVALID", e.refusal.code());
            assertEquals(true, e.refusal.message().contains("6 to 720"), "the range is in the words: " + e.refusal.message());
        }
        for (Map<String, Object> bad : new Map[] {Map.of(), Map.of("hours", 12), Map.of("stale_after_hours", 12, "x", 1)}) {
            assertEquals(400, assertThrows(ChangeFeedService.RefusedException.class, () -> settings.update("actor-synthetic", bad)).refusal.status());
        }
        assertThrows(ChangeFeedService.RefusedException.class, () -> settings.update("actor-synthetic", null));
        assertEquals(0, stored.writes);
    }

    @Test
    void anUpdateStoresTheEdgesTheSameValueIsANoOpAndTheViewSaysWhereTheValueComesFrom() {
        stored.seeded();
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored, clock);
        Map<String, Object> before = settings.view(true);
        assertEquals(48L, before.get("stale_after_hours"));
        assertEquals("DEFAULT", before.get("source"));
        assertNull(before.get("updated_at"));
        assertEquals(48, before.get("default_hours"));
        assertEquals(6, before.get("min_hours"));
        assertEquals(720, before.get("max_hours"));
        assertEquals(true, before.get("can_write"));

        assertEquals(6L, settings.update("actor-synthetic", Map.of("stale_after_hours", 6)).get("stale_after_hours"));
        assertEquals(720L, settings.update("actor-synthetic", Map.of("stale_after_hours", 720)).get("stale_after_hours"));
        assertEquals(2, stored.writes);
        Map<String, Object> same = settings.update("actor-synthetic", Map.of("stale_after_hours", 720));
        assertEquals(2, stored.writes, "the same value writes nothing");
        assertEquals("SETTING", same.get("source"));
        assertEquals("2026-12-05T10:00:00Z", same.get("updated_at"));
        assertEquals("actor-synthetic", stored.lastActor);
        // returning to 48 is a write (the row holds 720), and the source stays SETTING: an operator chose it
        Map<String, Object> back = settings.update("actor-synthetic", Map.of("stale_after_hours", 48));
        assertEquals(3, stored.writes);
        assertEquals(48L, back.get("stale_after_hours"));
        assertEquals("SETTING", back.get("source"));
    }

    @Test
    void aFailingStoreIsAnHonestRefusalNotASilentDefault() {
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored, clock);
        stored.failRead = true;
        assertEquals(503, assertThrows(ChangeFeedService.RefusedException.class, () -> settings.view(true)).refusal.status());
        assertEquals(503, assertThrows(ChangeFeedService.RefusedException.class,
                () -> settings.update("actor-synthetic", Map.of("stale_after_hours", 12))).refusal.status());
        stored.failRead = false;
        stored.failWrite = true;
        assertEquals(503, assertThrows(ChangeFeedService.RefusedException.class,
                () -> settings.update("actor-synthetic", Map.of("stale_after_hours", 12))).refusal.status());
        assertEquals(0, stored.writes);
    }
}

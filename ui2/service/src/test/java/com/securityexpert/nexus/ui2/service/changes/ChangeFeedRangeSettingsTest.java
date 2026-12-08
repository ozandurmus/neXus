package com.securityexpert.nexus.ui2.service.changes;

import static com.securityexpert.nexus.ui2.service.changes.ChangeFeedConfigDeviationTest.byDevice;
import static com.securityexpert.nexus.ui2.service.changes.ChangeFeedConfigDeviationTest.row;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ChangeState;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedServiceTest.FakeRepository;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;

/**
 * The Changes feed's default range, longest range and failed-read look-back as settings: no stored row (or a failing
 * read) is today's 24 hours / 31 days / 7 days and says DEFAULT; a stored value moves the range of a request without a
 * start, the refusal of a longer one, the failed-read look-back and the sentence that names it, all from one read. Synthetic
 * devices only; the clock is injected and {@code now} is the parameter the feed is asked with.
 */
class ChangeFeedRangeSettingsTest {
    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");
    private static final String CP = FeedFixtures.CP_DEVICE;

    final FakeRepository repository = new FakeRepository();
    final FakeDeviceConfigurationRepository configRepo = new FakeDeviceConfigurationRepository();
    final PolicyChangesService policy = mock(PolicyChangesService.class);
    final ChunkTextReader reader = new ChunkTextReader(mock(ArtefactStore.class));
    final ChangeFeedService.Permissions all = new ChangeFeedService.Permissions(true);
    final FakeChangeFeedSettingsRepository stored = new FakeChangeFeedSettingsRepository();
    final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    ChangeFeedService service(Supplier<FeedWindows> windows) {
        var inventory = ChangeFeedConfigDeviationTest.inventory();
        return new ChangeFeedService(repository, policy, reader,
                () -> new DefaultProjection(false, inventory, FeedFixtures.names(), null, null),
                () -> new DefaultProjection(true, inventory, FeedFixtures.names(), null, null), configRepo,
                () -> StaleWindow.DEFAULT, windows);
    }

    ChangeFeedService service(ChangeFeedSettingsService settings) {
        return service(settings::feedWindows);
    }

    ChangeFeedService.Request request(String from, String to) {
        return new ChangeFeedService.Request(from, to, "", "", "", "", 50);
    }

    void read(String deviceId, String vendor, String runId, Duration age) {
        configRepo.recordRun(new ConfigurationRun(runId, deviceId, "job-" + runId, NOW.minus(age), vendor, "primary", true, "h-" + runId,
                "r-" + runId, 10, "art-" + runId, 0, java.util.Optional.empty(), ChangeState.UNCHANGED, List.of(), List.of(),
                java.util.Optional.empty()), null, "fp", "act");
    }

    void failedJob(String id, Duration age) {
        repository.jobs.add(new ChangeFeedRepository.JobRow(id, "cp_configuration_collect", CP, "device", null, "fp", "FAILED", "FAILED",
                "SYNTHETIC", NOW.minus(age), NOW.minus(age).plusSeconds(20)));
    }

    @Test
    void noStoredRowAndTheSeededRowAreTheDefaultsExactlyAsToday() {
        for (FakeChangeFeedSettingsRepository repo : List.of(stored, new FakeChangeFeedSettingsRepository().seeded())) {
            ChangeFeedService service = service(new ChangeFeedSettingsService(repo, clock));
            ChangeFeedService.Window w = service.window(request("", ""), NOW);
            assertEquals(NOW.minus(Duration.ofHours(24)), w.from());
            assertEquals(NOW, w.to());
            assertEquals(7L, byDevice(service.feed(request("", ""), false, all, NOW)).get("failure_lookback_days"));
            var refused = assertThrows(ChangeFeedService.RefusedException.class,
                    () -> service.window(request(NOW.minus(Duration.ofDays(32)).toString(), NOW.toString()), NOW));
            assertEquals("The range may span at most 31 days.", refused.refusal.message());
        }
        assertEquals(FeedWindows.DEFAULT, new ChangeFeedSettingsService(stored, clock).feedWindows());
        assertEquals("DEFAULT", FeedWindows.DEFAULT.source());
    }

    @Test
    void aStoredDefaultRangeOfSixHoursIsTheRangeOfARequestWithoutAStart() {
        stored.setWindows(6, 31, 7);
        ChangeFeedService service = service(new ChangeFeedSettingsService(stored, clock));
        ChangeFeedService.Window w = service.window(request("", ""), NOW);
        assertEquals(NOW.minus(Duration.ofHours(6)), w.from());
        assertEquals(NOW, w.to());
        // a request with its own start keeps it, and a request with an end counts back from that end
        Instant end = NOW.minus(Duration.ofDays(2));
        assertEquals(end.minus(Duration.ofHours(6)), service.window(request("", end.toString()), NOW).from());
        assertEquals(NOW.minus(Duration.ofHours(10)), service.window(request(NOW.minus(Duration.ofHours(10)).toString(), ""), NOW).from());
    }

    @Test
    void aStoredLongestRangeOfSevenDaysRefusesAnEightDayRangeWithTheNumberInTheWords() {
        stored.setWindows(24, 7, 7);
        ChangeFeedService service = service(new ChangeFeedSettingsService(stored, clock));
        var refused = assertThrows(ChangeFeedService.RefusedException.class,
                () -> service.window(request(NOW.minus(Duration.ofDays(8)).toString(), NOW.toString()), NOW));
        assertEquals(400, refused.refusal.status());
        assertEquals("RANGE_TOO_LONG", refused.refusal.code());
        assertTrue(refused.refusal.message().contains("at most 7 days"), refused.refusal.message());
        // exactly seven days is still served
        assertEquals(NOW.minus(Duration.ofDays(7)), service.window(request(NOW.minus(Duration.ofDays(7)).toString(), NOW.toString()), NOW).from());
        // and one day says "1 day"
        stored.setWindows(24, 1, 7);
        ChangeFeedService one = service(new ChangeFeedSettingsService(stored, clock));
        assertTrue(assertThrows(ChangeFeedService.RefusedException.class,
                () -> one.window(request(NOW.minus(Duration.ofDays(2)).toString(), NOW.toString()), NOW)).refusal.message().contains("at most 1 day."));
    }

    @Test
    void aStoredLookbackOfTwoDaysDropsAFailureThreeDaysOldKeepsOneDayOldAndTheSentenceSaysTwoDays() {
        stored.setWindows(24, 31, 2);
        read(CP, "check_point", "cp-1", Duration.ofDays(5));
        failedJob("j-old", Duration.ofDays(3));
        ChangeFeedResponse old = service(new ChangeFeedSettingsService(stored, clock)).feed(request("", ""), false, all, NOW);
        assertEquals("READ", row(old, CP).get("state"), "a failure three days ago is outside a two-day look-back");
        assertEquals(2L, byDevice(old).get("failure_lookback_days"));
        assertTrue(String.valueOf(byDevice(old).get("note")).contains("within the last 2 days"), String.valueOf(byDevice(old).get("note")));

        failedJob("j-new", Duration.ofDays(1));
        ChangeFeedResponse fresh = service(new ChangeFeedSettingsService(stored, clock)).feed(request("", ""), false, all, NOW);
        assertEquals("LAST_READ_FAILED", row(fresh, CP).get("state"));
        assertEquals(1, row(fresh, CP).get("failed_reads_since"), "only the job one day ago counts");
    }

    @Test
    void theDefaultLookbackStillSeesAFailureThreeDaysOldAndSaysSevenDays() {
        read(CP, "check_point", "cp-1", Duration.ofDays(5));
        failedJob("j-old", Duration.ofDays(3));
        ChangeFeedResponse response = service(new ChangeFeedSettingsService(stored, clock)).feed(request("", ""), false, all, NOW);
        assertEquals("LAST_READ_FAILED", row(response, CP).get("state"));
        assertEquals(7L, byDevice(response).get("failure_lookback_days"));
        assertTrue(String.valueOf(byDevice(response).get("note")).contains("within the last 7 days"));
    }

    @Test
    void aFailingSettingsReadAndAThrowingSupplierAreTheDefaultsAndNeverFailTheFeed() {
        stored.failRead = true;
        ChangeFeedService service = service(new ChangeFeedSettingsService(stored, clock));
        assertEquals(NOW.minus(Duration.ofHours(24)), service.window(request("", ""), NOW).from());
        assertEquals("OK", byDevice(service.feed(request("", ""), false, all, NOW)).get("state"));
        ChangeFeedService thrown = service(() -> { throw new IllegalStateException("boom"); });
        assertEquals(NOW.minus(Duration.ofHours(24)), thrown.window(request("", ""), NOW).from());
        ChangeFeedService empty = service(() -> null);
        assertEquals(NOW.minus(Duration.ofHours(24)), empty.window(request("", ""), NOW).from());
    }

    @Test
    void theFeedWindowsAreReadOncePerAnswer() {
        int[] reads = {0};
        ChangeFeedService service = service(() -> {
            reads[0]++;
            return new FeedWindows(Duration.ofHours(reads[0] == 1 ? 6 : 12), Duration.ofDays(31), Duration.ofDays(7), "SETTING");
        });
        service.feed(request("", ""), false, all, NOW);
        assertEquals(1, reads[0]);
    }

    @Test
    void theViewAnswersTheValuesTheirDefaultsTheirBoundsAndTheSourceOfTheGroup() {
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored.seeded(), clock);
        Map<String, Object> view = settings.view(true);
        assertEquals(24L, view.get("default_range_hours"));
        assertEquals(31L, view.get("max_range_days"));
        assertEquals(7L, view.get("failure_lookback_days"));
        assertEquals("DEFAULT", view.get("range_source"));
        assertEquals(Map.of("default_range_hours", 24, "max_range_days", 31, "failure_lookback_days", 7), view.get("range_defaults"));
        assertEquals(Map.of("default_range_hours", 1, "max_range_days", 1, "failure_lookback_days", 1), view.get("range_min"));
        assertEquals(Map.of("default_range_hours", 168, "max_range_days", 31, "failure_lookback_days", 31), view.get("range_max"));
        // the stale group keeps its own flat keys
        assertEquals(48L, view.get("stale_after_hours"));
        assertEquals("DEFAULT", view.get("source"));

        settings.update("actor-synthetic", Map.of("default_range_hours", 6));
        Map<String, Object> after = settings.view(true);
        assertEquals(6L, after.get("default_range_hours"));
        assertEquals("SETTING", after.get("range_source"));
        assertEquals(48L, after.get("stale_after_hours"), "the stale window keeps its value");
        // the feed sees it at once (a write drops the cache)
        assertEquals(Duration.ofHours(6), settings.feedWindows().defaultRange());
        assertEquals("SETTING", settings.feedWindows().source());
    }

    @Test
    void anUpdateTakesAnySubsetKeepsTheAbsentKeysAndTheSameValuesAreANoOp() {
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored.seeded(), clock);
        settings.update("actor-synthetic", Map.of("max_range_days", 14));
        assertEquals(1, stored.writes);
        Map<String, Object> view = settings.update("actor-synthetic", Map.of("failure_lookback_days", 3, "default_range_hours", 48));
        assertEquals(2, stored.writes);
        assertEquals(14L, view.get("max_range_days"));
        assertEquals(3L, view.get("failure_lookback_days"));
        assertEquals(48L, view.get("default_range_hours"));
        assertEquals(48L, view.get("stale_after_hours"));
        settings.update("actor-synthetic", Map.of("max_range_days", 14, "failure_lookback_days", 3));
        assertEquals(2, stored.writes, "the same values store nothing");
        // the edges
        settings.update("actor-synthetic", Map.of("default_range_hours", 1, "max_range_days", 1, "failure_lookback_days", 1));
        settings.update("actor-synthetic", Map.of("default_range_hours", 24, "max_range_days", 31, "failure_lookback_days", 31));
        settings.update("actor-synthetic", Map.of("default_range_hours", 168));
        assertEquals(168, stored.row.orElseThrow().defaultRangeHours());
    }

    @Test
    void anUpdateRefusesOutOfRangeNonIntegerNullAndUnknownKeysAndStoresNothing() {
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored.seeded(), clock);
        Map<String, Integer[]> bounds = Map.of("default_range_hours", new Integer[] {0, 169}, "max_range_days", new Integer[] {0, 32},
                "failure_lookback_days", new Integer[] {0, 32});
        for (var entry : bounds.entrySet()) {
            for (Object bad : new Object[] {entry.getValue()[0], entry.getValue()[1], -1, "abc", "7", 1.5, true, null}) {
                Map<String, Object> body = new HashMap<>();
                body.put(entry.getKey(), bad);
                var refused = assertThrows(ChangeFeedService.RefusedException.class, () -> settings.update("actor-synthetic", body),
                        entry.getKey() + "=" + bad);
                assertEquals(400, refused.refusal.status());
                assertEquals("CHANGE_FEED_SETTINGS_INVALID", refused.refusal.code());
                assertTrue(refused.refusal.message().contains(entry.getKey()), refused.refusal.message());
            }
        }
        for (Map<String, Object> bad : List.<Map<String, Object>>of(Map.of(), Map.of("hours", 12), Map.of("max_range_days", 7, "x", 1))) {
            assertEquals(400, assertThrows(ChangeFeedService.RefusedException.class, () -> settings.update("actor-synthetic", bad)).refusal.status());
        }
        assertEquals(0, stored.writes);
    }

    @Test
    void aDefaultRangeAboveTheLongestRangeIsRefusedWithBothNumbersInTheWords() {
        ChangeFeedSettingsService settings = new ChangeFeedSettingsService(stored.seeded(), clock);
        var both = assertThrows(ChangeFeedService.RefusedException.class,
                () -> settings.update("actor-synthetic", Map.of("default_range_hours", 100, "max_range_days", 4)));
        assertEquals(400, both.refusal.status());
        assertTrue(both.refusal.message().contains("100") && both.refusal.message().contains("4 days") && both.refusal.message().contains("96"),
                both.refusal.message());
        // the same rule from one side: shortening the longest range below the stored default range
        settings.update("actor-synthetic", Map.of("default_range_hours", 72));
        assertEquals(400, assertThrows(ChangeFeedService.RefusedException.class,
                () -> settings.update("actor-synthetic", Map.of("max_range_days", 2))).refusal.status());
        // equal is allowed
        settings.update("actor-synthetic", Map.of("max_range_days", 3));
        assertEquals(2, stored.writes, "only the two accepted updates are stored, the refused ones write nothing");
        assertEquals(3, stored.row.orElseThrow().maxRangeDays());
    }

    @Test
    void aStoredRowOutsideTheBoundsOrWithADefaultAboveTheLongestRangeReadsAsTheDefaults() {
        stored.setWindows(100, 2, 7); // 100 h > 48 h: cannot be written, but a read never trusts the store blindly
        assertEquals(FeedWindows.DEFAULT, new ChangeFeedSettingsService(stored, clock).feedWindows());
        stored.setWindows(500, 31, 7);
        assertEquals(FeedWindows.DEFAULT, new ChangeFeedSettingsService(stored, clock).feedWindows());
    }

    @Test
    void theWindowsAreCachedForSixtySecondsAgainstTheInjectedClock() {
        stored.setWindows(6, 31, 7);
        ChangeFeedSettingsService first = new ChangeFeedSettingsService(stored, clock);
        assertEquals(Duration.ofHours(6), first.feedWindows().defaultRange());
        first.feedWindows();
        first.get();
        assertEquals(1, stored.reads, "the stale window and the feed windows share one cached read");
    }
}

package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ChangeState;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationEntry;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationEntry.DeviationKind;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationSummary;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.changes.ChangeFeedServiceTest.FakeRepository;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;

/**
 * The {@code config_deviation} source and the {@code coverage_by_device} block of the change feed, over synthetic runs
 * of all four vendors (names and counts only, 192.0.2.x-free: the feed never carries an address). The clock is the
 * {@code now} the feed is asked with.
 */
class ChangeFeedConfigDeviationTest {
    private static final Instant NOW = Instant.parse("2026-12-01T09:00:00Z");
    private static final Instant FROM = NOW.minus(Duration.ofHours(24));
    private static final String ASA = "dev-asa-1";
    private static final String FORTI = "dev-forti-1";
    private static final String CP = FeedFixtures.CP_DEVICE;
    private static final String PAN = FeedFixtures.PAN_DEVICE;

    final FakeRepository repository = new FakeRepository();
    final FakeDeviceConfigurationRepository configRepo = new FakeDeviceConfigurationRepository();
    final PolicyChangesService policy = mock(PolicyChangesService.class);
    final ChunkTextReader reader = new ChunkTextReader(mock(ArtefactStore.class));
    final ChangeFeedService.Permissions all = new ChangeFeedService.Permissions(true);

    static List<DeviceSummaryRecord> inventory() {
        List<DeviceSummaryRecord> list = new ArrayList<>(FeedFixtures.inventory());
        list.add(FeedFixtures.device(ASA, "cisco_asa", "FW-TANGO-04", null));
        list.add(FeedFixtures.device(FORTI, "fortinet", "FW-JULIET-06", null));
        return list;
    }

    ChangeFeedService service(List<DeviceSummaryRecord> inventory, DeviceConfigurationRepository config) {
        return new ChangeFeedService(repository, policy, reader,
                () -> new DefaultProjection(false, inventory, FeedFixtures.names(), null, null),
                () -> new DefaultProjection(true, inventory, FeedFixtures.names(), maskingSession(), null),
                config);
    }

    private static com.securityexpert.nexus.ui2.service.systemlog.LogMasking.Session maskingSession() {
        return new com.securityexpert.nexus.ui2.service.systemlog.LogMasking(FeedFixtures.KEY,
                () -> com.securityexpert.nexus.ui2.sanitizer.core.KnownNames.NONE).session();
    }

    ChangeFeedService service() {
        return service(inventory(), configRepo);
    }

    static ConfigurationDeviationEntry entry(String context, String section, DeviationKind kind, int oldCount, int newCount) {
        return new ConfigurationDeviationEntry(context, section, Optional.empty(), kind, oldCount, newCount);
    }

    void run(String deviceId, String vendor, String runId, Instant at, String state, ConfigurationDeviationSummary summary) {
        configRepo.recordRun(new ConfigurationRun(runId, deviceId, "job-" + runId, at, vendor, "primary", true, "h-" + runId, "r-" + runId,
                10, "art-" + runId, 0, Optional.empty(), state, List.of(), List.of(), Optional.ofNullable(summary)), null, "fp", "act");
    }

    void changed(String deviceId, String vendor, String runId, Instant at, ConfigurationDeviationEntry... entries) {
        run(deviceId, vendor, runId, at, ChangeState.CHANGED,
                new ConfigurationDeviationSummary(ConfigurationDeviationSummary.Status.COMPUTED, List.of(entries)));
    }

    ChangeFeedService.Request request(String vendor, String device, String cursor, int limit) {
        return new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "USER", vendor, device, cursor, limit);
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> events(ChangeFeedResponse r) {
        return (List<Map<String, Object>>) r.body().get("events");
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> coverageOf(ChangeFeedResponse r, String source) {
        for (Map<String, Object> c : (List<Map<String, Object>>) r.body().get("coverage")) {
            if (source.equals(c.get("source"))) return c;
        }
        throw new AssertionError("no coverage entry for " + source);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> byDevice(ChangeFeedResponse r) {
        return (Map<String, Object>) r.body().get("coverage_by_device");
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> rows(ChangeFeedResponse r) {
        return (List<Map<String, Object>>) byDevice(r).get("rows");
    }

    @SuppressWarnings("unchecked")
    static List<String> diffTexts(Map<String, Object> event) {
        return ((List<Map<String, Object>>) event.get("diff")).stream().map(d -> d.get("op") + "|" + d.get("text")).toList();
    }

    static Map<String, Object> row(ChangeFeedResponse r, String deviceId) {
        return rows(r).stream().filter(m -> deviceId.equals(m.get("device_id"))).findFirst().orElseThrow();
    }

    ChangeFeedResponse feed(String vendor, String device) {
        return service().feed(request(vendor, device, "", 50), false, all, NOW);
    }

    @Test
    void entriesOfAllFourKindsAndAllFourVendorsBecomeOneEventPerRunWithSectionWordsAndNoValue() {
        changed(CP, "check_point", "r-cp", NOW.minusSeconds(3600),
                entry("", "static-route", DeviationKind.MODIFIED, 4, 4), entry("", "bgp", DeviationKind.ADDED, 0, 3));
        changed(PAN, "palo_alto", "r-pan", NOW.minusSeconds(7200), entry("vsys1", "rulebase", DeviationKind.RECOUNTED, 12, 14),
                entry("shared", "zone", DeviationKind.REMOVED, 2, 0));
        changed(ASA, "cisco_asa", "r-asa", NOW.minusSeconds(10800), entry("", "access list", DeviationKind.RECOUNTED, 5, 6));
        changed(FORTI, "fortinet", "r-forti", NOW.minusSeconds(14400), entry("root", "firewall policy", DeviationKind.ADDED, 0, 9));

        ChangeFeedResponse response = feed("", "");
        List<Map<String, Object>> events = events(response).stream().filter(e -> "config_deviation".equals(e.get("source"))).toList();
        assertEquals(List.of("config:" + CP + ":r-cp", "config:" + PAN + ":r-pan", "config:" + ASA + ":r-asa", "config:" + FORTI + ":r-forti"),
                events.stream().map(e -> (String) e.get("key")).toList());
        Map<String, Object> cp = events.get(0);
        assertEquals("USER", cp.get("kind"));
        assertEquals("UNKNOWN", cp.get("actor"));
        assertEquals(CP, cp.get("device_id"));
        assertEquals("check_point", cp.get("vendor"));
        assertEquals("configuration changed · 2 sections", cp.get("what"));
        assertEquals(List.of("+|section bgp added", " |section static-route modified"), diffTexts(cp));
        assertEquals(List.of("-|section zone removed · context shared", " |section rulebase: entries 12 -> 14 · context vsys1"), diffTexts(events.get(1)).stream()
                .sorted(java.util.Comparator.comparing((String t) -> t.charAt(0) == '-' ? 0 : 1)).toList());
        assertEquals(List.of(" |section access list: entries 5 -> 6"), diffTexts(events.get(2)));
        assertEquals(List.of("+|section firewall policy added · context root"), diffTexts(events.get(3)));
        assertEquals("OK", coverageOf(response, "config_deviation").get("state"));
        assertEquals(4, coverageOf(response, "config_deviation").get("events"));
        // no value, no address, nothing but section words and counts
        for (Map<String, Object> e : events) {
            for (String line : diffTexts(e)) assertTrue(line.matches("[-+ ]\\|section [A-Za-z0-9 -]+( added| removed| modified|: entries \\d+ -> \\d+)( · context [a-z0-9]+)?"), line);
        }
    }

    @Test
    void theVendorFilterTheDeviceFilterAndTheWindowApply() {
        changed(CP, "check_point", "r-cp", NOW.minusSeconds(3600), entry("", "bgp", DeviationKind.ADDED, 0, 1));
        changed(FORTI, "fortinet", "r-forti", NOW.minusSeconds(7200), entry("root", "router static", DeviationKind.ADDED, 0, 1));
        changed(FORTI, "fortinet", "r-forti-old", NOW.minus(Duration.ofHours(30)), entry("root", "router static", DeviationKind.REMOVED, 1, 0));
        run(PAN, "palo_alto", "r-pan-same", NOW.minusSeconds(1800), ChangeState.UNCHANGED, null);

        List<String> forti = events(feed("fortinet", "")).stream().map(e -> (String) e.get("key")).toList();
        assertEquals(List.of("config:" + FORTI + ":r-forti"), forti, "the older run is outside the window; an unchanged run is no event");
        assertEquals(List.of("config:" + CP + ":r-cp"), events(feed("", CP)).stream().map(e -> (String) e.get("key")).toList());
        assertTrue(events(feed("palo_alto", "")).isEmpty());
        assertEquals(2, events(feed("", "")).size());
    }

    @Test
    void aChangedRunWithoutAComputedSummaryIsUnknownNotQuiet() {
        run(ASA, "cisco_asa", "r-nc", NOW.minusSeconds(600), ChangeState.CHANGED, ConfigurationDeviationSummary.notComputable());
        ChangeFeedResponse response = feed("", "");
        Map<String, Object> e = events(response).get(0);
        assertEquals("UNKNOWN", e.get("tone"));
        assertEquals("configuration changed · which sections is UNKNOWN", e.get("what"));
        assertTrue(diffTexts(e).isEmpty());
        assertTrue(String.valueOf(coverageOf(response, "config_deviation").get("note")).contains("1 run changed with the sections not known"));
    }

    @Test
    void aFailingDeviationReadIsANamedCoverageStateAndTheOtherSourcesStillAnswer() {
        DeviceConfigurationRepository broken = mock(DeviceConfigurationRepository.class);
        when(broken.findPrimaryRunHeadsSince(any())).thenThrow(new IllegalStateException("db down"));
        repository.alerts.add(new ChangeFeedRepository.CrashAlertRow("a1", CP, "fwk", 1, 1L, "j-log", NOW.minusSeconds(900)));
        ChangeFeedResponse response = service(inventory(), broken).feed(new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "", "", "", "", 50), false, all, NOW);
        Map<String, Object> c = coverageOf(response, "config_deviation");
        assertEquals("UNAVAILABLE", c.get("state"));
        assertEquals("query failed: IllegalStateException", c.get("note"));
        assertEquals("OK", coverageOf(response, "device_crash_alert").get("state"));
        assertEquals(1, events(response).stream().filter(e -> "device_crash_alert".equals(e.get("source"))).count());
        assertEquals("UNAVAILABLE", byDevice(response).get("state"));
        assertTrue(rows(response).isEmpty(), "an unreadable block lists no device as read");
    }

    @Test
    void noStoredRunAtAllIsEmptyAndNamed() {
        ChangeFeedResponse response = feed("", "");
        assertEquals("EMPTY", coverageOf(response, "config_deviation").get("state"));
        assertTrue(events(response).isEmpty());
    }

    @Test
    void keysAreDeterministicAndPagingAcrossAPageBoundaryShowsEveryEventOnce() {
        Instant same = NOW.minusSeconds(3600);
        changed(CP, "check_point", "r1", same, entry("", "bgp", DeviationKind.ADDED, 0, 1));
        changed(PAN, "palo_alto", "r2", same, entry("shared", "zone", DeviationKind.ADDED, 0, 1));
        changed(ASA, "cisco_asa", "r3", same, entry("", "route", DeviationKind.ADDED, 0, 1));
        changed(FORTI, "fortinet", "r4", NOW.minusSeconds(7200), entry("root", "router static", DeviationKind.ADDED, 0, 1));

        Set<String> seen = new HashSet<>();
        List<String> order = new ArrayList<>();
        String cursor = "";
        int pages = 0;
        do {
            ChangeFeedResponse r = service().feed(request("", "", cursor, 2), false, all, NOW);
            for (Map<String, Object> e : events(r)) {
                assertTrue(seen.add((String) e.get("key")), "shown twice: " + e.get("key"));
                order.add((String) e.get("key"));
            }
            cursor = (String) r.body().get("next_cursor");
            pages++;
        } while (!cursor.isEmpty() && pages < 6);
        assertEquals(4, seen.size());
        List<String> onePage = events(service().feed(request("", "", "", 50), false, all, NOW)).stream().map(e -> (String) e.get("key")).toList();
        assertEquals(onePage, order, "paged order equals the one-page order, and the keys are the same on every request");
        assertEquals(List.of("config:" + CP + ":r1", "config:" + PAN + ":r2", "config:" + ASA + ":r3", "config:" + FORTI + ":r4").stream().sorted().toList().size(), onePage.size());
    }

    @Test
    void theMaskedViewShowsPseudonymsAndNeverTheRawDeviceName() {
        changed(CP, "check_point", "r-cp", NOW.minusSeconds(3600), entry("", "bgp", DeviationKind.ADDED, 0, 1));
        run(PAN, "palo_alto", "r-pan", NOW.minusSeconds(3600), ChangeState.UNCHANGED, null);
        ChangeFeedResponse masked = service().feed(request("", "", "", 50), true, all, NOW);
        assertTrue(masked.masked());
        String body = masked.body().toString();
        assertFalse(body.contains(FeedFixtures.CP_HOST), body);
        assertFalse(body.contains(FeedFixtures.PAN_HOST), body);
        assertEquals(FeedFixtures.masked().device(CP), events(masked).get(0).get("device_name"));
        assertEquals(FeedFixtures.masked().device(PAN), row(masked, PAN).get("device_name"));
    }

    @Test
    void whenMaskingIsUnavailableTheDeviationSourceSaysSoInsteadOfShowingNames() {
        changed(CP, "check_point", "r-cp", NOW.minusSeconds(3600), entry("", "bgp", DeviationKind.ADDED, 0, 1));
        ChangeFeedService closed = new ChangeFeedService(repository, policy, reader, FeedFixtures::plain, FeedFixtures::maskedWithoutText, configRepo);
        ChangeFeedResponse response = closed.feed(request("", "", "", 50), true, all, NOW);
        assertEquals("UNAVAILABLE", coverageOf(response, "config_deviation").get("state"));
        assertTrue(events(response).isEmpty());
    }

    @Test
    void lastSuccessfulReadPerDeviceNamesFreshFailedNeverAndStaleReads() {
        run(CP, "check_point", "cp-1", NOW.minusSeconds(3600), ChangeState.UNCHANGED, null);              // read 1 h ago
        run(PAN, "palo_alto", "pan-1", NOW.minus(Duration.ofHours(30)), ChangeState.UNCHANGED, null);     // good read 30 h ago
        repository.jobs.add(new ChangeFeedRepository.JobRow("jf", "pan_configuration_collect", PAN, "device", null, "fp", "FAILED", "FAILED",
                "SYNTHETIC", NOW.minus(Duration.ofHours(6)), NOW.minus(Duration.ofHours(6)).plusSeconds(20)));
        run(FORTI, "fortinet", "fg-1", NOW.minus(Duration.ofHours(60)), ChangeState.UNCHANGED, null);     // older than 2 days
        // the ASA has never been read

        ChangeFeedResponse response = feed("", "");
        Map<String, Object> block = byDevice(response);
        assertEquals("OK", block.get("state"));
        assertEquals(48L, block.get("stale_after_hours"));
        assertEquals(4, block.get("total"));
        assertEquals(0, block.get("more"));
        assertEquals(Map.of("read", 2, "last_read_failed", 1, "never_read", 1, "stale", 1), block.get("counts"));

        Map<String, Object> cp = row(response, CP);
        assertEquals("READ", cp.get("state"));
        assertEquals(NOW.minusSeconds(3600).toString(), cp.get("newest_read_at"));
        assertEquals(false, cp.get("stale"));
        Map<String, Object> pan = row(response, PAN);
        assertEquals("LAST_READ_FAILED", pan.get("state"));
        assertEquals(NOW.minus(Duration.ofHours(30)).toString(), pan.get("newest_read_at"), "the older good read is still named");
        assertEquals(1, pan.get("failed_reads_since"));
        Map<String, Object> forti = row(response, FORTI);
        assertEquals("READ", forti.get("state"));
        assertEquals(true, forti.get("stale"));
        Map<String, Object> asa = row(response, ASA);
        assertEquals("NEVER_READ", asa.get("state"));
        assertNull(asa.get("newest_read_at"));
        // worst first: never read, failed, stale, then the fresh one
        assertEquals(List.of(ASA, PAN, FORTI, CP), rows(response).stream().map(m -> (String) m.get("device_id")).toList());
    }

    @Test
    void aFailedJobOlderThanTheNewestReadDoesNotMakeItFailedAndAnUnreadableJobsTableIsNamed() {
        run(CP, "check_point", "cp-1", NOW.minusSeconds(3600), ChangeState.UNCHANGED, null);
        repository.jobs.add(new ChangeFeedRepository.JobRow("jf", "cp_configuration_collect", CP, "device", null, "fp", "FAILED", "FAILED",
                null, NOW.minus(Duration.ofHours(5)), NOW.minus(Duration.ofHours(5)).plusSeconds(20)));
        ChangeFeedResponse response = feed("", CP);
        assertEquals("READ", row(response, CP).get("state"));
        assertEquals("OK", byDevice(response).get("failed_reads"));

        repository.fail = true;
        ChangeFeedResponse jobsDown = feed("", CP);
        assertEquals("UNAVAILABLE", byDevice(jobsDown).get("failed_reads"), "whether a collection failed is then unknown, and the block says so");
        assertEquals("READ", row(jobsDown, CP).get("state"));
    }

    @Test
    void theBlockFollowsTheVendorFilterAndIsCappedWithPlusNMore() {
        List<DeviceSummaryRecord> big = new ArrayList<>(inventory());
        for (int i = 0; i < 32; i++) big.add(FeedFixtures.device(String.format("dev-x-%02d", i), "fortinet", String.format("FW-LIMA-%02d", i), null));
        ChangeFeedService svc = service(big, configRepo);
        ChangeFeedResponse everyone = svc.feed(request("", "", "", 50), false, all, NOW);
        assertEquals(36, byDevice(everyone).get("total"));
        assertEquals(30, rows(everyone).size());
        assertEquals(6, byDevice(everyone).get("more"));
        assertEquals(30, byDevice(everyone).get("shown"));
        ChangeFeedResponse cpOnly = svc.feed(request("check_point", "", "", 50), false, all, NOW);
        assertEquals(1, byDevice(cpOnly).get("total"));
        assertEquals("NEVER_READ", rows(cpOnly).get(0).get("state"));
        assertNotNull(byDevice(cpOnly).get("note"));
    }

    @Test
    void theBlockIsAbsentWhenTheUserKindIsNotRequested() {
        ChangeFeedResponse response = service().feed(new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "NEXUS_JOB", "", "", "", 50), false, all, NOW);
        assertNull(response.body().get("coverage_by_device"));
        assertTrue(((List<?>) response.body().get("coverage")).stream().noneMatch(c -> "config_deviation".equals(((Map<?, ?>) c).get("source"))));
    }
}

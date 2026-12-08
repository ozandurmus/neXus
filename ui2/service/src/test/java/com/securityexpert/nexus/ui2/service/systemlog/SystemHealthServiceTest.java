package com.securityexpert.nexus.ui2.service.systemlog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogReadRepository.CpwdChunkRef;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogReadRepository.CrashAlertRow;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogReadRepository.FleetRunRow;
import com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogReadRepository.SarFileRef;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * The System health aggregation over really stored synthetic sar texts and cpwd chunks (the fixture's encrypted store), a
 * repository double and a fixed device list. Pseudonym device names and documentation hosts only.
 */
class SystemHealthServiceTest {
    private static final ZoneId ZONE = ZoneId.of("Europe/Istanbul");
    /** 2026-10-20 09:00 Europe/Istanbul. */
    private static final Instant NOW = LocalDate.of(2026, 10, 20).atTime(9, 0).atZone(ZONE).toInstant();
    private static final String CP_HOT = "cp-hot", CP_CALM = "cp-calm", CP_NEW = "cp-new", PAN = "pan-1", MDS = "mds-1";

    @TempDir
    Path root;
    SystemLogReadFixture fx;
    List<DeviceSummaryRecord> targets;
    List<DeviceSummaryRecord> all;
    List<FleetRunRow> runs = new ArrayList<>();
    List<CrashAlertRow> alerts = new ArrayList<>();
    Map<String, List<SarFileRef>> sar = new java.util.HashMap<>();
    Map<String, List<CpwdChunkRef>> cpwd = new java.util.HashMap<>();

    @BeforeEach
    void setUp() {
        fx = new SystemLogReadFixture(root);
        targets = List.of(device(CP_HOT, "gateway", "check_point", "FW-TANGO-04"), device(CP_CALM, "gateway", "check_point", "FW-ROMEO-01-M1"),
                device(CP_NEW, "gateway", "check_point", "FW-JULIET-06"), device(PAN, "gateway", "palo_alto", "FW-BRAVO-02"));
        all = new ArrayList<>(targets);
        all.add(device(MDS, "management_server", "check_point", "MDS-ALPHA-01"));
        when(fx.devices.listAll()).thenAnswer(i -> all);
        when(fx.repository.fleetLastRuns()).thenAnswer(i -> runs);
        when(fx.repository.crashAlerts(eq(Optional.empty()), anyInt())).thenAnswer(i -> alerts);
        when(fx.repository.sarFileRefs(anyString(), anyInt())).thenAnswer(i -> sar.getOrDefault(i.getArgument(0), List.of()));
        when(fx.repository.cpwdChunkRefs(anyString(), anyString(), anyInt())).thenAnswer(i -> cpwd.getOrDefault(i.getArgument(0), List.of()));
    }

    private static DeviceSummaryRecord device(String id, String role, String vendor, String host) {
        return new DeviceSummaryRecord(id, role, vendor, DeviceEnrollmentState.ENROLLED, Optional.of(host), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), false);
    }

    private SystemHealthService service() {
        return new SystemHealthService(fx.repository, fx.settings, () -> targets, fx.devices, fx.store, 85);
    }

    private void ran(String device, String job, Instant at, String... sourceOutcomes) {
        for (String so : sourceOutcomes) {
            String[] parts = so.split("=");
            runs.add(new FleetRunRow(device, parts[0], parts[1], job, at));
        }
    }

    /** A sar text whose every sample has the given busy percentage. */
    private static byte[] sarText(double busy, int samples, boolean memory) {
        StringBuilder sb = new StringBuilder("Linux 3.10.0-synthetic (gw.example.invalid)\t10/19/2026\t_x86_64_\t(2 CPU)\n\n");
        sb.append("00:00:01 CPU %usr %nice %sys %iowait %steal %irq %soft %guest %gnice %idle\n");
        for (int i = 0; i < samples; i++) {
            String t = String.format("%02d:%02d:01", i / 6, (i % 6) * 10);
            sb.append(String.format(java.util.Locale.ROOT, "%s all 1 0 1 0 0 0 0 0 0 %.2f\n", t, 100 - busy));
            sb.append(t).append(" 0 1 0 1 0 0 0 0 0 0 50.00\n").append(t).append(" 1 1 0 1 0 0 0 0 0 0 50.00\n");
        }
        if (memory) {
            sb.append("\n00:00:01 kbmemfree kbavail kbmemused %memused kbbuffers kbcached kbcommit %commit kbactive kbinact kbdirty\n");
            sb.append("00:10:01 1 2 3 71.00 4 5 6 7 8 9 10\n");
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private void storeSar(String device, LocalDate day, byte[] text) throws IOException {
        try (ArtefactStore.ArtefactHandle handle = fx.store.open(device, "job-sar", "check_point", true)) {
            handle.sink().write(text);
            var meta = handle.finish();
            long mtime = day.atTime(23, 53).atZone(ZONE).toEpochSecond();
            sar.computeIfAbsent(device, k -> new ArrayList<>()).add(new SarFileRef("sar-" + device + "-" + day, device, mtime,
                    text.length, "STORED", NOW, null, "artefact-" + day, meta.ref().value(), meta.wrappedDataKey()));
        }
    }

    private void storeCpwd(String device, String chunkId, String text) throws IOException {
        try (ArtefactStore.ArtefactHandle handle = fx.store.open(device, "job-cpwd", "check_point", true)) {
            handle.sink().write(text.getBytes(StandardCharsets.ISO_8859_1));
            var meta = handle.finish();
            cpwd.computeIfAbsent(device, k -> new ArrayList<>()).add(new CpwdChunkRef(chunkId, device, "2026-10-19", text.length(), 3,
                    NOW, null, "artefact-" + chunkId, meta.ref().value(), meta.wrappedDataKey()));
        }
    }

    private static String cpwdLine(String time, String text) {
        return "[cpwd 1 2]@gw.example.invalid[19 Oct " + time + "] " + text + "\n";
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> row(Map<String, Object> body, String deviceId) {
        for (Map<String, Object> d : (List<Map<String, Object>>) body.get("devices")) {
            if (deviceId.equals(d.get("device_id"))) return d;
        }
        throw new AssertionError("no row for " + deviceId);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> part(Map<String, Object> row, String key) {
        return (Map<String, Object>) row.get(key);
    }

    @Test
    @SuppressWarnings("unchecked")
    void beforeTheFirstSnapshotTheAnswerIsComputingWithNoFigures() {
        var body = service().health(NOW);
        assertEquals("COMPUTING", part(body, "computation").get("state"));
        assertNull(part(body, "kpis").get("monitored"), "no figure is invented before the first computation");
        assertEquals(List.of(), body.get("devices"));
        assertEquals(85, body.get("cpu_p95_threshold_percent"));
        assertEquals("PROVISIONAL", ((Map<String, Object>) part(body, "rules").get("restart_rule")).get("status"));
    }

    @Test
    void theWorstFactNamesTheStateAndRowsSortWorstFirst() throws Exception {
        LocalDate d = LocalDate.of(2026, 10, 19);
        // cp-hot: three days above the threshold in a row, a restart storm, memory section present.
        storeSar(CP_HOT, d.minusDays(2), sarText(90, 12, false));
        storeSar(CP_HOT, d.minusDays(1), sarText(91, 12, false));
        storeSar(CP_HOT, d, sarText(92, 12, true));
        storeCpwd(CP_HOT, "c-hot", cpwdLine("05:41:14", "Restarting process FWD") + cpwdLine("05:42:00", "Restarting process FWD")
                + cpwdLine("05:43:00", "Restarting process FWD"));
        ran(CP_HOT, "job-h", NOW.minusSeconds(600), "cp_messages=COLLECTED", "cp_cpwd_elg=COLLECTED", "cp_crash_listing=COLLECTED", "cp_sar_daily=COLLECTED");
        // cp-calm: one day over the threshold five days ago, nothing else; cpwd ran empty.
        storeSar(CP_CALM, d.minusDays(5), sarText(88, 6, false));
        storeSar(CP_CALM, d, sarText(20, 6, false));
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_messages=COLLECTED", "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=NO_NEW_DATA", "cp_sar_daily=COLLECTED");
        // cp-new: never collected.
        // pan-1: collected, no CPU, restart or crash source.
        ran(PAN, "job-p", NOW.minusSeconds(300), "pan_system=COLLECTED", "pan_config=UNKNOWN");

        var service = service();
        var snapshot = service.refreshNow(NOW);
        var body = service.health(NOW);

        assertEquals("READY", part(body, "computation").get("state"));
        var hot = row(body, CP_HOT);
        assertEquals("CRITICAL", hot.get("state"));
        assertEquals("CPU_P95_OVER_THRESHOLD_3_DAYS_IN_A_ROW", hot.get("state_reason"));
        assertEquals(92.0, part(hot, "cpu").get("newest_p95_percent"));
        assertEquals(3, part(hot, "cpu").get("longest_run_over_threshold"));
        assertEquals(71.0, part(hot, "memory").get("newest_used_p95_percent"));
        assertEquals("ATTENTION", part(hot, "restarts").get("level"));
        assertEquals(3, part(hot, "restarts").get("max_in_one_hour"));
        assertEquals("Oct 19 05:00 device time", part(hot, "restarts").get("busiest_hour"));
        assertEquals("NORMAL", part(hot, "crash").get("level"));
        assertEquals("OK", part(hot, "collection").get("state"));
        assertEquals("2026-10-19", hot.get("logs_day"));

        var calm = row(body, CP_CALM);
        assertEquals("ATTENTION", calm.get("state"));
        assertEquals("CPU_P95_OVER_THRESHOLD_1_DAYS", calm.get("state_reason"));
        assertEquals(0, part(calm, "restarts").get("count"), "a cpwd source that ran with no chunk is zero restarts, evidenced");
        assertEquals("UNKNOWN", part(calm, "memory").get("level"));
        assertEquals("SAR_TEXT_WITHOUT_MEMORY_SECTION", part(calm, "memory").get("reason"));

        var fresh = row(body, CP_NEW);
        assertEquals("UNKNOWN", fresh.get("state"));
        assertEquals("NO_SAR_DAY_STORED", part(fresh, "cpu").get("reason"));
        assertEquals("CPWD_NOT_COLLECTED", part(fresh, "restarts").get("reason"));
        assertNull(part(fresh, "restarts").get("count"), "no count stands in for UNKNOWN");
        assertEquals("CRASH_LISTING_NOT_RUN", part(fresh, "crash").get("reason"));
        assertEquals("NEVER", part(fresh, "collection").get("state"));

        var pan = row(body, PAN);
        assertEquals("UNKNOWN", pan.get("state"));
        assertEquals("NO_APPLICABLE_FACT", pan.get("state_reason"));
        assertEquals("NOT_APPLICABLE", part(pan, "cpu").get("level"));
        assertEquals("FAILED", part(pan, "collection").get("state"));
        assertEquals("pan_config:UNKNOWN", part(pan, "collection").get("reason"));

        var mds = row(body, MDS);
        assertEquals("OFF", part(mds, "collection").get("state"));
        assertEquals("SYSTEM_LOG_DISABLED_ON_MANAGEMENT", part(mds, "collection").get("reason"));
        assertEquals("COLLECTION_OFF", mds.get("state_reason"));
        assertEquals(false, mds.get("monitored"));

        @SuppressWarnings("unchecked")
        List<String> order = ((List<Map<String, Object>>) body.get("devices")).stream().map(r -> (String) r.get("device_id")).toList();
        assertEquals(CP_HOT, order.get(0));
        assertEquals(CP_CALM, order.get(1));
        assertEquals(List.of(PAN, CP_NEW, MDS), order.subList(2, 5), "UNKNOWN rows follow, by pseudonym name");

        var kpis = part(body, "kpis");
        assertEquals(4, part(kpis, "monitored").get("devices"));
        assertEquals(Map.of("check_point", 3, "palo_alto", 1), part(kpis, "monitored").get("by_vendor"));
        assertEquals(1, part(kpis, "cpu_over_threshold").get("devices"), "only the newest-day breach counts for 24 h");
        assertEquals(2, part(kpis, "cpu_over_threshold").get("evidenced"));
        assertEquals(1, part(kpis, "cpu_over_threshold").get("unknown"));
        assertEquals(0, part(kpis, "crash_alerts").get("devices"));
        assertEquals(3, part(kpis, "collection_not_ok").get("devices"));
        assertEquals(Map.of("FAILED", 1, "NEVER", 1, "OFF", 1), part(kpis, "collection_not_ok").get("by_state"));
        assertEquals(5, snapshot.devices().size());
    }

    @Test
    void aNewCrashAlertIsCriticalAndTheSnapshotIsReusedUntilItIsStale() throws Exception {
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=COLLECTED");
        alerts.add(new CrashAlertRow("a-1", CP_CALM, "UNKNOWN", 2, 1_790_000_000L, "job-c", NOW.minusSeconds(800), null));
        alerts.add(new CrashAlertRow("a-old", CP_CALM, "UNKNOWN", 1, 1_780_000_000L, "job-old", NOW.minusSeconds(30L * 86400), null));
        storeSar(CP_CALM, LocalDate.of(2026, 10, 19), sarText(10, 6, false));

        var service = service();
        service.refreshNow(NOW);
        var body = service.health(NOW.plusSeconds(60));
        var calm = row(body, CP_CALM);
        assertEquals("CRITICAL", calm.get("state"));
        assertEquals("NEW_CRASH_OR_DUMP_FILE_ALERT_1", calm.get("state_reason"));
        assertEquals(1, part(calm, "crash").get("new_alerts"), "the alert outside the window is not counted");
        assertEquals(1, part(part(body, "kpis"), "crash_alerts").get("devices"));

        int retrievals = fx.store.retrievals.get();
        service.refreshNow(NOW.plusSeconds(120));
        assertEquals(retrievals, fx.store.retrievals.get(), "a stored sar text is parsed once and kept as counters by id");
        assertEquals("READY", part(service.health(NOW.plusSeconds(180)), "computation").get("state"));
        assertEquals("REFRESHING", part(service.health(NOW.plusSeconds(3600)), "computation").get("state"),
                "a stale snapshot is still answered while the refresh runs in the background");
    }

    @Test
    void withoutAnArtefactStoreTheCpuAndRestartFactsAreUnknownAndNothingElseIsLost() {
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_cpwd_elg=COLLECTED", "cp_crash_listing=COLLECTED");
        var service = new SystemHealthService(fx.repository, fx.settings, () -> targets, fx.devices, null, 0);
        service.refreshNow(NOW);
        var body = service.health(NOW);
        assertEquals(SystemHealthService.DEFAULT_CPU_P95_THRESHOLD_PERCENT, body.get("cpu_p95_threshold_percent"));
        assertEquals(false, part(body, "computation").get("store_available"));
        var calm = row(body, CP_CALM);
        assertEquals("SYSTEM_LOG_STORE_UNAVAILABLE", part(calm, "cpu").get("reason"));
        assertEquals("SYSTEM_LOG_STORE_UNAVAILABLE", part(calm, "restarts").get("reason"));
        assertEquals("NORMAL", part(calm, "crash").get("level"));
        assertEquals("UNKNOWN", calm.get("state"), "an unevidenced fact outranks a normal one");
        assertTrue(fx.store.retrievals.get() == 0);
    }

    @Test
    void aCorruptOrUnreadableSarDayIsListedWithoutAFigure() throws Exception {
        LocalDate d = LocalDate.of(2026, 10, 19);
        storeSar(CP_CALM, d, sarText(30, 6, false));
        // A second file for the day before whose bytes are not on the volume.
        long mtime = d.minusDays(1).atTime(23, 53).atZone(ZONE).toEpochSecond();
        sar.get(CP_CALM).add(new SarFileRef("sar-missing", CP_CALM, mtime, 10, "STORED", NOW, null, "artefact-x",
                root.resolve("nowhere").toString(), new byte[48]));
        // And a CORRUPT row two days before: never opened.
        sar.get(CP_CALM).add(new SarFileRef("sar-corrupt", CP_CALM, mtime - 86400, 10, "CORRUPT", NOW, null, "artefact-y", "ref", new byte[48]));
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=COLLECTED");

        var service = service();
        service.refreshNow(NOW);
        var cpu = part(row(service.health(NOW), CP_CALM), "cpu");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> days = (List<Map<String, Object>>) cpu.get("days");
        assertEquals(3, days.size());
        assertEquals("CORRUPT", days.get(0).get("status"));
        assertEquals("UNREADABLE", days.get(1).get("status"));
        assertNull(days.get(1).get("p95_percent"));
        assertEquals("PARSED", days.get(2).get("status"));
        assertEquals(30.0, days.get(2).get("p95_percent"));
        assertEquals("NORMAL", cpu.get("level"));
        assertNotNull(cpu.get("day_basis"));
        assertFalse(days.get(0).containsValue("artefact-y"), "no artefact reference leaves the service");
    }

    @Test
    void aTransientSarReadFailureIsUnknownIsRetriedAfterTheBackoffAndIsNeverCachedForGood() throws Exception {
        storeSar(CP_CALM, LocalDate.of(2026, 10, 19), sarText(30, 6, false));
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=COLLECTED");
        var service = service();

        fx.store.failNext.set(1);
        service.refreshNow(NOW);
        var cpu = part(row(service.health(NOW), CP_CALM), "cpu");
        assertEquals("UNKNOWN", cpu.get("level"));
        assertEquals("SAR_TEXT_UNREADABLE", cpu.get("reason"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> days = (List<Map<String, Object>>) cpu.get("days");
        assertEquals("UNREADABLE", days.get(0).get("status"));
        assertEquals(1, fx.store.retrievals.get());

        // Bounded: no re-read before the retry time, so a broken file is not read on every refresh.
        Instant early = NOW.plus(SystemHealthService.UNREADABLE_RETRY_MIN).minusSeconds(1);
        service.refreshNow(early);
        assertEquals("UNKNOWN", part(row(service.health(early), CP_CALM), "cpu").get("level"));
        assertEquals(1, fx.store.retrievals.get());

        // The store recovered: the next refresh after the retry time reads and parses the day.
        Instant later = NOW.plus(SystemHealthService.UNREADABLE_RETRY_MIN);
        service.refreshNow(later);
        cpu = part(row(service.health(later), CP_CALM), "cpu");
        assertEquals("NORMAL", cpu.get("level"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> parsed = (List<Map<String, Object>>) cpu.get("days");
        assertEquals("PARSED", parsed.get(0).get("status"));
        assertEquals(30.0, parsed.get(0).get("p95_percent"));
        assertEquals(2, fx.store.retrievals.get());

        // A good read is kept: immutable artefact, read once.
        service.refreshNow(later.plusSeconds(3600));
        assertEquals(2, fx.store.retrievals.get());
    }

    @Test
    void anUnreadableCpwdChunkIsUnknownRestartsNeverZeroAndRecoversAfterTheBackoff() throws Exception {
        storeSar(CP_CALM, LocalDate.of(2026, 10, 19), sarText(30, 6, false));
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_cpwd_elg=COLLECTED", "cp_crash_listing=COLLECTED");
        var service = service();
        service.refreshNow(NOW); // reads and keeps the sar day; no cpwd chunk yet
        assertEquals("NORMAL", row(service.health(NOW), CP_CALM).get("state"));

        // A chunk arrives and its read fails: the only retrieval of this refresh.
        storeCpwd(CP_CALM, "c-calm", cpwdLine("05:41:14", "Restarting process FWD"));
        fx.store.failNext.set(1);
        int before = fx.store.retrievals.get();
        Instant t1 = NOW.plusSeconds(10);
        service.refreshNow(t1);
        assertEquals(before + 1, fx.store.retrievals.get());
        var calm = row(service.health(t1), CP_CALM);
        var restarts = part(calm, "restarts");
        assertEquals("UNKNOWN", restarts.get("level"));
        assertEquals("CPWD_UNREADABLE", restarts.get("reason"));
        assertNull(restarts.get("count"), "an unreadable chunk is no evidence, never 0 restarts");
        assertNull(restarts.get("max_in_one_hour"));
        assertEquals("UNKNOWN", calm.get("state"), "a COLLECTED cpwd run whose chunk cannot be read is not NORMAL");

        Instant t2 = t1.plus(SystemHealthService.UNREADABLE_RETRY_MIN);
        service.refreshNow(t2);
        calm = row(service.health(t2), CP_CALM);
        assertEquals("NORMAL", part(calm, "restarts").get("level"));
        assertEquals(1, part(calm, "restarts").get("count"));
        assertEquals("NORMAL", calm.get("state"));
    }

    @Test
    void readableChunksAlreadyOverTheRestartThresholdStayAttentionBesideAnUnreadableOne() throws Exception {
        storeCpwd(CP_HOT, "c-hot", cpwdLine("05:41:14", "Restarting process FWD") + cpwdLine("05:42:00", "Restarting process FWD")
                + cpwdLine("05:43:00", "Restarting process FWD"));
        // A second chunk whose bytes are not on the volume.
        cpwd.get(CP_HOT).add(new CpwdChunkRef("c-missing", CP_HOT, "2026-10-19", 10, 1, NOW, null, "artefact-m",
                root.resolve("nowhere").toString(), new byte[48]));
        ran(CP_HOT, "job-h", NOW.minusSeconds(600), "cp_cpwd_elg=COLLECTED", "cp_crash_listing=COLLECTED");
        var service = service();
        service.refreshNow(NOW);
        var restarts = part(row(service.health(NOW), CP_HOT), "restarts");
        assertEquals("ATTENTION", restarts.get("level"), "the readable chunks are a lower bound; the threshold is already met");
        assertEquals(3, restarts.get("max_in_one_hour"));
    }

    @Test
    void aFailedReadIsRetriedOnADoublingWaitCappedAtTheMaximum() {
        assertEquals(SystemHealthService.UNREADABLE_RETRY_MIN, SystemHealthService.retryAfter(1));
        assertEquals(SystemHealthService.UNREADABLE_RETRY_MIN.multipliedBy(2), SystemHealthService.retryAfter(2));
        assertEquals(SystemHealthService.UNREADABLE_RETRY_MIN.multipliedBy(32), SystemHealthService.retryAfter(6));
        assertEquals(SystemHealthService.UNREADABLE_RETRY_MAX, SystemHealthService.retryAfter(7));
        assertEquals(SystemHealthService.UNREADABLE_RETRY_MAX, SystemHealthService.retryAfter(Integer.MAX_VALUE));

        Map<String, SystemHealthService.Read<String>> cache = new java.util.HashMap<>();
        int[] reads = {0};
        java.util.function.Supplier<String> broken = () -> {
            reads[0]++;
            return null;
        };
        assertNull(SystemHealthService.cached(cache, "f", NOW, broken));
        assertNull(SystemHealthService.cached(cache, "f", NOW.plusSeconds(59), broken));
        assertEquals(1, reads[0], "no re-read inside the wait");
        assertNull(SystemHealthService.cached(cache, "f", NOW.plusSeconds(60), broken));
        assertEquals(2, reads[0]);
        assertEquals(2, cache.get("f").failures());
        assertEquals(NOW.plusSeconds(60).plus(SystemHealthService.UNREADABLE_RETRY_MIN.multipliedBy(2)), cache.get("f").retryAt());
        assertEquals("ok", SystemHealthService.cached(cache, "f", NOW.plusSeconds(180), () -> "ok"));
        assertEquals("ok", SystemHealthService.cached(cache, "f", NOW.plusSeconds(181), broken), "a good read is kept");
        assertEquals(2, reads[0]);
    }

    @Test
    void startupRefresherWarmsSnapshotWithoutSchedulerAndFailedBackgroundRefreshReportsFailedReason() throws Exception {
        var service = new SystemHealthService(fx.repository, fx.settings, () -> targets, fx.devices, fx.store, 85, false);
        var refresher = new SystemLogReadConfiguration.SystemHealthRefresher(service);
        refresher.onApplicationReady();
        for (int i = 0; i < 100 && !"READY".equals(part(service.health(NOW), "computation").get("state")); i++) {
            Thread.sleep(10);
        }
        assertEquals("READY", part(service.health(NOW), "computation").get("state"));
        assertEquals(false, part(service.health(NOW), "computation").get("scheduling_enabled"));

        var failing = new SystemHealthService(fx.repository, fx.settings, () -> {
            throw new IllegalStateException("database unreachable");
        }, fx.devices, fx.store, 85, false);
        assertEquals("COMPUTING", part(failing.health(NOW), "computation").get("state"));
        for (int i = 0; i < 100 && !"FAILED".equals(part(failing.health(NOW), "computation").get("state")); i++) {
            Thread.sleep(10);
        }
        var failedComp = part(failing.health(NOW), "computation");
        assertEquals("FAILED", failedComp.get("state"));
        assertEquals("COMPUTATION_FAILED: IllegalStateException", failedComp.get("reason"));
    }

    // ---------------------------------------------------------------- SNMP source (SNMP_DEVICE_METRICS_DESIGN_2026_11_24.md)

    private static com.securityexpert.nexus.ui2.persistence.snmp.SnmpPolling.DailyFigures snmpDay(LocalDate day, double cpu,
            Double dataplane, Double mem) {
        return new com.securityexpert.nexus.ui2.persistence.snmp.SnmpPolling.DailyFigures(day, 288, 288,
                java.math.BigDecimal.valueOf(cpu), java.math.BigDecimal.valueOf(cpu + 3),
                dataplane == null ? null : java.math.BigDecimal.valueOf(dataplane), mem == null ? null : java.math.BigDecimal.valueOf(mem));
    }

    private static com.securityexpert.nexus.ui2.persistence.snmp.SnmpPollingRepository snmp(
            Map<String, List<com.securityexpert.nexus.ui2.persistence.snmp.SnmpPolling.DailyFigures>> days,
            Map<String, String> outcomes) {
        var repo = org.mockito.Mockito.mock(com.securityexpert.nexus.ui2.persistence.snmp.SnmpPollingRepository.class);
        when(repo.daily(org.mockito.ArgumentMatchers.any(Instant.class), eq("Europe/Istanbul"))).thenReturn(days);
        when(repo.lastOutcomes()).thenReturn(outcomes);
        return repo;
    }

    @Test
    void snmpSamplesAreTheFirstSourceAndSarStaysTheCheckPointFallback() throws Exception {
        LocalDate d = LocalDate.of(2026, 10, 19);
        // cp-hot has sar days over the threshold, but SNMP days below it: SNMP wins.
        storeSar(CP_HOT, d, sarText(92, 12, true));
        // cp-calm has only sar.
        storeSar(CP_CALM, d, sarText(20, 6, false));
        var service = service().withSnmp(snmp(Map.of(
                CP_HOT, List.of(snmpDay(d.minusDays(1), 40, null, 55.5), snmpDay(d, 42, null, 56.0)),
                PAN, List.of(snmpDay(d.minusDays(2), 88, 70.0, 30.0), snmpDay(d.minusDays(1), 90, 71.0, 31.0),
                        snmpDay(d, 91, 72.0, 32.0))), Map.of(CP_HOT, "OK", PAN, "OK")));
        service.refreshNow(NOW);
        var body = service.health(NOW);

        var hot = row(body, CP_HOT);
        assertEquals("SNMP", part(hot, "cpu").get("source"));
        assertEquals("NORMAL", part(hot, "cpu").get("level"));
        assertEquals(42.0, part(hot, "cpu").get("newest_p95_percent"));
        assertEquals("SNMP", part(hot, "memory").get("source"));
        assertEquals(56.0, part(hot, "memory").get("newest_used_p95_percent"));
        assertTrue(String.valueOf(part(hot, "cpu").get("day_basis")).startsWith("SNMP sample time"));
        @SuppressWarnings("unchecked")
        var days = (List<Map<String, Object>>) part(hot, "cpu").get("days");
        assertEquals(2, days.size());
        assertEquals("SNMP", days.get(1).get("status"));
        assertEquals(45.0, days.get(1).get("max_percent"));

        var calm = row(body, CP_CALM);
        assertEquals("SAR", part(calm, "cpu").get("source"));
        assertEquals("SAR", part(calm, "memory").get("source"));

        var pan = row(body, PAN);
        assertEquals("SNMP", part(pan, "cpu").get("source"));
        assertEquals("CRITICAL", pan.get("state"), "three SNMP days above 85 % in a row: the unchanged rule");
        assertEquals("CPU_P95_OVER_THRESHOLD_3_DAYS_IN_A_ROW", pan.get("state_reason"));
        assertEquals(72.0, part(pan, "cpu").get("dataplane_newest_p95_percent"));
        assertEquals(32.0, part(pan, "memory").get("newest_used_p95_percent"));
        assertEquals("NOT_APPLICABLE", part(pan, "restarts").get("level"));

        var mds = row(body, MDS);
        assertEquals("NOT_APPLICABLE", part(mds, "cpu").get("level"), "management servers are not polled in wave 1");
        assertNull(part(mds, "cpu").get("source"));
    }

    @Test
    void aPolledGatewayWithoutAnAnswerIsUnknownWithThePollReasonNeverNoSource() throws Exception {
        LocalDate d = LocalDate.of(2026, 10, 19);
        storeSar(CP_CALM, d, sarText(20, 6, true));
        var service = service().withSnmp(snmp(Map.of(), Map.of(PAN, "SNMP_NO_ANSWER", CP_CALM, "SNMP_AUTH_REFUSED")));
        service.refreshNow(NOW);
        var body = service.health(NOW);

        var pan = row(body, PAN);
        assertEquals("UNKNOWN", part(pan, "cpu").get("level"));
        assertEquals("SNMP_NO_ANSWER", part(pan, "cpu").get("reason"));
        assertEquals("SNMP", part(pan, "cpu").get("source"));
        assertEquals("UNKNOWN", part(pan, "memory").get("level"));
        assertEquals("SNMP_NO_ANSWER", part(pan, "memory").get("reason"));
        assertEquals("UNKNOWN", pan.get("state"));

        var calm = row(body, CP_CALM);
        assertEquals("SAR", part(calm, "cpu").get("source"), "Check Point falls back to sar while SNMP does not answer");
        assertEquals("NORMAL", part(calm, "cpu").get("level"));
    }

    @Test
    void withoutSnmpStateAPaloAltoGatewayKeepsNoSourceAndAnSnmpFailureNeverBreaksTheSnapshot() {
        var noState = service().withSnmp(snmp(Map.of(), Map.of()));
        noState.refreshNow(NOW);
        var pan = row(noState.health(NOW), PAN);
        assertEquals("NOT_APPLICABLE", part(pan, "cpu").get("level"));
        assertNull(part(pan, "cpu").get("source"));

        var broken = org.mockito.Mockito.mock(com.securityexpert.nexus.ui2.persistence.snmp.SnmpPollingRepository.class);
        when(broken.daily(org.mockito.ArgumentMatchers.any(Instant.class), anyString()))
                .thenThrow(new IllegalStateException("db down"));
        var service = service().withSnmp(broken);
        service.refreshNow(NOW);
        assertEquals("READY", part(service.health(NOW), "computation").get("state"));
        assertEquals("NOT_APPLICABLE", part(row(service.health(NOW), PAN), "cpu").get("level"));
    }

    // ---------------------------------------------------------------- thresholds are stored settings (PO 2026-12-02)

    private void thresholds(int cpuPercent, int cpuDays, int restarts) {
        var d = com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogCollectionRepository.Settings.DEFAULTS;
        org.mockito.Mockito.doReturn(new com.securityexpert.nexus.ui2.persistence.diagnostic.SystemLogCollectionRepository.Settings(
                d.rawRetentionDays(), d.includeManagementServers(), d.deviceCapBytes(), d.hcpRetentionDays(), d.spikeDataRetentionDays(),
                d.spikeDataCapBytes(), d.ledgerRetentionDays(), d.spikeDataEnabled(), cpuPercent, cpuDays, restarts))
                .when(fx.settings).settings();
    }

    /** CP_HOT: p95 75, 78, 80 on the last three days (under 85, over 70); CP_CALM: 60 and four cpwd restarts in one hour. */
    private void storeThresholdFixture() throws Exception {
        LocalDate d = LocalDate.of(2026, 10, 19);
        storeSar(CP_HOT, d.minusDays(2), sarText(75, 12, true));
        storeSar(CP_HOT, d.minusDays(1), sarText(78, 12, true));
        storeSar(CP_HOT, d, sarText(80, 12, true));
        ran(CP_HOT, "job-h", NOW.minusSeconds(600), "cp_messages=COLLECTED", "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=NO_NEW_DATA", "cp_sar_daily=COLLECTED");
        storeSar(CP_CALM, d, sarText(60, 12, true));
        storeCpwd(CP_CALM, "c-calm", cpwdLine("05:41:14", "Restarting process FWD") + cpwdLine("05:42:00", "Restarting process FWD")
                + cpwdLine("05:43:00", "Restarting process FWD") + cpwdLine("05:44:00", "Restarting process FWD"));
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_messages=COLLECTED", "cp_cpwd_elg=COLLECTED", "cp_crash_listing=NO_NEW_DATA", "cp_sar_daily=COLLECTED");
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDefaultSettingsReproduceTheFormerConstants() throws Exception {
        storeThresholdFixture();
        var service = service();
        service.refreshNow(NOW);
        var body = service.health(NOW);
        assertEquals("NORMAL", row(body, CP_HOT).get("state"), "75, 78 and 80 are under 85");
        assertEquals("RESTARTS_4_IN_ONE_HOUR", row(body, CP_CALM).get("state_reason"), "4 restarts reach the default of 3");
        assertEquals(85, body.get("cpu_p95_threshold_percent"));
        assertEquals(Map.of("cpu_p95_threshold_percent", 85, "cpu_days_critical", 3, "restarts_per_hour_attention", 3), body.get("thresholds"));
        var rules = part(body, "rules");
        assertEquals(List.of("a new crash or dump file alert in the last 7 days (files present before monitoring never alarm)",
                "CPU p95 above 85 % on 3 stored sar days in a row"), rules.get("critical"));
        assertEquals(List.of("CPU p95 above 85 % on 1 or 2 stored sar days", "3 or more cpwd process restarts in one hour"), rules.get("attention"));
        assertFalse(part(body, "computation").containsKey("thresholds_pending"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void lowerStoredThresholdsMakeANormalFixtureAttentionOrCritical() throws Exception {
        storeThresholdFixture();
        thresholds(70, 2, 5);
        var service = service();
        service.refreshNow(NOW);
        var body = service.health(NOW);
        var hot = row(body, CP_HOT);
        assertEquals("CRITICAL", hot.get("state"), "75, 78 and 80 are over 70 on 3 days in a row, 2 are enough");
        assertEquals("CPU_P95_OVER_THRESHOLD_3_DAYS_IN_A_ROW", hot.get("state_reason"));
        assertEquals(70, part(hot, "cpu").get("threshold_percent"));
        var calm = row(body, CP_CALM);
        assertEquals("NORMAL", calm.get("state"), "4 restarts in one hour stay under 5");
        assertEquals(70, body.get("cpu_p95_threshold_percent"));
        assertEquals(Map.of("cpu_p95_threshold_percent", 70, "cpu_days_critical", 2, "restarts_per_hour_attention", 5), body.get("thresholds"));
        var rules = part(body, "rules");
        assertEquals("CPU p95 above 70 % on 2 stored sar days in a row", ((List<String>) rules.get("critical")).get(1));
        assertEquals(List.of("CPU p95 above 70 % on 1 stored sar day", "5 or more cpwd process restarts in one hour"), rules.get("attention"));
        var cpuKpi = (Map<String, Object>) part(body, "kpis").get("cpu_over_threshold");
        assertEquals(1, cpuKpi.get("devices"), "the newest day of CP_HOT (80) is over 70");
    }

    @Test
    void higherStoredThresholdsTurnACriticalAndAnAttentionDeviceNormal() throws Exception {
        LocalDate d = LocalDate.of(2026, 10, 19);
        storeSar(CP_HOT, d.minusDays(2), sarText(90, 12, true));
        storeSar(CP_HOT, d.minusDays(1), sarText(91, 12, true));
        storeSar(CP_HOT, d, sarText(92, 12, true));
        ran(CP_HOT, "job-h", NOW.minusSeconds(600), "cp_messages=COLLECTED", "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=NO_NEW_DATA", "cp_sar_daily=COLLECTED");
        storeSar(CP_CALM, d, sarText(60, 12, true));
        storeCpwd(CP_CALM, "c-calm", cpwdLine("05:41:14", "Restarting process FWD") + cpwdLine("05:42:00", "Restarting process FWD")
                + cpwdLine("05:43:00", "Restarting process FWD"));
        ran(CP_CALM, "job-c", NOW.minusSeconds(900), "cp_messages=COLLECTED", "cp_cpwd_elg=COLLECTED", "cp_crash_listing=NO_NEW_DATA", "cp_sar_daily=COLLECTED");

        var service = service();
        service.refreshNow(NOW);
        assertEquals("CRITICAL", row(service.health(NOW), CP_HOT).get("state"));
        assertEquals("ATTENTION", row(service.health(NOW), CP_CALM).get("state"));

        thresholds(95, 3, 4);
        var higher = service();
        higher.refreshNow(NOW);
        var body = higher.health(NOW);
        assertEquals("NORMAL", row(body, CP_HOT).get("state"), "92 is not over 95");
        assertEquals("NORMAL", row(body, CP_CALM).get("state"), "3 restarts do not reach 4");
    }

    @Test
    void oneDayCriticalMeansNoCpuAttentionSentenceAndASingleDayOverIsCritical() throws Exception {
        storeSar(CP_HOT, LocalDate.of(2026, 10, 19), sarText(90, 12, true));
        ran(CP_HOT, "job-h", NOW.minusSeconds(600), "cp_messages=COLLECTED", "cp_cpwd_elg=NO_NEW_DATA", "cp_crash_listing=NO_NEW_DATA", "cp_sar_daily=COLLECTED");
        thresholds(85, 1, 3);
        var service = service();
        service.refreshNow(NOW);
        var body = service.health(NOW);
        assertEquals("CRITICAL", row(body, CP_HOT).get("state"));
        assertEquals("CPU_P95_OVER_THRESHOLD_1_DAYS_IN_A_ROW", row(body, CP_HOT).get("state_reason"));
        assertEquals("CPU p95 above 85 % on 1 stored sar day in a row", ((List<?>) part(body, "rules").get("critical")).get(1));
        assertEquals(List.of("3 or more cpwd process restarts in one hour"), part(body, "rules").get("attention"));
    }

    @Test
    void aFailingSettingsReadGivesTheDefaultsAndTheDeployPropertyForTheCpuAndNeverAnException() throws Exception {
        storeThresholdFixture();
        org.mockito.Mockito.doThrow(new IllegalStateException("database unreachable")).when(fx.settings).settings();
        var service = new SystemHealthService(fx.repository, fx.settings, () -> targets, fx.devices, fx.store, 90);
        var body = service.health(NOW);
        assertEquals(Map.of("cpu_p95_threshold_percent", 90, "cpu_days_critical", 3, "restarts_per_hour_attention", 3), body.get("thresholds"));
        assertEquals(90, body.get("cpu_p95_threshold_percent"), "the deploy property is the CPU fallback only");
        assertEquals("CPU p95 above 90 % on 3 stored sar days in a row", ((List<?>) part(body, "rules").get("critical")).get(1));
        assertEquals(new SystemHealthService.Thresholds(90, 3, 3), service.thresholds());

        // A snapshot computed while the row was readable survives an unreadable row: it is not read as a change.
        thresholds(70, 2, 5);
        var kept = service();
        kept.refreshNow(NOW);
        org.mockito.Mockito.doThrow(new IllegalStateException("database unreachable")).when(fx.settings).settings();
        var answer = kept.health(NOW.plusSeconds(5));
        assertEquals("READY", part(answer, "computation").get("state"));
        assertEquals(70, answer.get("cpu_p95_threshold_percent"));
        assertEquals("CRITICAL", row(answer, CP_HOT).get("state"));
    }

    @Test
    void aChangedThresholdMarksTheCachedSnapshotStaleAndTheRefreshedOneUsesTheNewValues() throws Exception {
        storeThresholdFixture();
        var service = service();
        service.refreshNow(NOW);
        assertEquals("READY", part(service.health(NOW.plusSeconds(1)), "computation").get("state"));

        thresholds(70, 2, 5);
        var stale = service.health(NOW.plusSeconds(2)); // injected instants only: the TTL (10 minutes) has not passed
        var comp = part(stale, "computation");
        assertEquals("REFRESHING", comp.get("state"));
        assertEquals(Map.of("cpu_p95_threshold_percent", 70, "cpu_days_critical", 2, "restarts_per_hour_attention", 5),
                comp.get("thresholds_pending"));
        assertEquals(85, stale.get("cpu_p95_threshold_percent"), "the stale answer names the values it was computed with");
        assertEquals("NORMAL", row(stale, CP_HOT).get("state"), "one snapshot never mixes two rules");

        service.refreshNow(NOW.plusSeconds(3));
        var fresh = service.health(NOW.plusSeconds(4));
        assertEquals("READY", part(fresh, "computation").get("state"));
        assertFalse(part(fresh, "computation").containsKey("thresholds_pending"));
        assertEquals(70, fresh.get("cpu_p95_threshold_percent"));
        assertEquals("CRITICAL", row(fresh, CP_HOT).get("state"));
    }
}

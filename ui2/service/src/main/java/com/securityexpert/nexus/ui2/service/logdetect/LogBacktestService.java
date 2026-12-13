package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingQuery;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.DeviceWindowRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogBacktestStats.Dist;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The backtest replay of the log detection engine (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.2 items 1 to 3 and
 * 6.3): replays layer B over the last days of stored evidence, one device-day at a time, through
 * {@link LogDetectionP2Service#replayDay} (a pure computation: nothing is stored, reopened, deleted or audited), compares each
 * device-day with the findings stored for it, and reports the distribution against the PROVISIONAL alert budget.
 *
 * <p>Layer A reads raw masked chunks that may be past retention and is not replayed: its findings are counted from the stored
 * rows and labelled so. Layer C scenario cards are derived from those stored layer A input rows and counted per vendor,
 * device-day and device-week ({@link LogBacktestLayerC}); they are not findings and never enter the alert budget counters. The answer holds counts, dates and closed words only: no device id, no
 * finding text. A device-day or a week that could not be fully evaluated is UNKNOWN (null), never 0; the replay is bounded by a
 * deadline and a device cap and says {@code truncated: true} when either is hit.</p>
 *
 * <p>The aggregation reads no wall clock: the newest complete day and the deadline come in as parameters
 * ({@link #run(int, Set, int, LocalDate, BooleanSupplier)}); only {@link #run(int, String, int, int)} turns the injected clock and
 * nano clock into them.</p>
 */
public final class LogBacktestService {
    private static final System.Logger LOG = System.getLogger(LogBacktestService.class.getName());
    public static final int DEFAULT_DAYS = 30;
    public static final int MAX_DAYS = 30;
    public static final int DEFAULT_BUDGET_SECONDS = 20;
    public static final int MAX_BUDGET_SECONDS = 60;
    public static final int DEFAULT_MAX_DEVICES = 500;
    public static final int MAX_MAX_DEVICES = 2000;
    static final int STORED_PAGE = 1000;
    static final int STORED_MAX_PAGES = 20;
    static final String VENDOR_CHECK_POINT = "CHECK_POINT";
    static final String VENDOR_PALO_ALTO = "PALO_ALTO";
    static final String VENDOR_OTHER = "OTHER";
    static final String SAME = "SAME";
    static final String REPLAY_ONLY = "REPLAY_ONLY";
    static final String STORED_ONLY = "STORED_ONLY";
    static final String SEVERITY_DIFFERS = "SEVERITY_DIFFERS";
    private static final int ATTENTION_RANK = LogSeverity.rank(LogSeverity.FINDING_ATTENTION);

    /** The compute step of one device-day under one catalog version: {@link LogDetectionP2Service#replayDay}. */
    @FunctionalInterface
    interface Replay {
        List<FindingRow> replay(String catalogVersion, String deviceId, String source, LocalDate day);
    }

    private final LogDetectionRepository findings;
    private final LogTemplateRepository templates;
    private final Replay replay;
    private final Clock clock;
    private final LongSupplier nanoClock;
    /** The card thresholds in force (the live tuning of the read side); read once per run. */
    private final Supplier<LogScenarioCards.Thresholds> cardThresholds;
    /** The card suppressions as the shipped read applies them. */
    private final BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> cardSuppressions;
    private final int cardMaxPages;

    /** The design default card thresholds and no card suppression. */
    public LogBacktestService(LogDetectionRepository findings, LogTemplateRepository templates, LogDetectionP2Service p2, Clock clock) {
        this(findings, templates, p2, clock, () -> LogScenarioCards.Thresholds.DEFAULTS, (cards, rows) -> cards);
    }

    public LogBacktestService(LogDetectionRepository findings, LogTemplateRepository templates, LogDetectionP2Service p2, Clock clock,
            Supplier<LogScenarioCards.Thresholds> cardThresholds,
            BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> cardSuppressions) {
        this(findings, templates, Objects.requireNonNull(p2, "p2")::replayDay, clock, System::nanoTime, cardThresholds, cardSuppressions,
                LogCardVolume.MAX_PAGES);
    }

    LogBacktestService(LogDetectionRepository findings, LogTemplateRepository templates, Replay replay, Clock clock,
            LongSupplier nanoClock) {
        this(findings, templates, replay, clock, nanoClock, () -> LogScenarioCards.Thresholds.DEFAULTS, (cards, rows) -> cards,
                LogCardVolume.MAX_PAGES);
    }

    LogBacktestService(LogDetectionRepository findings, LogTemplateRepository templates, Replay replay, Clock clock,
            LongSupplier nanoClock, Supplier<LogScenarioCards.Thresholds> cardThresholds,
            BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> cardSuppressions, int cardMaxPages) {
        this.cardThresholds = Objects.requireNonNull(cardThresholds, "cardThresholds");
        this.cardSuppressions = Objects.requireNonNull(cardSuppressions, "cardSuppressions");
        this.cardMaxPages = cardMaxPages;
        this.findings = Objects.requireNonNull(findings, "findings");
        this.templates = Objects.requireNonNull(templates, "templates");
        this.replay = Objects.requireNonNull(replay, "replay");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    /** Vendor of a log source: the sources the engine analyses are Check Point and Palo Alto; anything else is {@code OTHER}. */
    static String vendorOf(String source) {
        if (LogEvidenceExtractor.SOURCE_MESSAGES.equals(source)) return VENDOR_CHECK_POINT;
        if (LogEvidenceExtractor.SOURCE_PAN_SYSTEM.equals(source)) return VENDOR_PALO_ALTO;
        return VENDOR_OTHER;
    }

    /**
     * The newest complete device-local day is yesterday (the device zone of the engine); the deadline is
     * {@code budgetSeconds} from now on the injected nano clock. Refuses a request outside the documented bounds.
     */
    public Answer run(int days, String deviceId, int maxDevices, int budgetSeconds) {
        if (days < 1 || days > MAX_DAYS) {
            return Answer.refused(400, "DAYS_OUT_OF_RANGE", "days is a whole number from 1 to " + MAX_DAYS + ".");
        }
        if (budgetSeconds < 1 || budgetSeconds > MAX_BUDGET_SECONDS) {
            return Answer.refused(400, "BUDGET_SECONDS_OUT_OF_RANGE", "budget_seconds is a whole number from 1 to " + MAX_BUDGET_SECONDS + ".");
        }
        if (maxDevices < 1 || maxDevices > MAX_MAX_DEVICES) {
            return Answer.refused(400, "MAX_DEVICES_OUT_OF_RANGE", "max_devices is a whole number from 1 to " + MAX_MAX_DEVICES + ".");
        }
        LocalDate newest = LocalDate.now(clock.withZone(LogDetectionP2Service.DEVICE_ZONE)).minusDays(1);
        long end = nanoClock.getAsLong() + budgetSeconds * 1_000_000_000L;
        return run(days, deviceId == null ? null : Set.of(deviceId), maxDevices, newest, () -> nanoClock.getAsLong() > end);
    }

    // ------------------------------------------------------------ the replay

    /** One evaluated device-day: its counts only. {@code aAll} and {@code aAttn} are -1 when layer A coverage is UNKNOWN. */
    private record Cell(String vendor, String device, LocalDate day, int bAll, int bAttn, int aAll, int aAttn) {
        boolean aKnown() {
            return aAll >= 0;
        }
    }

    /** A stored finding, lightweight: id, severity, phase, suppressed. */
    private record Stored(String id, String severity, boolean layerB, boolean suppressed, String kind) {
    }

    /** The stored findings and layer A coverage of one device in the window. */
    private static final class DeviceStore {
        final Map<String, List<Stored>> byKey = new HashMap<>(); // source|day
        final Set<String> evaluatedA = new TreeSet<>(); // source|day with every coverage window evaluated
        final Set<String> seen = new TreeSet<>(); // source|day evaluated by the replay
        boolean incomplete;
    }

    private static final class Tally {
        final Map<String, Integer> comparison = new TreeMap<>();
        final Map<String, Integer> kindsB = new TreeMap<>();
        final Map<String, Integer> severitiesB = new TreeMap<>();
        final Map<String, Integer> kindsA = new TreeMap<>();
        final Map<String, Integer> severitiesA = new TreeMap<>();
        int deviceDays;
        int identicalDeviceDays;
        int differingDeviceDays;
        int notComparedDeviceDays;
        int layerAUnknownDeviceDays;
        int catalogOverlapDeviceDays;
        int failedDeviceDays;
        int storedOnlyWithoutEvidence;

        void compare(String word, int n) {
            if (n > 0) comparison.merge(word, n, Integer::sum);
        }
    }

    /**
     * The replay, with explicit time. {@code newestDay} is the newest complete day; {@code expired} says the deadline is
     * reached; {@code deviceFilter} (null: every device) restricts the devices; {@code maxDevices} caps them.
     */
    public Answer run(int days, Set<String> deviceFilter, int maxDevices, LocalDate newestDay, BooleanSupplier expired) {
        if (days < 1 || days > MAX_DAYS) {
            return Answer.refused(400, "DAYS_OUT_OF_RANGE", "days is a whole number from 1 to " + MAX_DAYS + ".");
        }
        Optional<CatalogRow> active = templates.activeCatalog();
        LocalDate from = newestDay.minusDays(days - 1L);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("days_requested", days);
        body.put("window_from", from.toString());
        body.put("window_to", newestDay.toString());
        body.put("counts", "device-days with stored evidence counts in the window; layer B findings are replayed, layer A findings are"
                + " counted from the stored rows (stored, not replayed); layer C scenario cards are derived from the stored layer A rows"
                + " (derived, not replayed)");
        body.put("layer_b", "replayed: computed again from the stored counts, nothing stored");
        body.put("layer_a", "stored, not replayed");
        body.put("layer_c", LogBacktestLayerC.TOP_LEVEL);
        if (active.isEmpty()) {
            body.put("status", "NOT_EVALUABLE");
            body.put("reason", "NO_FROZEN_CATALOG");
            body.put("reason_text", "No template catalog is frozen, so layer B has nothing to replay under.");
            body.put("truncated", false);
            return Answer.ok(body);
        }
        String version = active.get().catalogVersion();
        body.put("catalog_version", version);

        // the device-days with evidence, in a fixed order: day, source, device
        List<String> sources = new ArrayList<>(new TreeSet<>(LogEvidenceExtractor.ANALYSED_SOURCES));
        Map<String, List<String>> deviceDaysByKey = new TreeMap<>(); // day|source -> devices
        Set<String> allDevices = new TreeSet<>();
        for (LocalDate d = from; !d.isAfter(newestDay); d = d.plusDays(1)) {
            for (String source : sources) {
                List<String> devices = new ArrayList<>();
                for (String device : templates.devicesWithCounts(version, source, d)) {
                    if (deviceFilter == null || deviceFilter.contains(device)) devices.add(device);
                }
                deviceDaysByKey.put(d + "|" + source, devices);
                allDevices.addAll(devices);
            }
        }
        Set<String> kept = new TreeSet<>();
        for (String device : allDevices) {
            if (kept.size() < maxDevices) kept.add(device);
        }
        int devicesSkipped = allDevices.size() - kept.size();
        int totalDeviceDays = 0;
        for (List<String> devices : deviceDaysByKey.values()) totalDeviceDays += devices.size();
        if (totalDeviceDays == 0) {
            body.put("status", "NOT_EVALUABLE");
            body.put("reason", "NO_EVIDENCE_IN_WINDOW");
            body.put("reason_text", "No stored evidence counts exist for the window under the active catalog.");
            body.put("truncated", false);
            return Answer.ok(body);
        }

        Map<String, DeviceStore> stores = new HashMap<>();
        Map<String, DeviceWindowRow> windows = new HashMap<>();
        Map<String, Tally> tallies = new TreeMap<>();
        List<Cell> cells = new ArrayList<>();
        Set<LocalDate> completeDays = new TreeSet<>();
        int evaluated = 0;
        String truncatedReason = devicesSkipped > 0 ? "DEVICE_CAP" : null;
        boolean stop = false;
        for (LocalDate d = from; !d.isAfter(newestDay) && !stop; d = d.plusDays(1)) {
            boolean complete = true;
            for (String source : sources) {
                String vendor = vendorOf(source);
                Tally tally = tallies.computeIfAbsent(vendor, k -> new Tally());
                for (String device : deviceDaysByKey.get(d + "|" + source)) {
                    if (!kept.contains(device)) {
                        complete = false;
                        continue;
                    }
                    if (stop || expired.getAsBoolean()) {
                        stop = true;
                        complete = false;
                        truncatedReason = "DEADLINE";
                        continue;
                    }
                    List<FindingRow> replayed;
                    try {
                        replayed = replay.replay(version, device, source, d);
                    } catch (RuntimeException e) {
                        LOG.log(System.Logger.Level.WARNING, "log backtest: device-day not replayed cause={0}", e.getClass().getSimpleName());
                        tally.failedDeviceDays++;
                        complete = false;
                        continue;
                    }
                    DeviceStore store = stores.computeIfAbsent(device, k -> loadStore(k, from, newestDay));
                    evaluated++;
                    cells.add(compare(tally, store, device, source, d, replayed, windows, version));
                    store.seen.add(source + "|" + d);
                }
            }
            if (complete) completeDays.add(d);
        }
        // stored layer B findings of an evaluated device whose device-day the replay did not see (its counts are gone)
        for (var e : stores.entrySet()) {
            for (var key : e.getValue().byKey.entrySet()) {
                if (e.getValue().seen.contains(key.getKey())) continue;
                // only a fully evaluated day proves the device's counts are gone; a day the deadline or a failure cut short does not
                if (!completeDays.contains(LocalDate.parse(key.getKey().substring(key.getKey().indexOf('|') + 1)))) continue;
                int n = (int) key.getValue().stream().filter(Stored::layerB).count();
                if (n == 0) continue;
                Tally t = tallies.computeIfAbsent(vendorOf(key.getKey().substring(0, key.getKey().indexOf('|'))), k -> new Tally());
                t.compare(STORED_ONLY, n);
                t.storedOnlyWithoutEvidence += n;
            }
        }
        body.put("status", "OK");
        int failed = tallies.values().stream().mapToInt(t -> t.failedDeviceDays).sum();
        body.put("truncated", truncatedReason != null);
        body.put("truncated_reason", truncatedReason);
        body.put("device_days_total", totalDeviceDays);
        body.put("device_days_evaluated", evaluated);
        body.put("device_days_failed", failed);
        body.put("devices_in_window", allDevices.size());
        body.put("devices_skipped_by_cap", devicesSkipped);
        body.put("max_devices", maxDevices);
        body.put("days_complete", completeDays.size());
        body.put("days_incomplete", days - completeDays.size());
        LogBacktestLayerC.Read cardRead = LogBacktestLayerC.read(findings, from, newestDay, cardThresholds, cardSuppressions, cardMaxPages);
        body.put("layer_c_state", cardRead.state());
        if (LogCardVolume.PARTIAL.equals(cardRead.state())) {
            body.put("counts", body.get("counts") + "; the layer C counts are at least the figures shown (the stored rows read reached the bound)");
        } else if (cardRead.unknown()) {
            body.put("counts", body.get("counts") + "; the layer C counts could not be read (UNKNOWN)");
        }
        aggregate(body, days, newestDay, cells, completeDays, tallies, cardRead);
        return Answer.ok(body);
    }

    private DeviceStore loadStore(String device, LocalDate from, LocalDate newest) {
        DeviceStore store = new DeviceStore();
        try {
            int offset = 0;
            for (int page = 0; page < STORED_MAX_PAGES; page++) {
                List<FindingRow> rows = findings.findings(new FindingQuery(device, null, null, from, STORED_PAGE, offset));
                for (FindingRow r : rows) {
                    if (r.windowDay().isAfter(newest)) continue;
                    store.byKey.computeIfAbsent(r.sourceKey() + "|" + r.windowDay(), k -> new ArrayList<>()).add(new Stored(r.findingId(),
                            r.severity(), r.layerB() != null, "SUPPRESSED".equals(r.reviewState()), r.kind()));
                }
                if (rows.size() < STORED_PAGE) return coverageOf(store, device, from);
                offset += STORED_PAGE;
            }
            store.incomplete = true; // more stored findings than the bounded read: the comparison is UNKNOWN for this device
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log backtest: stored findings not read cause={0}", e.getClass().getSimpleName());
            store.incomplete = true;
        }
        return coverageOf(store, device, from);
    }

    private DeviceStore coverageOf(DeviceStore store, String device, LocalDate from) {
        try {
            Map<String, List<CoverageRow>> rows = new HashMap<>();
            for (CoverageRow c : findings.coverage(device, from)) rows.computeIfAbsent(c.sourceKey() + "|" + c.windowDay(), k -> new ArrayList<>()).add(c);
            rows.forEach((k, v) -> {
                if (v.stream().allMatch(c -> LogCoverage.evaluated(c.state()) && !LogCoverage.GAP.equals(c.state()))) store.evaluatedA.add(k);
            });
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log backtest: coverage not read cause={0}", e.getClass().getSimpleName());
        }
        return store;
    }

    private Cell compare(Tally tally, DeviceStore store, String device, String source, LocalDate day, List<FindingRow> replayed,
            Map<String, DeviceWindowRow> windows, String version) {
        String key = source + "|" + day;
        List<Stored> stored = store.byKey.getOrDefault(key, List.of());
        tally.deviceDays++;
        // the catalog's own training window reaching the day: the catalog-sourced inputs may have seen it
        DeviceWindowRow window = windows.computeIfAbsent(device + "|" + source, k -> templates.deviceWindow(version, device, source).orElse(null));
        if (window != null && !window.lastDay().isBefore(day)) tally.catalogOverlapDeviceDays++;
        // layer B: replayed against stored, by finding id
        Map<String, String> replaySeverity = new TreeMap<>();
        int bAttn = 0;
        for (FindingRow r : replayed) {
            replaySeverity.put(r.findingId(), r.severity());
            tally.kindsB.merge(r.kind(), 1, Integer::sum);
            tally.severitiesB.merge(r.severity(), 1, Integer::sum);
            if (LogSeverity.rank(r.severity()) >= ATTENTION_RANK) bAttn++;
        }
        if (store.incomplete) {
            tally.notComparedDeviceDays++;
        } else {
            Map<String, String> storedSeverity = new TreeMap<>();
            for (Stored s : stored) if (s.layerB()) storedSeverity.put(s.id(), s.severity());
            boolean identical = true;
            for (var e : replaySeverity.entrySet()) {
                String other = storedSeverity.get(e.getKey());
                if (other == null) {
                    tally.compare(REPLAY_ONLY, 1);
                    identical = false;
                } else if (other.equals(e.getValue())) {
                    tally.compare(SAME, 1);
                } else {
                    tally.compare(SEVERITY_DIFFERS, 1);
                    identical = false;
                }
            }
            for (String id : storedSeverity.keySet()) {
                if (!replaySeverity.containsKey(id)) {
                    tally.compare(STORED_ONLY, 1);
                    identical = false;
                }
            }
            if (identical) tally.identicalDeviceDays++;
            else tally.differingDeviceDays++;
        }
        // layer A: stored rows, counted only where its coverage was evaluated
        int aAll = -1;
        int aAttn = -1;
        if (!store.incomplete && store.evaluatedA.contains(key)) {
            aAll = 0;
            aAttn = 0;
            for (Stored s : stored) {
                if (s.layerB()) continue;
                aAll++;
                tally.kindsA.merge(s.kind(), 1, Integer::sum);
                tally.severitiesA.merge(s.severity(), 1, Integer::sum);
                if (LogSeverity.rank(s.severity()) >= ATTENTION_RANK && !s.suppressed()) aAttn++;
            }
        } else {
            tally.layerAUnknownDeviceDays++;
        }
        return new Cell(vendorOf(source), device, day, replayed.size(), bAttn, aAll, aAttn);
    }

    // ------------------------------------------------------------ the aggregation (pure)

    private static void aggregate(Map<String, Object> body, int days, LocalDate newest, List<Cell> cells, Set<LocalDate> completeDays,
            Map<String, Tally> tallies, LogBacktestLayerC.Read cardRead) {
        Map<String, List<LogBacktestLayerC.Hit>> hitsByCell = cardRead.byCell();
        int fullWeeks = days / 7;
        Map<String, Object> weeks = new LinkedHashMap<>();
        weeks.put("counts", "7-day weeks that end on the newest day; a week counts only when all 7 of its days were fully evaluated;"
                + " a device-week is a device with at least one evaluated device-day in the week");
        weeks.put("weeks_in_window", fullWeeks);
        weeks.put("days_left_out", days - fullWeeks * 7);
        List<Integer> evaluableWeeks = new ArrayList<>();
        for (int w = 0; w < fullWeeks; w++) {
            boolean ok = true;
            for (int i = 0; i < 7; i++) if (!completeDays.contains(newest.minusDays(w * 7L + i))) ok = false;
            if (ok) evaluableWeeks.add(w);
        }
        weeks.put("weeks_evaluated", evaluableWeeks.size());
        body.put("weeks", weeks);

        List<Map<String, Object>> vendors = new ArrayList<>();
        // per (week, device) combined ATTENTION-or-higher, all vendors, for the budget
        List<Integer> budgetDeviceWeeks = new ArrayList<>();
        Map<Integer, List<Integer>> budgetByWeek = new TreeMap<>();
        boolean budgetBasisComplete = true;
        for (String vendor : List.of(VENDOR_CHECK_POINT, VENDOR_PALO_ALTO, VENDOR_OTHER)) {
            Tally t = tallies.get(vendor);
            if (t == null || t.deviceDays + t.failedDeviceDays == 0) {
                if (!VENDOR_OTHER.equals(vendor)) vendors.add(emptyVendor(vendor));
                continue;
            }
            List<Cell> mine = cells.stream().filter(c -> c.vendor().equals(vendor)).toList();
            List<Integer> bDay = new ArrayList<>();
            List<Integer> bDayAttn = new ArrayList<>();
            List<Integer> aDay = new ArrayList<>();
            List<Integer> aDayAttn = new ArrayList<>();
            List<Integer> cDay = new ArrayList<>();
            List<LogBacktestLayerC.Hit> cCounted = new ArrayList<>();
            // week -> device -> sums [bAll, bAttn, aAll, aAttn, aUnknownDays, layer C cards]
            Map<Integer, Map<String, int[]>> byWeek = new TreeMap<>();
            for (Cell c : mine) {
                bDay.add(c.bAll());
                bDayAttn.add(c.bAttn());
                if (c.aKnown()) {
                    aDay.add(c.aAll());
                    aDayAttn.add(c.aAttn());
                    List<LogBacktestLayerC.Hit> hits = hitsByCell.getOrDefault(LogBacktestLayerC.key(c.vendor(), c.device(), c.day()), List.of());
                    cDay.add(hits.size());
                    cCounted.addAll(hits);
                }
                int w = (int) (ChronoUnit.DAYS.between(c.day(), newest) / 7);
                if (!evaluableWeeks.contains(w)) continue;
                int[] sums = byWeek.computeIfAbsent(w, k -> new TreeMap<>()).computeIfAbsent(c.device(), k -> new int[6]);
                sums[0] += c.bAll();
                sums[1] += c.bAttn();
                if (c.aKnown()) {
                    sums[2] += c.aAll();
                    sums[3] += c.aAttn();
                    sums[5] += hitsByCell.getOrDefault(LogBacktestLayerC.key(c.vendor(), c.device(), c.day()), List.of()).size();
                } else {
                    sums[4]++;
                }
            }
            List<Integer> cWeek = new ArrayList<>();
            List<Integer> bWeek = new ArrayList<>();
            List<Integer> bWeekAttn = new ArrayList<>();
            List<Integer> aWeek = new ArrayList<>();
            List<Integer> aWeekAttn = new ArrayList<>();
            List<Integer> combinedWeek = new ArrayList<>();
            for (var we : byWeek.entrySet()) {
                for (int[] s : we.getValue().values()) {
                    bWeek.add(s[0]);
                    bWeekAttn.add(s[1]);
                    if (s[4] == 0) {
                        aWeek.add(s[2]);
                        aWeekAttn.add(s[3]);
                        cWeek.add(s[5]);
                    } else {
                        budgetBasisComplete = false;
                    }
                    int combined = s[1] + s[3];
                    combinedWeek.add(combined);
                    budgetDeviceWeeks.add(combined);
                    budgetByWeek.computeIfAbsent(we.getKey(), k -> new ArrayList<>()).add(combined);
                }
            }
            if (t.layerAUnknownDeviceDays > 0) budgetBasisComplete = false;

            Map<String, Object> v = new LinkedHashMap<>();
            v.put("vendor", vendor);
            v.put("device_days_evaluated", t.deviceDays);
            v.put("device_days_failed", t.failedDeviceDays);
            v.put("device_weeks_evaluated", bWeek.size());
            Map<String, Object> b = new LinkedHashMap<>();
            b.put("label", "layer B, replayed");
            b.put("per_device_day_all_severities", LogBacktestStats.of(bDay).toMap());
            b.put("per_device_day_attention_or_higher", LogBacktestStats.of(bDayAttn).toMap());
            b.put("per_device_week_all_severities", LogBacktestStats.of(bWeek).toMap());
            b.put("per_device_week_attention_or_higher", LogBacktestStats.of(bWeekAttn).toMap());
            b.put("by_kind", t.kindsB);
            b.put("by_severity", t.severitiesB);
            v.put("layer_b", b);
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("label", "layer A, stored, not replayed");
            a.put("device_days_counted", aDay.size());
            a.put("device_days_unknown", t.layerAUnknownDeviceDays);
            a.put("per_device_day_all_severities", LogBacktestStats.of(aDay).toMap());
            a.put("per_device_day_attention_or_higher", LogBacktestStats.of(aDayAttn).toMap());
            a.put("per_device_week_all_severities", LogBacktestStats.of(aWeek).toMap());
            a.put("per_device_week_attention_or_higher", LogBacktestStats.of(aWeekAttn).toMap());
            a.put("by_kind", t.kindsA);
            a.put("by_severity", t.severitiesA);
            v.put("layer_a", a);
            v.put("layer_c", t.deviceDays == 0 ? null
                    : LogBacktestLayerC.block(cardRead.state(), cDay, cWeek, t.layerAUnknownDeviceDays, cCounted));
            v.put("attention_or_higher_layers_a_and_b_per_device_week", LogBacktestStats.of(combinedWeek).toMap());
            Map<String, Object> cmp = new LinkedHashMap<>();
            cmp.put("counts", "layer B findings by finding id, replayed against stored; the stored side is read from the stored rows"
                    + " of the device-day (suppression is not applied to either side)");
            for (String word : List.of(SAME, REPLAY_ONLY, STORED_ONLY, SEVERITY_DIFFERS)) cmp.put(word, t.comparison.getOrDefault(word, 0));
            cmp.put("device_days_identical", t.identicalDeviceDays);
            cmp.put("device_days_differing", t.differingDeviceDays);
            cmp.put("device_days_not_compared", t.notComparedDeviceDays);
            cmp.put("stored_only_without_evidence", t.storedOnlyWithoutEvidence);
            v.put("comparison", cmp);
            v.put("catalog_training_overlap_device_days", t.catalogOverlapDeviceDays);
            vendors.add(v);
        }
        body.put("vendors", vendors);

        // the fleet total per day (complete days only; an incomplete day is UNKNOWN)
        Map<LocalDate, int[]> perDay = new TreeMap<>();
        for (Cell c : cells) {
            int[] s = perDay.computeIfAbsent(c.day(), k -> new int[6]);
            s[0] += c.bAll();
            s[1] += c.bAttn();
            if (c.aKnown()) {
                s[2] += c.aAll();
                s[3] += c.aAttn();
                s[5] += hitsByCell.getOrDefault(LogBacktestLayerC.key(c.vendor(), c.device(), c.day()), List.of()).size();
            } else {
                s[4]++;
            }
        }
        List<Map<String, Object>> fleetDays = new ArrayList<>();
        List<String> daysOver = new ArrayList<>();
        int maxFleetDay = -1;
        boolean anyAUnknownDay = false;
        for (LocalDate d = newest.minusDays(days - 1L); !d.isAfter(newest); d = d.plusDays(1)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("day", d.toString());
            boolean complete = completeDays.contains(d);
            row.put("complete", complete);
            int[] s = perDay.get(d);
            if (!complete || s == null) {
                row.put("layer_b_replayed", null);
                row.put("layer_a_stored", null);
                row.put("attention_or_higher", null);
                row.put("over_budget", null);
                row.put("layer_c_cards", null);
            } else {
                int total = s[1] + s[3];
                row.put("layer_b_replayed", s[0]);
                row.put("layer_a_stored", s[2]);
                row.put("layer_a_device_days_unknown", s[4]);
                row.put("layer_c_cards", cardRead.unknown() ? null : s[5]);
                row.put("attention_or_higher", total);
                boolean over = total > LogFindingReadService.DEFAULT_BUDGET_FLEET_DAY;
                row.put("over_budget", over);
                if (over) daysOver.add(d.toString());
                maxFleetDay = Math.max(maxFleetDay, total);
                if (s[4] > 0) anyAUnknownDay = true;
            }
            fleetDays.add(row);
        }
        body.put("fleet_days", fleetDays);

        // the budget comparison (design 7.2, PROVISIONAL): ATTENTION or higher, layers A (stored) and B (replayed)
        Map<String, Object> budget = new LinkedHashMap<>();
        budget.put("status", "PROVISIONAL");
        budget.put("counts", "findings of ATTENTION or higher: layer B replayed plus layer A stored (not suppressed), per device-week"
                + " and per fleet-day; replayed layer B findings are counted before any suppression");
        budget.put("median_device_week", LogFindingReadService.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK);
        budget.put("p95_device_week", LogFindingReadService.DEFAULT_BUDGET_P95_DEVICE_WEEK);
        budget.put("fleet_day", LogFindingReadService.DEFAULT_BUDGET_FLEET_DAY);
        Dist fleetWeek = LogBacktestStats.of(budgetDeviceWeeks);
        budget.put("device_week_observed", fleetWeek.toMap());
        budget.put("max_fleet_day_observed", maxFleetDay < 0 ? null : maxFleetDay);
        budget.put("fleet_days_over_budget", daysOver);
        List<Map<String, Object>> weeksOver = new ArrayList<>();
        for (var we : budgetByWeek.entrySet()) {
            Dist wd = LogBacktestStats.of(we.getValue());
            if (wd.median() > LogFindingReadService.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK || wd.p95() > LogFindingReadService.DEFAULT_BUDGET_P95_DEVICE_WEEK) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("from", newest.minusDays(we.getKey() * 7L + 6).toString());
                row.put("to", newest.minusDays(we.getKey() * 7L).toString());
                row.put("median_device_week", wd.median());
                row.put("p95_device_week", wd.p95());
                weeksOver.add(row);
            }
        }
        budget.put("weeks_over_budget", weeksOver);
        boolean breach = !daysOver.isEmpty() || !weeksOver.isEmpty()
                || (fleetWeek.n() > 0 && (fleetWeek.median() > LogFindingReadService.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK
                        || fleetWeek.p95() > LogFindingReadService.DEFAULT_BUDGET_P95_DEVICE_WEEK));
        boolean basisComplete = budgetBasisComplete && !anyAUnknownDay && fleetWeek.n() > 0 && maxFleetDay >= 0
                && completeDays.size() == days;
        // UNKNOWN (null) unless a breach was seen or every day, week and layer A window was evaluated
        budget.put("within_budget", breach ? Boolean.FALSE : basisComplete ? Boolean.TRUE : null);
        budget.put("basis_complete", basisComplete);
        body.put("budget", budget);
    }

    private static Map<String, Object> emptyVendor(String vendor) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("vendor", vendor);
        v.put("device_days_evaluated", 0);
        v.put("device_days_failed", 0);
        v.put("device_weeks_evaluated", 0);
        v.put("layer_b", null);
        v.put("layer_a", null);
        v.put("layer_c", null);
        v.put("comparison", null);
        return v;
    }
}

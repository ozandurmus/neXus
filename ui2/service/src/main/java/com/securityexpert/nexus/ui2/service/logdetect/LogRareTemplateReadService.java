package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.ProvisionalTemplate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateDayRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateExamplePointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateFindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateWindowRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The fleet "rare events" view (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, CLI parity {@code log-templates [--rare]},
 * {@code log-template <id>}): the templates that only a few devices carried in the last days. Read-only; it reads the frozen
 * catalog and the stored counts and never starts the engine.
 *
 * <p><b>Rare</b> is the engine's own definition, not a second threshold: {@link LayerBEvaluator#fleetRare} with the cohort of the
 * source (devices with at least {@value LogSeverity#MIN_BASELINE_DAYS} indexed days in the 28 days before today, the same
 * rolling cohort the engine uses) and the number of OTHER devices that carried the template in the window, i.e. the carrying
 * devices minus one: a template on {@code k} devices is rare when {@code (k - 1) / cohort <= 5 %} (cohort at least
 * {@value LogSeverity#MIN_COHORT}). Unlike the engine's per-device count, every device that has a count row of the template
 * counts as a carrier, so a carrier outside the cohort makes the template less rare, never more.</p>
 *
 * <p><b>Window</b>: the last {@code days} closed device-local days (the day before today and back); today's open window is
 * not indexed yet. <b>States</b> (closed words): {@code P2_OFF} (P2 switch off and nothing stored), {@code NO_FROZEN_CATALOG},
 * {@code NOT_ENOUGH_COVERAGE} (no source has a cohort of at least {@value LogSeverity#MIN_COHORT} devices and an indexed day in the
 * window; the answer says how many), {@code OK}. An empty answer always says "N devices over D indexed days".</p>
 *
 * <p>Rows carry the template id, its vocabulary form (never a log line), counts, closed words and pointers by id only.</p>
 */
public final class LogRareTemplateReadService {
    public static final int DEFAULT_DAYS = 7;
    public static final int MAX_DAYS = 28;
    public static final int DEFAULT_LIMIT = 50;
    public static final int MAX_LIMIT = 200;
    public static final int MAX_DEVICES_SHOWN = 50;
    public static final int MAX_FINDINGS_SHOWN = 50;
    /** "Show an example" (design section 9): up to three pointers, at most one per device (section 8.3 keeps three per bucket). */
    public static final int MAX_EXAMPLES = 3;
    public static final String EXAMPLES_OK = "OK";
    public static final String EXAMPLES_NO_STORED_POINTER = "NO_STORED_POINTER";
    public static final String EXAMPLES_NOT_MEASURED = "NOT_MEASURED";
    static final int FINDINGS_FETCH = 500;
    /** Trend: the second half of the window against the first, by this ratio (PROVISIONAL; the design gives no number). */
    static final int TREND_RATIO_NUM = 3;
    static final int TREND_RATIO_DEN = 2;
    static final int TREND_MIN_COUNTED_DAYS = 3;
    private static final Pattern TEMPLATE_ID = Pattern.compile("[tp][0-9a-f]{31}");

    public static final String P2_OFF = "P2_OFF";
    public static final String NO_FROZEN_CATALOG = "NO_FROZEN_CATALOG";
    public static final String NOT_ENOUGH_COVERAGE = "NOT_ENOUGH_COVERAGE";
    public static final String OK = "OK";

    /** Names of devices by opaque id; the masking layer turns them into pseudonyms for the aiview persona. */
    @FunctionalInterface
    public interface DeviceNames {
        Map<String, String> names(Collection<String> deviceIds);
    }

    private final LogDetectionRepository detection;
    private final LogTemplateRepository templates;
    private final DeviceNames deviceNames;
    private final Clock clock;

    public LogRareTemplateReadService(LogDetectionRepository detection, LogTemplateRepository templates, DeviceNames deviceNames,
            Clock clock) {
        this.detection = Objects.requireNonNull(detection, "detection");
        this.templates = Objects.requireNonNull(templates, "templates");
        this.deviceNames = Objects.requireNonNull(deviceNames, "deviceNames");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    LocalDate today() {
        return LocalDate.now(clock.withZone(LogDetectionP2Service.DEVICE_ZONE));
    }

    // ------------------------------------------------------------------ coverage

    /** What the stored counts allow to be said about one source. */
    record SourceCoverage(String sourceKey, int storedDevices, int cohortDevices, int indexedDays, LocalDate newestIndexedDay,
            boolean judged, Set<String> cohort, Set<LocalDate> days) {
    }

    private SourceCoverage coverage(String version, String source, LocalDate from, LocalDate today) {
        Map<String, Integer> perDevice = templates.indexedDaysPerDevice(version, source,
                today.minusDays(LogDetectionP2Service.BASELINE_WINDOW_DAYS), today);
        Set<String> cohort = new TreeSet<>();
        for (var e : perDevice.entrySet()) if (e.getValue() >= LogSeverity.MIN_BASELINE_DAYS) cohort.add(e.getKey());
        List<LocalDate> days = templates.fleetIndexedDays(version, source, from, today);
        boolean judged = cohort.size() >= LogSeverity.MIN_COHORT && !days.isEmpty();
        return new SourceCoverage(source, perDevice.size(), cohort.size(), days.size(), days.isEmpty() ? null : days.get(days.size() - 1),
                judged, cohort, new TreeSet<>(days));
    }

    static List<String> sources(String source) {
        return source == null ? new ArrayList<>(new TreeSet<>(LogEvidenceExtractor.ANALYSED_SOURCES)) : List.of(source);
    }

    /** The state words and the coverage of the answer. */
    record Situation(String state, CatalogRow catalog, List<SourceCoverage> sources, boolean p2Enabled, boolean stored) {
        List<SourceCoverage> judged() {
            return sources.stream().filter(SourceCoverage::judged).toList();
        }
    }

    Situation situation(String source, LocalDate from, LocalDate today) {
        boolean p2 = detection.settings().p2Enabled();
        Optional<CatalogRow> active = templates.activeCatalog();
        if (active.isEmpty()) return new Situation(p2 ? NO_FROZEN_CATALOG : P2_OFF, null, List.of(), p2, false);
        String version = active.get().catalogVersion();
        List<SourceCoverage> covers = new ArrayList<>();
        boolean stored = false;
        for (String s : sources(source)) {
            SourceCoverage c = coverage(version, s, from, today);
            covers.add(c);
            if (c.storedDevices() > 0) stored = true;
        }
        String state;
        if (covers.stream().anyMatch(SourceCoverage::judged)) state = OK;
        else if (!p2 && !stored) state = P2_OFF;
        else state = NOT_ENOUGH_COVERAGE;
        return new Situation(state, active.get(), covers, p2, stored);
    }

    // ------------------------------------------------------------------ the list

    public Answer rare(Boolean rare, Integer days, String source, Integer limit) {
        if (rare != null && !rare) {
            return Answer.refused(400, "RARE_VIEW_ONLY", "Only the rare view is built: use rare=true.");
        }
        int window = days == null ? DEFAULT_DAYS : days;
        if (window < 1 || window > MAX_DAYS) {
            return Answer.refused(400, "DAYS_INVALID", "Days is 1 to " + MAX_DAYS + ".");
        }
        int cap = limit == null ? DEFAULT_LIMIT : limit;
        if (cap < 1 || cap > MAX_LIMIT) {
            return Answer.refused(400, "LIMIT_INVALID", "Limit is 1 to " + MAX_LIMIT + ".");
        }
        String src = source == null || source.isBlank() ? null : source;
        if (src != null && !LogEvidenceExtractor.ANALYSED_SOURCES.contains(src)) {
            return Answer.refused(400, "SOURCE_INVALID", "Source is one of the analysed source keys.");
        }
        LocalDate today = today();
        LocalDate from = today.minusDays(window);
        Situation sit = situation(src, from, today);
        Map<String, Object> body = envelope(sit, window, from, today);
        List<Map<String, Object>> rows = new ArrayList<>();
        int total = 0;
        if (OK.equals(sit.state())) {
            List<Candidate> all = candidates(sit, from, today);
            total = all.size();
            all.sort(ORDER);
            List<Candidate> shown = all.subList(0, Math.min(cap, all.size()));
            Map<String, List<TemplateDayRow>> daily = dailyRows(sit.catalog().catalogVersion(), shown, from, today);
            for (Candidate c : shown) rows.add(row(c, window, from, daily.getOrDefault(c.id(), List.of())));
        }
        body.put("total", total);
        body.put("shown", rows.size());
        body.put("more", total - rows.size());
        body.put("more_text", total > rows.size() ? "+" + (total - rows.size()) + " more" : null);
        body.put("templates", rows);
        body.put("summary", summary(sit, total));
        return Answer.ok(body);
    }

    /** A rare template with everything the row needs, before ordering. */
    private record Candidate(String id, String sourceKey, String text, String provenance, double weight, String templateClass,
            int devices, int cohort, long lines, LocalDate firstCounted, LocalDate fleetFirstSeen, String firstSeenBasis,
            Double score, boolean provisional) {
    }

    private static final Comparator<Candidate> ORDER = Comparator
            .comparing((Candidate c) -> c.score() == null ? Double.NEGATIVE_INFINITY : c.score(), Comparator.reverseOrder())
            .thenComparing(Candidate::weight, Comparator.reverseOrder())
            .thenComparingInt(Candidate::devices)
            .thenComparing(Candidate::id);

    private List<Candidate> candidates(Situation sit, LocalDate from, LocalDate today) {
        String version = sit.catalog().catalogVersion();
        Map<String, TemplateRow> catalog = new HashMap<>();
        for (TemplateRow t : templates.templates(version)) catalog.put(t.templateId(), t);
        List<Candidate> out = new ArrayList<>();
        for (SourceCoverage c : sit.judged()) {
            int cohort = c.cohortDevices();
            List<TemplateWindowRow> stats = templates.templateWindowStats(version, c.sourceKey(), from, today, maxCarriers(cohort));
            List<TemplateWindowRow> rare = stats.stream().filter(s -> LayerBEvaluator.fleetRare(cohort, s.devices() - 1)).toList();
            Set<String> ids = new TreeSet<>();
            for (TemplateWindowRow s : rare) ids.add(s.templateId());
            Set<String> provisionalIds = new TreeSet<>();
            for (String id : ids) if (id.startsWith("p")) provisionalIds.add(id);
            Map<String, ProvisionalTemplate> provisional = templates.provisionalTemplates(provisionalIds);
            Map<String, Double> scores = templates.templateMaxScores(ids, from, today);
            for (TemplateWindowRow s : rare) out.add(candidate(s, cohort, catalog.get(s.templateId()), provisional.get(s.templateId()),
                    scores.get(s.templateId())));
        }
        return out;
    }

    /** The most devices a template may have and still be rare in a cohort of {@code cohort}. */
    static int maxCarriers(int cohort) {
        int others = 0;
        while (others < cohort && LayerBEvaluator.fleetRare(cohort, others + 1)) others++;
        return others + 1;
    }

    private static Candidate candidate(TemplateWindowRow s, int cohort, TemplateRow catalog, ProvisionalTemplate provisional,
            Double score) {
        if (catalog != null) {
            return new Candidate(s.templateId(), s.sourceKey(), catalog.templateText(), catalog.provenance(), catalog.severityWeight(),
                    catalog.templateClass(), s.devices(), cohort, s.lines(), s.firstDay(), catalog.fleetFirstSeen(),
                    catalog.fleetFirstSeen() == null ? "UNKNOWN" : "CATALOG", score, false);
        }
        if (provisional != null) {
            return new Candidate(s.templateId(), s.sourceKey(), provisional.templateText(), LogProvenance.PROVISIONAL.name(),
                    s.severityWeight(), "UNCLASSED", s.devices(), cohort, s.lines(), s.firstDay(), provisional.firstSeenDay(),
                    "PROVISIONAL_FIRST_COUNT", score, true);
        }
        // counted but in neither the frozen catalog nor the provisional forms: shown, never hidden, and UNKNOWN
        return new Candidate(s.templateId(), s.sourceKey(), null, "UNKNOWN", s.severityWeight(), "UNKNOWN", s.devices(), cohort,
                s.lines(), s.firstDay(), null, "UNKNOWN", score, s.provisional());
    }

    private Map<String, List<TemplateDayRow>> dailyRows(String version, List<Candidate> shown, LocalDate from, LocalDate today) {
        Map<String, Set<String>> bySource = new TreeMap<>();
        for (Candidate c : shown) bySource.computeIfAbsent(c.sourceKey(), k -> new TreeSet<>()).add(c.id());
        Map<String, List<TemplateDayRow>> out = new HashMap<>();
        for (var e : bySource.entrySet()) {
            for (TemplateDayRow r : templates.templateDayStats(version, e.getKey(), e.getValue(), from, today)) {
                out.computeIfAbsent(r.templateId(), k -> new ArrayList<>()).add(r);
            }
        }
        return out;
    }

    private static Map<String, Object> row(Candidate c, int window, LocalDate from, List<TemplateDayRow> daily) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("template_id", c.id());
        m.put("template_text", c.text());
        m.put("source_key", c.sourceKey());
        m.put("provenance", c.provenance());
        m.put("severity_weight", round(c.weight(), 2));
        m.put("template_class", c.templateClass());
        m.put("devices", c.devices());
        m.put("cohort_devices", c.cohort());
        m.put("fleet_first_seen", c.fleetFirstSeen() == null ? null : c.fleetFirstSeen().toString());
        m.put("fleet_first_seen_basis", c.firstSeenBasis());
        m.put("first_counted_day", c.firstCounted() == null ? null : c.firstCounted().toString());
        m.put("lines", c.lines());
        m.put("trend", trend(daily, window, from, c.fleetFirstSeen()));
        m.put("max_score", c.score() == null ? null : round(c.score(), 2));
        return m;
    }

    // ------------------------------------------------------------------ trend

    /**
     * NEW, RISING, FALLING, FLAT or UNKNOWN from the daily line counts of the window. UNKNOWN with fewer than
     * {@value #TREND_MIN_COUNTED_DAYS} counted days; NEW when the fleet first saw the template inside the window; else the last
     * half of the window against the first half, RISING at {@code 3/2} or more, FALLING at {@code 2/3} or less, FLAT between.
     */
    static String trend(List<TemplateDayRow> daily, int window, LocalDate from, LocalDate fleetFirstSeen) {
        long counted = daily.stream().filter(d -> d.lines() > 0).count();
        if (counted < TREND_MIN_COUNTED_DAYS) return "UNKNOWN";
        if (fleetFirstSeen != null && !fleetFirstSeen.isBefore(from)) return "NEW";
        int half = window / 2;
        long first = 0;
        long last = 0;
        for (TemplateDayRow d : daily) {
            long index = java.time.temporal.ChronoUnit.DAYS.between(from, d.day());
            if (index < half) first += d.lines();
            else if (index >= window - half) last += d.lines();
        }
        if (last > first && TREND_RATIO_DEN * last >= TREND_RATIO_NUM * first) return "RISING";
        if (first > last && TREND_RATIO_DEN * first >= TREND_RATIO_NUM * last) return "FALLING";
        return "FLAT";
    }

    // ------------------------------------------------------------------ the envelope

    Map<String, Object> envelope(Situation sit, int window, LocalDate from, LocalDate today) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", sit.state());
        m.put("p2_enabled", sit.p2Enabled());
        m.put("catalog_version", sit.catalog() == null ? null : sit.catalog().catalogVersion());
        Map<String, Object> w = new LinkedHashMap<>();
        w.put("days", window);
        w.put("from", from.toString());
        w.put("to", today.minusDays(1).toString());
        w.put("basis", "closed device-local days; today is not indexed yet");
        m.put("window", w);
        m.put("time_basis", "DEVICE_LOCAL");
        List<Map<String, Object>> cov = new ArrayList<>();
        for (SourceCoverage c : sit.sources()) {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("source_key", c.sourceKey());
            s.put("cohort_devices", c.cohortDevices());
            s.put("cohort_devices_needed", LogSeverity.MIN_COHORT);
            s.put("device_days_needed", LogSeverity.MIN_BASELINE_DAYS);
            s.put("indexed_days", c.indexedDays());
            s.put("newest_indexed_day", c.newestIndexedDay() == null ? null : c.newestIndexedDay().toString());
            s.put("judged", c.judged());
            cov.add(s);
        }
        m.put("coverage", cov);
        Set<String> devices = new TreeSet<>();
        Set<LocalDate> indexed = new TreeSet<>();
        for (SourceCoverage c : sit.judged()) {
            devices.addAll(c.cohort());
            indexed.addAll(c.days());
        }
        m.put("cohort_devices", devices.size());
        m.put("indexed_days", indexed.size());
        m.put("newest_indexed_day", indexed.isEmpty() ? null : ((TreeSet<LocalDate>) indexed).last().toString());
        m.put("counts", "devices = distinct devices with a count row of the template in the window; cohort = devices with at least "
                + LogSeverity.MIN_BASELINE_DAYS + " indexed days in the 28 days before today (at least " + LogSeverity.MIN_COHORT
                + " needed); rare = the other devices over the cohort at most 5 %; lines = counted lines in the window");
        return m;
    }

    static String summary(Situation sit, int total) {
        switch (sit.state()) {
            case P2_OFF:
                return "The layer B engine is switched off and nothing is stored: there is nothing to show.";
            case NO_FROZEN_CATALOG:
                return "No template catalog is frozen: no template is matched, so nothing can be called rare.";
            case NOT_ENOUGH_COVERAGE: {
                int cohort = sit.sources().stream().mapToInt(SourceCoverage::cohortDevices).max().orElse(0);
                int days = sit.sources().stream().mapToInt(SourceCoverage::indexedDays).max().orElse(0);
                return "Not enough coverage to judge rarity: " + cohort + " devices have at least " + LogSeverity.MIN_BASELINE_DAYS
                        + " indexed days (at least " + LogSeverity.MIN_COHORT + " needed) and " + days + " days of the window are indexed.";
            }
            default: {
                Set<String> devices = new TreeSet<>();
                Set<LocalDate> days = new TreeSet<>();
                for (SourceCoverage c : sit.judged()) {
                    devices.addAll(c.cohort());
                    days.addAll(c.days());
                }
                return total == 0 ? "No rare templates; " + devices.size() + " devices over " + days.size() + " indexed days"
                        : total + " rare templates; " + devices.size() + " devices over " + days.size() + " indexed days";
            }
        }
    }

    // ------------------------------------------------------------------ one device

    /** The device read succeeded and the device has no count row of any template in the window (it has indexed days). */
    public static final String NO_TEMPLATES_IN_WINDOW = "NO_TEMPLATES_IN_WINDOW";
    /** The device has no indexed day in the window: the absence of rows says nothing about its templates. */
    public static final String NOT_INDEXED = "NOT_INDEXED";
    /** The read failed: UNKNOWN, never an empty list. */
    public static final String NOT_MEASURED = "NOT_MEASURED";
    private static final Pattern DEVICE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");

    /**
     * The templates ONE device produced in the window ("Templates seen", design section 3.3: an evidence row that does not
     * become a finding stays countable and visible in the device's template list). Same shape, window, masking and closed words
     * as {@link #rare}: template id, vocabulary form (never a log line), counts, the rare flag the fleet view uses, and the
     * id of a finding that cites the template. {@code device_state} says what an empty list means.
     */
    public Answer deviceTemplates(String deviceId, Integer days, String source, Integer limit) {
        if (deviceId == null || !DEVICE_ID.matcher(deviceId).matches()) {
            return Answer.refused(400, "DEVICE_ID_INVALID", "The device id is not a valid opaque identifier.");
        }
        int window = days == null ? DEFAULT_DAYS : days;
        if (window < 1 || window > MAX_DAYS) {
            return Answer.refused(400, "DAYS_INVALID", "Days is 1 to " + MAX_DAYS + ".");
        }
        int cap = limit == null ? DEFAULT_LIMIT : limit;
        if (cap < 1 || cap > MAX_LIMIT) {
            return Answer.refused(400, "LIMIT_INVALID", "Limit is 1 to " + MAX_LIMIT + ".");
        }
        String src = source == null || source.isBlank() ? null : source;
        if (src != null && !LogEvidenceExtractor.ANALYSED_SOURCES.contains(src)) {
            return Answer.refused(400, "SOURCE_INVALID", "Source is one of the analysed source keys.");
        }
        LocalDate today = today();
        LocalDate from = today.minusDays(window);
        try {
            return Answer.ok(deviceBody(deviceId, window, src, cap, from, today));
        } catch (RuntimeException e) {
            return Answer.ok(deviceNotMeasured(deviceId, window, from, today));
        }
    }

    private Map<String, Object> deviceNotMeasured(String deviceId, int window, LocalDate from, LocalDate today) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", NOT_MEASURED);
        m.put("device_state", NOT_MEASURED);
        Map<String, Object> w = new LinkedHashMap<>();
        w.put("days", window);
        w.put("from", from.toString());
        w.put("to", today.minusDays(1).toString());
        w.put("basis", "closed device-local days; today is not indexed yet");
        m.put("window", w);
        m.put("time_basis", "DEVICE_LOCAL");
        m.put("device", device(deviceId, null));
        m.put("total", null);
        m.put("shown", null);
        m.put("more", null);
        m.put("more_text", null);
        m.put("templates", new ArrayList<>());
        m.put("summary", "UNKNOWN: the templates of this device could not be read; this is not an empty list.");
        return m;
    }

    /** What one device carried of one template in the window, before ordering. */
    private static final class DeviceTemplate {
        final String sourceKey;
        final String id;
        long lines;
        final Set<LocalDate> days = new TreeSet<>();
        java.time.LocalDateTime first;
        java.time.LocalDateTime last;
        boolean provisional;

        DeviceTemplate(String sourceKey, String id) {
            this.sourceKey = sourceKey;
            this.id = id;
        }
    }

    private Map<String, Object> deviceBody(String deviceId, int window, String src, int cap, LocalDate from, LocalDate today) {
        Situation sit = situation(src, from, today);
        Map<String, Object> body = envelope(sit, window, from, today);
        Map<String, String> names = deviceNames.names(List.of(deviceId));
        body.put("device", device(deviceId, names.get(deviceId)));
        body.put("counts", "lines = counted log lines of this device in the window; days seen = distinct device-local days with a count"
                + " row of the template; fleet devices = distinct devices with a count row of the template in the window; rare = the"
                + " other devices over the cohort at most 5 % (UNKNOWN when the source is not judged); evidence = a layer B finding of"
                + " this device cites the template in the window");
        if (sit.catalog() == null) {
            body.put("device_state", sit.state());
            body.put("indexed_days_of_device", 0);
            putList(body, List.of(), 0);
            body.put("summary", summary(sit, 0));
            return body;
        }
        String version = sit.catalog().catalogVersion();
        Map<String, DeviceTemplate> found = new TreeMap<>();
        Set<LocalDate> indexed = new TreeSet<>();
        for (String s : sources(src)) {
            indexed.addAll(templates.indexedDays(version, deviceId, s, from, today));
            for (CountRow c : templates.counts(version, deviceId, s, from, today)) {
                DeviceTemplate t = found.computeIfAbsent(s + "|" + c.templateId(), k -> new DeviceTemplate(s, c.templateId()));
                t.lines += c.lineCount();
                t.days.add(c.bucketStart().toLocalDate());
                if (c.firstLineTime() != null && (t.first == null || c.firstLineTime().isBefore(t.first))) t.first = c.firstLineTime();
                if (c.lastLineTime() != null && (t.last == null || c.lastLineTime().isAfter(t.last))) t.last = c.lastLineTime();
                t.provisional |= c.provisional();
            }
        }
        body.put("indexed_days_of_device", indexed.size());
        if (found.isEmpty()) {
            body.put("device_state", indexed.isEmpty() ? NOT_INDEXED : NO_TEMPLATES_IN_WINDOW);
            putList(body, List.of(), 0);
            body.put("summary", indexed.isEmpty()
                    ? "UNKNOWN: this device has no indexed day in the window, so its templates cannot be listed (not the same as no templates)."
                    : "No templates in the window: the device has " + indexed.size() + " indexed days and no template count row.");
            return body;
        }
        Map<String, TemplateRow> catalog = new HashMap<>();
        for (TemplateRow t : templates.templates(version)) catalog.put(t.templateId(), t);
        Set<String> provisionalIds = new TreeSet<>();
        for (DeviceTemplate t : found.values()) if (t.id.startsWith("p")) provisionalIds.add(t.id);
        Map<String, ProvisionalTemplate> provisional = templates.provisionalTemplates(provisionalIds);
        Map<String, SourceCoverage> judged = new HashMap<>();
        for (SourceCoverage c : sit.sources()) if (c.judged()) judged.put(c.sourceKey(), c);
        Map<String, Map<String, Set<String>>> carriers = new HashMap<>();
        for (String s : judged.keySet()) {
            Set<String> ids = new TreeSet<>();
            for (DeviceTemplate t : found.values()) if (t.sourceKey.equals(s)) ids.add(t.id);
            if (!ids.isEmpty()) carriers.put(s, templates.templateDevices(version, s, ids, from, today.minusDays(1)));
        }
        List<Map<String, Object>> all = new ArrayList<>();
        for (DeviceTemplate t : found.values()) {
            Map<String, Object> m = new LinkedHashMap<>();
            TemplateRow known = catalog.get(t.id);
            ProvisionalTemplate prov = provisional.get(t.id);
            m.put("template_id", t.id);
            m.put("template_text", known != null ? known.templateText() : prov != null ? prov.templateText() : null);
            m.put("source_key", t.sourceKey);
            m.put("provenance", known != null ? known.provenance() : prov != null ? LogProvenance.PROVISIONAL.name() : "UNKNOWN");
            m.put("template_class", known != null ? known.templateClass() : prov != null ? "UNCLASSED" : "UNKNOWN");
            m.put("lines", t.lines);
            m.put("days_seen", t.days.size());
            m.put("first_seen", t.first == null ? null : t.first.toString());
            m.put("last_seen", t.last == null ? null : t.last.toString());
            SourceCoverage cov = judged.get(t.sourceKey);
            Set<String> carrying = cov == null ? null : carriers.getOrDefault(t.sourceKey, Map.of()).getOrDefault(t.id, Set.of());
            Boolean rare = null;
            if (carrying != null) {
                Set<String> others = new TreeSet<>(carrying);
                others.remove(deviceId);
                rare = LayerBEvaluator.fleetRare(cov.cohortDevices(), others.size());
            }
            m.put("rare", rare);
            m.put("rare_reason", cov == null ? NOT_ENOUGH_COVERAGE : null);
            m.put("fleet_devices", carrying == null ? null : Math.max(carrying.size(), 1));
            m.put("cohort_devices", cov == null ? null : cov.cohortDevices());
            all.add(m);
        }
        all.sort((a, b) -> {
            int c = Integer.compare(rareRank(a), rareRank(b));
            if (c != 0) return c;
            c = Long.compare((Long) b.get("lines"), (Long) a.get("lines"));
            if (c != 0) return c;
            return ((String) a.get("template_id")).compareTo((String) b.get("template_id"));
        });
        List<Map<String, Object>> shown = new ArrayList<>(all.subList(0, Math.min(cap, all.size())));
        for (Map<String, Object> m : shown) putEvidence(m, deviceId, from, today);
        body.put("device_state", OK);
        putList(body, shown, all.size());
        body.put("summary", all.size() + " templates on this device in the window; " + indexed.size() + " indexed days of the device");
        return body;
    }

    /** Rare first, then UNKNOWN, then not rare: an unjudged template is never pushed below the ones known not to be rare. */
    private static int rareRank(Map<String, Object> row) {
        Object rare = row.get("rare");
        return rare == null ? 1 : Boolean.TRUE.equals(rare) ? 0 : 2;
    }

    private static void putList(Map<String, Object> body, List<Map<String, Object>> shown, int total) {
        body.put("total", total);
        body.put("shown", shown.size());
        body.put("more", total - shown.size());
        body.put("more_text", total > shown.size() ? "+" + (total - shown.size()) + " more" : null);
        body.put("templates", new ArrayList<>(shown));
    }

    /**
     * Whether a layer B finding of this device cites the template in the window, by finding id only. UNKNOWN ({@code null}) when
     * the read fails or the template has more findings than one read returns and none of them is this device's.
     */
    private void putEvidence(Map<String, Object> row, String deviceId, LocalDate from, LocalDate today) {
        Boolean evidence = null;
        String findingId = null;
        try {
            List<TemplateFindingRow> fs = templates.templateFindings((String) row.get("template_id"), from, today, FINDINGS_FETCH);
            for (TemplateFindingRow f : fs) {
                if (f.deviceId().equals(deviceId)) {
                    findingId = f.findingId();
                    evidence = true;
                    break;
                }
            }
            if (evidence == null && fs.size() < FINDINGS_FETCH) evidence = false;
        } catch (RuntimeException e) {
            evidence = null;
            findingId = null;
        }
        row.put("evidence", evidence);
        row.put("evidence_finding_id", findingId);
    }

    // ------------------------------------------------------------------ one template

    public Answer template(String templateId, Integer days) {
        if (templateId == null || !TEMPLATE_ID.matcher(templateId).matches()) {
            return Answer.refused(400, "TEMPLATE_ID_INVALID", "The template id is not a valid opaque identifier.");
        }
        int window = days == null ? DEFAULT_DAYS : days;
        if (window < 1 || window > MAX_DAYS) {
            return Answer.refused(400, "DAYS_INVALID", "Days is 1 to " + MAX_DAYS + ".");
        }
        LocalDate today = today();
        LocalDate from = today.minusDays(window);
        Optional<CatalogRow> active = templates.activeCatalog();
        TemplateRow known = active.flatMap(a -> templates.templates(a.catalogVersion()).stream()
                .filter(t -> t.templateId().equals(templateId)).findFirst()).orElse(null);
        ProvisionalTemplate provisional = known == null ? templates.provisionalTemplates(List.of(templateId)).get(templateId) : null;
        if (active.isPresent() && known == null && provisional == null) {
            return Answer.refused(404, "TEMPLATE_NOT_FOUND", "No such template in the frozen catalog or the provisional forms.");
        }
        String source = known != null ? known.sourceKey() : provisional != null ? provisional.sourceKey() : null;
        Situation sit = situation(source, from, today);
        Map<String, Object> body = envelope(sit, window, from, today);
        body.put("template", null);
        if (active.isEmpty() || source == null) return Answer.ok(body);
        String version = active.get().catalogVersion();
        SourceCoverage cov = sit.sources().get(0);
        TemplateWindowRow stat = templates.templateWindowStats(version, source, from, today, Integer.MAX_VALUE).stream()
                .filter(s -> s.templateId().equals(templateId)).findFirst().orElse(null);
        int devices = stat == null ? 0 : stat.devices();
        Candidate base;
        if (stat != null) {
            base = candidate(stat, cov.cohortDevices(), known, provisional, templates.templateMaxScores(List.of(templateId), from, today)
                    .get(templateId));
        } else if (known != null) {
            base = new Candidate(templateId, source, known.templateText(), known.provenance(), known.severityWeight(),
                    known.templateClass(), 0, cov.cohortDevices(), 0, null, known.fleetFirstSeen(),
                    known.fleetFirstSeen() == null ? "UNKNOWN" : "CATALOG", templates.templateMaxScores(List.of(templateId), from, today)
                            .get(templateId), false);
        } else {
            base = new Candidate(templateId, source, provisional.templateText(), LogProvenance.PROVISIONAL.name(),
                    LogSeverity.DEFAULT_WEIGHT, "UNCLASSED", 0, cov.cohortDevices(), 0, null, provisional.firstSeenDay(),
                    "PROVISIONAL_FIRST_COUNT", templates.templateMaxScores(List.of(templateId), from, today).get(templateId), true);
        }
        List<TemplateDayRow> daily = templates.templateDayStats(version, source, List.of(templateId), from, today);
        Map<String, Object> t = row(base, window, from, daily);
        Boolean rare = cov.judged() && devices > 0 ? LayerBEvaluator.fleetRare(cov.cohortDevices(), devices - 1) : null;
        t.put("rare", rare);
        t.put("other_devices", devices > 0 ? devices - 1 : null);
        t.put("rare_reason", rare == null ? (cov.judged() ? "NOT_CARRIED_IN_WINDOW" : NOT_ENOUGH_COVERAGE) : null);
        Map<LocalDate, TemplateDayRow> byDay = new TreeMap<>();
        for (TemplateDayRow d : daily) byDay.put(d.day(), d);
        List<Map<String, Object>> perDay = new ArrayList<>();
        for (int i = 0; i < window; i++) {
            LocalDate day = from.plusDays(i);
            TemplateDayRow d = byDay.get(day);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("day", day.toString());
            m.put("lines", d == null ? 0L : d.lines());
            m.put("devices", d == null ? 0 : d.devices());
            m.put("indexed", cov.days().contains(day));
            perDay.add(m);
        }
        t.put("daily", perDay);
        List<String> carriers = new ArrayList<>(templates.templateDevices(version, source, List.of(templateId), from, today.minusDays(1))
                .getOrDefault(templateId, Set.of()));
        carriers.sort(Comparator.naturalOrder());
        List<String> shownDevices = carriers.subList(0, Math.min(MAX_DEVICES_SHOWN, carriers.size()));
        Map<String, String> names = shownDevices.isEmpty() ? Map.of() : deviceNames.names(shownDevices);
        List<Map<String, Object>> deviceList = new ArrayList<>();
        for (String id : shownDevices) deviceList.add(device(id, names.get(id)));
        t.put("device_list", deviceList);
        t.put("devices_total", carriers.size());
        t.put("devices_more", carriers.size() - shownDevices.size());
        t.put("devices_more_text", carriers.size() > shownDevices.size() ? "+" + (carriers.size() - shownDevices.size()) + " more" : null);
        List<TemplateFindingRow> findings = templates.templateFindings(templateId, from, today, FINDINGS_FETCH);
        List<Map<String, Object>> findingList = new ArrayList<>();
        Map<String, String> findingNames = new HashMap<>();
        Set<String> findingDevices = new TreeSet<>();
        for (TemplateFindingRow f : findings.subList(0, Math.min(MAX_FINDINGS_SHOWN, findings.size()))) findingDevices.add(f.deviceId());
        if (!findingDevices.isEmpty()) findingNames.putAll(deviceNames.names(findingDevices));
        for (TemplateFindingRow f : findings.subList(0, Math.min(MAX_FINDINGS_SHOWN, findings.size()))) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("finding_id", f.findingId());
            m.putAll(device(f.deviceId(), findingNames.get(f.deviceId())));
            m.put("severity", f.severity());
            m.put("score", round(f.score(), 2));
            m.put("review_state", f.reviewState());
            m.put("window_day", f.windowDay().toString());
            findingList.add(m);
        }
        t.put("findings", findingList);
        t.put("findings_total", findings.size());
        t.put("findings_total_is_lower_bound", findings.size() >= FINDINGS_FETCH);
        t.put("findings_more", findings.size() - findingList.size());
        t.put("findings_more_text", findings.size() > findingList.size() ? "+" + (findings.size() - findingList.size()) + " more" : null);
        putExamples(t, version, source, templateId, from, today);
        body.put("template", t);
        body.put("summary", devices == 0 ? "The template was not carried by any device in the window" : devices + " devices over "
                + cov.indexedDays() + " indexed days");
        return Answer.ok(body);
    }

    /**
     * The example pointers of the template: at most {@link #MAX_EXAMPLES}, newest first, one per device. Pointers only; the
     * line behind one is read by the client through the masked log read path and is never part of this answer. A failed read
     * is {@code NOT_MEASURED} (UNKNOWN), never an empty list that would read as "no example".
     */
    private void putExamples(Map<String, Object> t, String version, String source, String templateId, LocalDate from, LocalDate today) {
        List<Map<String, Object>> examples = new ArrayList<>();
        String state;
        try {
            List<TemplateExamplePointer> found = templates.templateExamplePointers(version, source, templateId, from, today,
                    MAX_EXAMPLES);
            List<TemplateExamplePointer> shown = new ArrayList<>();
            Set<String> seen = new TreeSet<>();
            for (TemplateExamplePointer p : found) {
                if (shown.size() < MAX_EXAMPLES && seen.add(p.deviceId())) shown.add(p);
            }
            Map<String, String> names = shown.isEmpty() ? Map.of()
                    : deviceNames.names(shown.stream().map(TemplateExamplePointer::deviceId).toList());
            for (TemplateExamplePointer p : shown) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("device", names.get(p.deviceId()));
                m.put("source", p.sourceKey());
                m.put("day", p.day().toString());
                m.put("chunk_id", p.pointer().chunkId());
                m.put("offset", p.pointer().offset());
                m.put("length", p.pointer().length());
                examples.add(m);
            }
            state = examples.isEmpty() ? EXAMPLES_NO_STORED_POINTER : EXAMPLES_OK;
        } catch (RuntimeException e) {
            examples.clear();
            state = EXAMPLES_NOT_MEASURED;
        }
        t.put("examples", examples);
        t.put("examples_state", state);
    }

    /** A device by its opaque id and its name; the masking layer replaces the name by a pseudonym for aiview. */
    private static Map<String, Object> device(String id, String name) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("device_id", id);
        m.put("hostname", name);
        return m;
    }

    private static double round(double v, int scale) {
        double f = Math.pow(10, scale);
        return Math.round(v * f) / f;
    }
}

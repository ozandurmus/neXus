package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.DeviceStatRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.ProvisionalTemplate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateDayRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateWindowRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;
import com.securityexpert.nexus.ui2.service.logdetect.LogRareTemplateReadService.DeviceNames;
import com.securityexpert.nexus.ui2.service.logdetect.LogRareTemplateReadService.Situation;
import com.securityexpert.nexus.ui2.service.logdetect.LogRareTemplateReadService.SourceCoverage;

/**
 * The "Fleet log findings" view (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 3.4 rule 2 and section 9): the same NEW
 * template first counted on several devices of one vendor in one short window, shown once instead of once per device (a vendor
 * update service failing everywhere). Read-only; it reads the frozen catalog and the stored counts and never starts the engine.
 *
 * <p><b>Fleet finding</b> = one (source, template) for which at least {@value #DEFAULT_FLEET_FINDING_MIN_DEVICES} distinct devices (the default; a security_admin setting, V340) of
 * one vendor first counted the template, on device-local days inside the last {@value #FLEET_FINDING_WINDOW_DAYS} closed days,
 * all those first days at most {@value #FLEET_FINDING_MAX_SPREAD_DAYS} day apart (the defaults; the device count and the spread in days are security_admin settings, V340 and the migration of 2026-12-09). "First counted" is the engine's own
 * NEW_ON_DEVICE meaning ({@link LayerBEvaluator}): the template is neither in the device's catalog baseline nor counted on the
 * device on an earlier day. The data is per device-local day, so "within 24 hours" is read as the same or the neighbouring day.</p>
 *
 * <p><b>Vendor</b> comes from the source key; a device is counted only when the inventory agrees with it. A device whose vendor
 * cannot be read (not in the inventory, no vendor, or another vendor than the source's) is not counted and is reported in the
 * UNKNOWN line, never dropped silently. A device with fewer than {@value LogSeverity#MIN_BASELINE_DAYS} indexed days in the
 * 28 days before today is still learning (every template is new to it), so it is not counted and is reported as such.</p>
 *
 * <p>Rows carry the template id, its vocabulary form (never a log line), counts, closed words and device pointers by id; device
 * names go through the same masking as the rare view.</p>
 */
public final class LogFleetFindingReadService {
    /**
     * PROVISIONAL threshold (PO decision 2026-12-01, Group B 6 = A): the same new template first seen on at least 3 devices
     * of one vendor within 24 hours; revisited at the 2026-12-09 shadow review. Every number here is labelled PROVISIONAL on screen.
     */
    public static final int DEFAULT_FLEET_FINDING_MIN_DEVICES = Tuning.DEFAULT_FLEET_FINDING_MIN_DEVICES;
    /**
     * The default of the closed device-local days read: the 24 hours of the threshold fall on this day and its neighbour
     * (PROVISIONAL, as above). The window in force is derived, never stored: spread days + 1.
     */
    public static final int FLEET_FINDING_WINDOW_DAYS = Tuning.DEFAULT_FLEET_FINDING_SPREAD_DAYS + 1;
    /** The default: first days at most this many days apart count as "within 24 hours" (PROVISIONAL; an operator setting). */
    public static final int FLEET_FINDING_MAX_SPREAD_DAYS = Tuning.DEFAULT_FLEET_FINDING_SPREAD_DAYS;
    public static final String THRESHOLD_STATE = "PROVISIONAL";
    /** The label of the threshold in force: built from the live number; an operator-set number says so. */
    public static String thresholdLabel(int minDevices, boolean operatorSet) {
        return thresholdLabel(minDevices, FLEET_FINDING_MAX_SPREAD_DAYS, operatorSet);
    }

    /** The same with the live spread: one day prints as today's "24 h", more days print as "N days". */
    public static String thresholdLabel(int minDevices, int spreadDays, boolean operatorSet) {
        return minDevices + " devices, " + (spreadDays == 1 ? "24 h" : spreadDays + " days")
                + ", one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review"
                + (operatorSet ? "; set by an operator" : "");
    }

    public static final String WINDOW_NOTE = windowNote(FLEET_FINDING_MAX_SPREAD_DAYS);

    /** The note under the label: at one day it is today's text; more days say how far apart the first days may be. */
    public static String windowNote(int spreadDays) {
        return spreadDays == 1
                ? "The data is per device-local day, so within 24 hours is read as the same or the neighbouring day."
                : "The data is per device-local day, so within " + spreadDays + " days is read as first days at most "
                        + spreadDays + " days apart.";
    }

    public static final int DEFAULT_LIMIT = 50;
    public static final int MAX_LIMIT = 200;
    public static final int MAX_DEVICES_SHOWN = 50;
    public static final String MODEL_UNKNOWN = "model unknown";

    /** The inventory facts of a device that the view needs: the vendor hint and the observed model; either may be absent. */
    public record DeviceFact(String vendorHint, String model) {
    }

    /** Inventory facts by opaque device id; a device without a row is absent from the map. */
    @FunctionalInterface
    public interface DeviceFacts {
        Map<String, DeviceFact> facts(Collection<String> deviceIds);
    }

    private static final Map<String, String> VENDOR_OF_SOURCE = Map.of(
            LogEvidenceExtractor.SOURCE_MESSAGES, "check_point",
            LogEvidenceExtractor.SOURCE_PAN_SYSTEM, "palo_alto");

    private final LogRareTemplateReadService rare;
    private final LogTemplateRepository templates;
    private final DeviceNames deviceNames;
    private final DeviceFacts deviceFacts;
    private final LogDetectionTuningSource tuning;

    public LogFleetFindingReadService(LogDetectionRepository detection, LogTemplateRepository templates, DeviceNames deviceNames,
            DeviceFacts deviceFacts, Clock clock) {
        this.templates = Objects.requireNonNull(templates, "templates");
        this.deviceNames = Objects.requireNonNull(deviceNames, "deviceNames");
        this.deviceFacts = Objects.requireNonNull(deviceFacts, "deviceFacts");
        this.rare = new LogRareTemplateReadService(detection, templates, deviceNames, clock);
        this.tuning = new LogDetectionTuningSource(detection, clock);
    }

    /** The vendor word of a source key, or empty when the source key names no known vendor. */
    static Optional<String> vendorOfSource(String sourceKey) {
        return Optional.ofNullable(VENDOR_OF_SOURCE.get(sourceKey));
    }

    // ------------------------------------------------------------------ the list

    public Answer findings(String source, Integer limit) {
        int cap = limit == null ? DEFAULT_LIMIT : limit;
        if (cap < 1 || cap > MAX_LIMIT) {
            return Answer.refused(400, "LIMIT_INVALID", "Limit is 1 to " + MAX_LIMIT + ".");
        }
        String src = source == null || source.isBlank() ? null : source;
        if (src != null && !LogEvidenceExtractor.ANALYSED_SOURCES.contains(src)) {
            return Answer.refused(400, "SOURCE_INVALID", "Source is one of the analysed source keys.");
        }
        LocalDate today = rare.today();
        LogDetectionTuningSource.Live live = tuning.current();
        int minDevices = live.tuning().fleetFindingMinDevices();
        int spreadDays = live.tuning().fleetFindingSpreadDays();
        int windowDays = spreadDays + 1;
        LocalDate from = today.minusDays(windowDays);
        Situation sit = rare.situation(src, from, today);
        Map<String, Object> body = rare.envelope(sit, windowDays, from, today);
        body.put("counts", "n = distinct devices of one vendor that first counted the template in the window (not in the device's "
                + "catalog baseline, not counted on the device earlier); N = devices of the source with at least "
                + LogSeverity.MIN_BASELINE_DAYS + " indexed days in the 28 days before today (at least " + LogSeverity.MIN_COHORT
                + " needed); lines = counted lines of the template in the window");
        body.put("thresholdState", THRESHOLD_STATE);
        Map<String, Object> threshold = new LinkedHashMap<>();
        threshold.put("state", THRESHOLD_STATE);
        threshold.put("min_devices", minDevices);
        threshold.put("source", live.fleetSource());
        threshold.put("spread_days", spreadDays);
        threshold.put("window_hours", 24 * spreadDays);
        threshold.put("scope", "one vendor");
        threshold.put("decision", "PO 2026-12-01");
        threshold.put("revisit", "2026-12-09 shadow review");
        threshold.put("label", thresholdLabel(minDevices, spreadDays,
                LogDetectionTuningSource.SOURCE_OPERATOR.equals(live.fleetSource())));
        threshold.put("window_note", windowNote(spreadDays));
        body.put("threshold", threshold);

        List<Map<String, Object>> rows = new ArrayList<>();
        int total = 0;
        Integer unknownDevices = null;
        Integer learningDevices = null;
        if (LogRareTemplateReadService.OK.equals(sit.state())) {
            Found found = find(sit, from, today, minDevices, spreadDays);
            unknownDevices = found.unknownDevices();
            learningDevices = found.learningDevices();
            List<Group> all = found.groups();
            total = all.size();
            all.sort(ORDER);
            List<Group> shown = all.subList(0, Math.min(cap, all.size()));
            rows = rows(sit, shown, from, today);
        }
        body.put("total", total);
        body.put("shown", rows.size());
        body.put("more", total - rows.size());
        body.put("more_text", total > rows.size() ? "+" + (total - rows.size()) + " more" : null);
        // A state that is not OK never evaluated the devices: no count is invented, so every count is null, never 0.
        body.put("unknown_devices", unknownDevices);
        body.put("unknown_text", unknownDevices == null ? null
                : "UNKNOWN: " + unknownDevices + " devices not counted (vendor not confirmed by the inventory)");
        body.put("learning_devices", learningDevices);
        body.put("learning_text", learningDevices == null ? null
                : learningDevices + " devices not counted (fewer than " + LogSeverity.MIN_BASELINE_DAYS
                + " indexed days: every template is new to them)");
        List<String> notes = coverageNotes(sit);
        body.put("coverage_notes", notes);
        body.put("fleet_findings", rows);
        body.put("summary", summary(sit, total, notes, unknownDevices == null ? 0 : unknownDevices));
        return Answer.ok(body);
    }

    // ------------------------------------------------------------------ the rule

    /** The devices of one vendor that first counted one template in a window of at most the spread. */
    private record Group(String sourceKey, String vendor, String templateId, int cohort, Map<String, LocalDate> firstDays) {
        LocalDate first() {
            return firstDays.values().stream().min(Comparator.naturalOrder()).orElseThrow();
        }

        LocalDate last() {
            return firstDays.values().stream().max(Comparator.naturalOrder()).orElseThrow();
        }
    }

    private record Found(List<Group> groups, int unknownDevices, int learningDevices) {
    }

    private static final Comparator<Group> ORDER = Comparator.comparingInt((Group g) -> g.firstDays().size()).reversed()
            .thenComparing(Comparator.comparing(Group::sourceKey)).thenComparing(Group::templateId);

    private Found find(Situation sit, LocalDate from, LocalDate today, int minDevices, int spreadDays) {
        String version = sit.catalog().catalogVersion();
        List<Group> groups = new ArrayList<>();
        Set<String> unknown = new TreeSet<>();
        Set<String> learning = new TreeSet<>();
        for (var cover : sit.judged()) {
            String source = cover.sourceKey();
            Optional<String> vendor = vendorOfSource(source);
            Set<String> carriers = new TreeSet<>();
            for (LocalDate d = from; d.isBefore(today); d = d.plusDays(1)) carriers.addAll(templates.devicesWithCounts(version, source, d));
            if (carriers.isEmpty()) continue;
            Map<String, DeviceFact> facts = deviceFacts.facts(carriers);
            // template -> device -> the device-local day it was first counted on the device, inside the window
            Map<String, Map<String, LocalDate>> firstByTemplate = new TreeMap<>();
            for (String device : carriers) {
                DeviceFact fact = facts.get(device);
                boolean confirmed = vendor.isPresent() && fact != null && vendor.get().equals(fact.vendorHint());
                if (!confirmed) {
                    unknown.add(source + "|" + device);
                    continue;
                }
                if (!cover.cohort().contains(device)) {
                    learning.add(source + "|" + device);
                    continue;
                }
                for (var e : firstCounted(version, device, source, from, today).entrySet()) {
                    firstByTemplate.computeIfAbsent(e.getKey(), k -> new TreeMap<>()).put(device, e.getValue());
                }
            }
            for (var e : firstByTemplate.entrySet()) {
                Map<String, LocalDate> best = bestCluster(e.getValue(), spreadDays);
                if (best.size() >= minDevices) {
                    groups.add(new Group(source, vendor.orElseThrow(), e.getKey(), cover.cohortDevices(), best));
                }
            }
        }
        return new Found(groups, unknown.size(), learning.size());
    }

    /**
     * The templates a device counted in {@code [from, today)} that were new to it, with the day each was first counted: not in
     * the catalog baseline of the device before that day and not counted on the device on an earlier day (the engine's
     * NEW_ON_DEVICE, {@code LogDetectionP2Service}).
     */
    private Map<String, LocalDate> firstCounted(String version, String device, String source, LocalDate from, LocalDate today) {
        Set<String> known = new HashSet<>(templates.templatesBefore(version, device, source, from));
        List<DeviceStatRow> stats = templates.deviceStats(version, device, source);
        Map<LocalDate, Set<String>> byDay = new TreeMap<>();
        for (CountRow c : templates.counts(version, device, source, from, today)) {
            byDay.computeIfAbsent(c.bucketStart().toLocalDate(), k -> new TreeSet<>()).add(c.templateId());
        }
        Map<String, LocalDate> out = new TreeMap<>();
        for (var day : byDay.entrySet()) {
            Set<String> baseline = new HashSet<>();
            for (DeviceStatRow s : stats) if (s.firstSeen().isBefore(day.getKey())) baseline.add(s.templateId());
            for (String id : day.getValue()) {
                if (!known.contains(id) && !baseline.contains(id)) out.put(id, day.getKey());
            }
            known.addAll(day.getValue());
        }
        return out;
    }

    /** The largest set of devices whose first days all lie within the allowed spread (ties: the earliest start). */
    static Map<String, LocalDate> bestCluster(Map<String, LocalDate> firstDays) {
        return bestCluster(firstDays, FLEET_FINDING_MAX_SPREAD_DAYS);
    }

    /** The same with the live spread (the setting, in days). */
    static Map<String, LocalDate> bestCluster(Map<String, LocalDate> firstDays, int maxSpreadDays) {
        Map<String, LocalDate> best = Map.of();
        for (LocalDate start : new TreeSet<>(firstDays.values())) {
            Map<String, LocalDate> cluster = new TreeMap<>();
            for (var e : firstDays.entrySet()) {
                long gap = ChronoUnit.DAYS.between(start, e.getValue());
                if (gap >= 0 && gap <= maxSpreadDays) cluster.put(e.getKey(), e.getValue());
            }
            if (cluster.size() > best.size()) best = cluster;
        }
        return best;
    }

    // ------------------------------------------------------------------ the rows

    private List<Map<String, Object>> rows(Situation sit, List<Group> shown, LocalDate from, LocalDate today) {
        if (shown.isEmpty()) return new ArrayList<>();
        String version = sit.catalog().catalogVersion();
        Map<String, TemplateRow> catalog = new HashMap<>();
        for (TemplateRow t : templates.templates(version)) catalog.put(t.templateId(), t);
        Set<String> ids = new TreeSet<>();
        Set<String> provisionalIds = new TreeSet<>();
        Map<String, Set<String>> idsBySource = new TreeMap<>();
        Set<String> allDevices = new TreeSet<>();
        for (Group g : shown) {
            ids.add(g.templateId());
            if (g.templateId().startsWith("p")) provisionalIds.add(g.templateId());
            idsBySource.computeIfAbsent(g.sourceKey(), k -> new TreeSet<>()).add(g.templateId());
            allDevices.addAll(g.firstDays().keySet());
        }
        Map<String, ProvisionalTemplate> provisional = templates.provisionalTemplates(provisionalIds);
        Map<String, Double> scores = templates.templateMaxScores(ids, from, today);
        Map<String, TemplateWindowRow> windowStats = new HashMap<>();
        Map<String, Map<String, TemplateDayRow>> daily = new HashMap<>();
        for (var e : idsBySource.entrySet()) {
            for (TemplateWindowRow w : templates.templateWindowStats(version, e.getKey(), from, today, Integer.MAX_VALUE)) {
                if (e.getValue().contains(w.templateId())) windowStats.put(e.getKey() + "|" + w.templateId(), w);
            }
            for (TemplateDayRow d : templates.templateDayStats(version, e.getKey(), e.getValue(), from, today)) {
                daily.computeIfAbsent(e.getKey() + "|" + d.templateId(), k -> new TreeMap<>()).put(d.day().toString(), d);
            }
        }
        Map<String, String> names = deviceNames.names(allDevices);
        Map<String, DeviceFact> facts = deviceFacts.facts(allDevices);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Group g : shown) rows.add(row(g, catalog.get(g.templateId()), provisional.get(g.templateId()), scores.get(g.templateId()),
                windowStats.get(g.sourceKey() + "|" + g.templateId()), daily.getOrDefault(g.sourceKey() + "|" + g.templateId(), Map.of()),
                names, facts, from, today));
        return rows;
    }

    private static Map<String, Object> row(Group g, TemplateRow catalog, ProvisionalTemplate provisional, Double score,
            TemplateWindowRow window, Map<String, TemplateDayRow> daily, Map<String, String> names, Map<String, DeviceFact> facts,
            LocalDate from, LocalDate today) {
        String text;
        String provenance;
        String templateClass;
        double weight;
        if (catalog != null) {
            text = catalog.templateText();
            provenance = catalog.provenance();
            templateClass = catalog.templateClass();
            weight = catalog.severityWeight();
        } else if (provisional != null) {
            text = provisional.templateText();
            provenance = LogProvenance.PROVISIONAL.name();
            templateClass = "UNCLASSED";
            weight = window == null ? LogSeverity.DEFAULT_WEIGHT : window.severityWeight();
        } else {
            text = null;
            provenance = "UNKNOWN";
            templateClass = "UNKNOWN";
            weight = window == null ? LogSeverity.DEFAULT_WEIGHT : window.severityWeight();
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("template_id", g.templateId());
        m.put("template_text", text);
        m.put("source_key", g.sourceKey());
        m.put("vendor", g.vendor());
        m.put("provenance", provenance);
        m.put("template_class", templateClass);
        m.put("severity_weight", round(weight, 2));
        m.put("devices", g.firstDays().size());
        m.put("cohort_devices", g.cohort());
        m.put("first_day", g.first().toString());
        m.put("last_day", g.last().toString());
        m.put("lines", window == null ? null : window.lines());
        List<Map<String, Object>> trend = new ArrayList<>();
        for (LocalDate d = from; d.isBefore(today); d = d.plusDays(1)) {
            TemplateDayRow r = daily.get(d.toString());
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("day", d.toString());
            t.put("lines", r == null ? 0L : r.lines());
            t.put("devices", r == null ? 0 : r.devices());
            trend.add(t);
        }
        m.put("trend", trend);
        m.put("max_score", score == null ? null : round(score, 2));
        Map<String, Integer> perModel = new TreeMap<>();
        for (String device : g.firstDays().keySet()) perModel.merge(modelOf(facts.get(device)), 1, Integer::sum);
        List<Map<String, Object>> models = new ArrayList<>();
        for (var e : perModel.entrySet()) {
            Map<String, Object> mm = new LinkedHashMap<>();
            mm.put("model", e.getKey());
            mm.put("devices", e.getValue());
            models.add(mm);
        }
        m.put("models", models);
        List<String> ordered = new ArrayList<>(new TreeSet<>(g.firstDays().keySet()));
        List<String> shownDevices = ordered.subList(0, Math.min(MAX_DEVICES_SHOWN, ordered.size()));
        List<Map<String, Object>> deviceList = new ArrayList<>();
        for (String id : shownDevices) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("device_id", id);
            d.put("hostname", names.get(id));
            d.put("model", modelOf(facts.get(id)));
            d.put("first_day", g.firstDays().get(id).toString());
            deviceList.add(d);
        }
        m.put("device_list", deviceList);
        m.put("devices_total", ordered.size());
        m.put("devices_more", ordered.size() - shownDevices.size());
        m.put("devices_more_text", ordered.size() > shownDevices.size() ? "+" + (ordered.size() - shownDevices.size()) + " more" : null);
        return m;
    }

    private static String modelOf(DeviceFact fact) {
        return fact == null || fact.model() == null || fact.model().isBlank() ? MODEL_UNKNOWN : fact.model();
    }

    // ------------------------------------------------------------------ the envelope words

    /** One sentence for each requested source that could not be judged. */
    private static List<String> coverageNotes(Situation sit) {
        List<String> notes = new ArrayList<>();
        for (SourceCoverage c : sit.sources()) {
            if (!c.judged()) {
                notes.add(c.sourceKey() + " not judged: " + c.cohortDevices() + " devices have at least " + LogSeverity.MIN_BASELINE_DAYS
                        + " indexed days (at least " + LogSeverity.MIN_COHORT + " needed) and " + c.indexedDays()
                        + " days of the window are indexed");
            }
        }
        return notes;
    }

    private static String summary(Situation sit, int total, List<String> notes, int unknownDevices) {
        if (!LogRareTemplateReadService.OK.equals(sit.state())) {
            return "Not evaluated: " + LogRareTemplateReadService.summary(sit, 0);
        }
        boolean complete = notes.isEmpty();
        if (total > 0) return total + " fleet findings (PROVISIONAL threshold)" + (complete ? "" : "; Not evaluated for every source: " + String.join("; ", notes));
        if (!complete) return "Not evaluated: " + String.join("; ", notes);
        return unknownDevices > 0
                ? "No template meets the provisional fleet threshold in the window among the devices counted; UNKNOWN: " + unknownDevices
                        + " devices not counted"
                : "No template meets the provisional fleet threshold in the window";
    }

    private static double round(double v, int scale) {
        double f = Math.pow(10, scale);
        return Math.round(v * f) / f;
    }
}

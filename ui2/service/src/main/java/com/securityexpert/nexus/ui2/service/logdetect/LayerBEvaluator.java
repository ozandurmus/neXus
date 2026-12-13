package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.service.systemlog.LogMasking;

/**
 * Layer-B findings of one device, source and device-local day (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 4.3,
 * 4.4, 7.1 and 7.4). A pure function of its {@link DayInput}: the same input always gives the same findings in the same
 * order (section 6.3). The repository glue lives in {@link LogDetectionP2Service}.
 *
 * <p><b>Kinds</b> (PROVISIONAL thresholds of 4.3): {@code NEW_ON_DEVICE} (the template was never counted on the device
 * since its learning began: not in its catalog baseline nor in an earlier count); {@code FLEET_RARE} (cohort of at
 * least {@value LogSeverity#MIN_COHORT}, the template on at most 5 % of it, and new or rate-changed here);
 * {@code RATE_SPIKE} ({@code z >= 6}, {@code x >= 5 max(m, 1)}, {@code x >= x_min} with x the peak hourly count);
 * {@code SILENCE} (a template present in at least 90 % of the device's usable baseline hours is absent over the whole
 * observed span of the day, at least 6 hours). {@code BOOT_BURST} is not evaluated in this step and is never raised.
 * One finding per (device, template, day): {@code kind} is the first that holds of FLEET_RARE, RATE_SPIKE, SILENCE,
 * NEW_ON_DEVICE; {@code kinds} lists all.</p>
 *
 * <p><b>History</b> (ratified 7-day rule): under 7 days nothing is raised (NOT_EVALUABLE); 7 to 13 days
 * ({@code BASELINE_LEARNING}) only NEW_ON_DEVICE and FLEET_RARE; rate and silence need 14 days, a usable baseline of at
 * least 7 days and a day whose every window was evaluated with no gap (section 7.4: a window with a gap gives no rate or
 * silence finding).</p>
 *
 * <p><b>Severity</b> (7.1): ATTENTION for FLEET_RARE or RATE_SPIKE with S at least 0.3; INFO otherwise (NEW_ON_DEVICE of a
 * fleet-common template, SILENCE of a template not classed as periodic health output, any S below 0.3). A statistical
 * finding is <b>never CRITICAL</b>: there is no rule that returns it, and {@link #floor} caps whatever reaches it.</p>
 *
 * <p><b>Expected windows</b> (design 4.6, the failover run ledger only): a finding whose whole observed span lies inside a
 * failover run Overwatch ran on this device (a member of the run, by device id) is labelled {@code EXPECTED_WINDOW} and
 * capped at INFO with the rule {@value #EXPECTED_WINDOW_RULE}. The same holds for a finding whose whole span lies within
 * {@code expected_window_minutes} (default 30 minutes, PO 2026-11-30; an operator setting) after a software version change
 * ({@value #EXPECTED_WINDOW_UPGRADE_RULE}) or a policy install ({@value #EXPECTED_WINDOW_POLICY_INSTALL_RULE}) on this
 * device; when two kinds cover one finding the failover window wins, then the upgrade, then the policy install. Anything
 * else, and a marker template of S at least 0.8 (a DIMM does not fail because of a failover), is left as it is. The
 * HA-role-change window is not built: no sourced role-change history exists.</p>
 *
 * <p><b>Upgrade novelty</b> (design 6.4, version segments; PO 2026-11-30, B19): while the device's current software
 * version segment is still learning (fewer than {@value LogSeverity#MIN_BASELINE_DAYS} usable days), a template that is new on
 * the device but not rare among the other cohort devices already on the same version ({@link VersionSegment}) is not
 * {@code FLEET_RARE}: it carries the label {@value #UPGRADE_NOVELTY_LABEL}, and when {@code NEW_ON_DEVICE} is then its only kind
 * it is INFO with the rule {@value #UPGRADE_NOVELTY_RULE}. A template rare on that version stays {@code FLEET_RARE}. No segment
 * (an unknown version, a segment that is not learning, a version cohort under {@value LogSeverity#MIN_COHORT}), an expected
 * window that applies, or a marker template of S at least 0.8 leaves the finding exactly as it would be without this rule.</p>
 */
public final class LayerBEvaluator {
    public static final String RULE_ID = "layer-b-statistics";
    public static final String RULE_VERSION = "p2-2";
    public static final String CONFIG_VERSION = "p2-config-1";
    /** The marker id of every layer-B finding of a source ({@code tpl.cp_messages}); the key token is the template id. */
    public static final String MARKER_PREFIX = "tpl.";
    static final double FLEET_RARE_SHARE = 0.05;
    static final double RATE_Z = 6.0;
    static final int RATE_MIN_LOW_WEIGHT = 20;
    static final double SILENCE_PERIODICITY = 0.9;
    static final Duration SILENCE_MIN_SPAN = Duration.ofHours(6);
    static final int LEARNING_DAYS = 14;
    static final double ATTENTION_MIN_WEIGHT = 0.3;
    static final int MAX_POINTERS = 40;
    /** The contract default of the incident gap (design 3.4 item 2): the live value is the operator setting {@code incident_gap_minutes}. */
    static final Duration DEFAULT_INCIDENT_GAP = Duration.ofMinutes(
            com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning.DEFAULT_INCIDENT_GAP_MINUTES);
    /** The severity rule (and the reason shown) of a finding inside a failover run Overwatch ran (design 4.6). */
    public static final String EXPECTED_WINDOW_RULE = "B_EXPECTED_WINDOW_FAILOVER_RUN";
    /** The severity rule of a finding inside the window after a software version change on the device (design 4.6). */
    public static final String EXPECTED_WINDOW_UPGRADE_RULE = "B_EXPECTED_WINDOW_UPGRADE";
    /** The severity rule of a finding inside the window after a policy install on the device (design 4.6). */
    public static final String EXPECTED_WINDOW_POLICY_INSTALL_RULE = "B_EXPECTED_WINDOW_POLICY_INSTALL";
    public static final String EXPECTED_WINDOW_LABEL = "EXPECTED_WINDOW";
    /** The kind-independent label (and severity rule) of a template new after an upgrade but common on that version (design 6.4). */
    public static final String UPGRADE_NOVELTY_LABEL = "UPGRADE_NOVELTY";
    public static final String UPGRADE_NOVELTY_RULE = "B_UPGRADE_NOVELTY";
    /** The design names no margin around a window: none, in one place, so a later decision changes one line. */
    static final Duration EXPECTED_WINDOW_MARGIN = Duration.ZERO;
    /**
     * The contract default of how long after a software version change or a policy install a finding is expected (PO 2026-11-30:
     * 30 minutes, one duration for both events). The live value is the operator setting {@code expected_window_minutes}; the
     * window is {@code [event, event + the setting]}.
     */
    public static final Duration DEFAULT_EXPECTED_WINDOW_AFTER_EVENT = Duration.ofMinutes(
            com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning.DEFAULT_EXPECTED_WINDOW_MINUTES);
    /** A marker template of at least this S is never capped by a window (design 4.6). */
    static final double EXPECTED_WINDOW_UNCAPPED_WEIGHT = 0.8;

    /** A template counted on the day: lines, peak hour, times, the strongest S and marker of its rows, pointers. */
    public record TemplateDay(String templateId, boolean provisional, String text, double weight, String markerId, long lines,
            int peakHour, LocalDateTime first, LocalDateTime last, List<Pointer> pointers) {
        public TemplateDay {
            pointers = List.copyOf(pointers);
        }
    }

    /** A device's baseline of one template: hourly median and MAD, periodicity, presence days, and what silence needs to name it. */
    public record Baseline(String templateId, double median, double mad, double periodicity, int presenceDays, String text,
            double weight, String markerId) {
    }

    /** Prevalence of one template: cohort N and other devices n of it. */
    public record Prevalence(int cohort, int otherDevices) {
    }

    /**
     * One expected window of a device, in the device-local wall-clock basis of the findings, joined by device id, never by
     * name: a failover run Overwatch ran on a member device ({@code end} is the run's end, or the evaluation time while the
     * run has no end), or the {@code expected_window_minutes} setting after a software version change or a policy
     * install ({@code ref} is then an opaque row id of the event, never a file name or a version text).
     */
    public record ExpectedWindow(String deviceId, String runId, LocalDateTime start, LocalDateTime end, Kind kind) {
        /**
         * The kind of window. The declaration order is the precedence when two kinds cover one finding: the failover
         * window wins, then the upgrade, then the policy install (one place, {@link #expectedWindowKind}).
         */
        public enum Kind {
            FAILOVER_RUN(EXPECTED_WINDOW_RULE), UPGRADE(EXPECTED_WINDOW_UPGRADE_RULE),
            POLICY_INSTALL(EXPECTED_WINDOW_POLICY_INSTALL_RULE);

            private final String severityRule;

            Kind(String severityRule) {
                this.severityRule = severityRule;
            }

            /** The severity rule id a finding capped by this kind of window carries. */
            public String severityRule() {
                return severityRule;
            }
        }

        public ExpectedWindow {
            kind = kind == null ? Kind.FAILOVER_RUN : kind;
        }

        /** A failover run window. */
        public ExpectedWindow(String deviceId, String runId, LocalDateTime start, LocalDateTime end) {
            this(deviceId, runId, start, end, Kind.FAILOVER_RUN);
        }

        /** The window of the contract default (30 minutes) after an event; no event time gives no window (null). */
        public static ExpectedWindow afterEvent(String deviceId, String eventRef, LocalDateTime event, Kind kind) {
            return afterEvent(deviceId, eventRef, event, kind, DEFAULT_EXPECTED_WINDOW_AFTER_EVENT);
        }

        /**
         * The window of {@code after} (the live {@code expected_window_minutes} setting) after an event; no event time, no
         * length or a length that is not positive gives no window (null). The window is {@code [event, event + after]}, both ends inclusive.
         */
        public static ExpectedWindow afterEvent(String deviceId, String eventRef, LocalDateTime event, Kind kind, Duration after) {
            if (event == null || deviceId == null || kind == null || kind == Kind.FAILOVER_RUN || after == null || after.isNegative()
                    || after.isZero()) return null;
            return new ExpectedWindow(deviceId, eventRef, event, event.plus(after), kind);
        }
    }

    /**
     * The device's current software version segment on the day (design 6.4): {@code versionKey} is the opaque version text (never
     * parsed or ordered), {@code segmentUsableDays} the indexed days of this device and source since its current stretch was first
     * observed, {@code cohort} the other cohort devices of the same source whose current stretch has the same key and is itself
     * at least {@value LogSeverity#MIN_BASELINE_DAYS} indexed days old, and {@code otherDevices} how many of them carry each
     * template in the rolling window. Absent from {@code otherDevices} means none. Fail closed: {@link #applies} is false unless
     * the segment is still learning and the version cohort is large enough.
     */
    public record VersionSegment(String versionKey, int segmentUsableDays, int cohort, Map<String, Integer> otherDevices) {
        public VersionSegment {
            otherDevices = Map.copyOf(otherDevices);
        }

        /** True when the device's segment is learning and the version cohort has at least {@value LogSeverity#MIN_COHORT} devices. */
        public boolean applies() {
            return versionKey != null && segmentUsableDays < LogSeverity.MIN_BASELINE_DAYS && cohort >= LogSeverity.MIN_COHORT;
        }

        /** The prevalence of a template in the version cohort. */
        Prevalence prevalence(String templateId) {
            return new Prevalence(cohort, otherDevices.getOrDefault(templateId, 0));
        }
    }

    /**
     * Everything one device-day evaluation reads. {@code baselineDays} is 0 when no baseline is usable; a template absent
     * from {@code baselines} then has median 0, MAD 0 and periodicity 0 over those days.
     */
    public record DayInput(String deviceId, String sourceKey, LocalDate day, String catalogVersion, int historyDays,
            List<TemplateDay> templates, Set<String> knownOnDevice, int baselineDays, boolean baselineFromCatalog,
            Map<String, Baseline> baselines, Map<String, Prevalence> prevalence, boolean prevalenceFromCatalog,
            Map<String, LocalDate> deviceFirstSeen, Map<String, LocalDate> fleetFirstSeen, boolean dayFullyEvaluated,
            String coverageState, LocalDateTime spanStart, LocalDateTime spanEnd, boolean markersOff,
            List<ExpectedWindow> expectedWindows, VersionSegment versionSegment) {
        /** No version segment: no upgrade novelty is judged. */
        public DayInput(String deviceId, String sourceKey, LocalDate day, String catalogVersion, int historyDays,
                List<TemplateDay> templates, Set<String> knownOnDevice, int baselineDays, boolean baselineFromCatalog,
                Map<String, Baseline> baselines, Map<String, Prevalence> prevalence, boolean prevalenceFromCatalog,
                Map<String, LocalDate> deviceFirstSeen, Map<String, LocalDate> fleetFirstSeen, boolean dayFullyEvaluated,
                String coverageState, LocalDateTime spanStart, LocalDateTime spanEnd, boolean markersOff,
                List<ExpectedWindow> expectedWindows) {
            this(deviceId, sourceKey, day, catalogVersion, historyDays, templates, knownOnDevice, baselineDays,
                    baselineFromCatalog, baselines, prevalence, prevalenceFromCatalog, deviceFirstSeen, fleetFirstSeen,
                    dayFullyEvaluated, coverageState, spanStart, spanEnd, markersOff, expectedWindows, null);
        }

        /** No expected window: nothing is labelled. */
        public DayInput(String deviceId, String sourceKey, LocalDate day, String catalogVersion, int historyDays,
                List<TemplateDay> templates, Set<String> knownOnDevice, int baselineDays, boolean baselineFromCatalog,
                Map<String, Baseline> baselines, Map<String, Prevalence> prevalence, boolean prevalenceFromCatalog,
                Map<String, LocalDate> deviceFirstSeen, Map<String, LocalDate> fleetFirstSeen, boolean dayFullyEvaluated,
                String coverageState, LocalDateTime spanStart, LocalDateTime spanEnd, boolean markersOff) {
            this(deviceId, sourceKey, day, catalogVersion, historyDays, templates, knownOnDevice, baselineDays,
                    baselineFromCatalog, baselines, prevalence, prevalenceFromCatalog, deviceFirstSeen, fleetFirstSeen,
                    dayFullyEvaluated, coverageState, spanStart, spanEnd, markersOff, List.of());
        }

        public DayInput {
            expectedWindows = List.copyOf(expectedWindows);
            templates = List.copyOf(templates);
            knownOnDevice = Set.copyOf(knownOnDevice);
            baselines = Map.copyOf(baselines);
            prevalence = Map.copyOf(prevalence);
            deviceFirstSeen = Map.copyOf(deviceFirstSeen);
            fleetFirstSeen = Map.copyOf(fleetFirstSeen);
        }
    }

    private LayerBEvaluator() {
    }

    /** The findings of the day with the contract default incident gap, ordered by score (highest first), then template id. */
    public static List<FindingRow> evaluate(DayInput in) {
        return evaluate(in, DEFAULT_INCIDENT_GAP);
    }

    /** The findings of the day, ordered by score (highest first), then template id; {@code incidentGap} is the live {@code incident_gap_minutes} setting. */
    public static List<FindingRow> evaluate(DayInput in, Duration incidentGap) {
        if (in.historyDays() < LogCoverage.NOT_EVALUABLE_BELOW_DAYS) return List.of();
        boolean learning = in.historyDays() < LEARNING_DAYS;
        boolean rateEvaluable = !learning && in.baselineDays() >= LogSeverity.MIN_BASELINE_DAYS && in.dayFullyEvaluated();
        List<FindingRow> out = new ArrayList<>();
        Map<String, TemplateDay> present = new TreeMap<>();
        for (TemplateDay t : in.templates()) present.put(t.templateId(), t);
        for (TemplateDay t : present.values()) {
            double s = weight(t.weight(), t.markerId(), in.markersOff());
            boolean isNew = !in.knownOnDevice().contains(t.templateId());
            Baseline b = in.baselines().get(t.templateId());
            double m = b == null ? 0 : b.median();
            double mad = b == null ? 0 : b.mad();
            double z = LayerBScore.z(t.peakHour(), m, mad);
            double cRate = rateEvaluable ? LayerBScore.rateChange(z) : 0.0;
            int xMin = t.markerId() != null ? LogSeverity.RATE_MIN_MARKER : s < 0.5 ? RATE_MIN_LOW_WEIGHT : LogSeverity.RATE_MIN_OTHER;
            boolean spike = rateEvaluable && z >= RATE_Z && t.peakHour() >= LogSeverity.RATE_MULTIPLE * Math.max(m, 1.0)
                    && t.peakHour() >= xMin;
            Prevalence p = in.prevalence().getOrDefault(t.templateId(), new Prevalence(0, 0));
            boolean rare = fleetRare(p.cohort(), p.otherDevices()) && (isNew || spike);
            boolean upgradeNovelty = isNew && upgradeNoveltyApplies(in, t, s);
            if (upgradeNovelty) rare = false; // new on the device, common on the version it is now on: not fleet-rare
            List<String> kinds = new ArrayList<>();
            if (rare) kinds.add("FLEET_RARE");
            if (spike) kinds.add("RATE_SPIKE");
            if (isNew) kinds.add("NEW_ON_DEVICE");
            if (kinds.isEmpty()) continue; // present and unchanged: no finding (its C would be the 0.1 floor)
            double r = LayerBScore.rarity(p.cohort(), p.otherDevices());
            double c = LayerBScore.change(isNew, cRate, false, false);
            out.add(row(in, t.templateId(), t.markerId(), t.provisional(), t.text(), s, kinds, r, c,
                    rateEvaluable ? z : null, rateEvaluable ? m : null, rateEvaluable ? mad : null, t.lines(), t.peakHour(),
                    t.first(), t.last(), t.pointers(), p, b == null ? 0 : b.presenceDays(), learning, upgradeNovelty));
        }
        if (rateEvaluable && in.spanStart() != null && in.spanEnd() != null
                && !Duration.between(in.spanStart(), in.spanEnd()).minus(SILENCE_MIN_SPAN).isNegative()) {
            for (Baseline b : new TreeMap<>(in.baselines()).values()) {
                if (present.containsKey(b.templateId()) || b.periodicity() < SILENCE_PERIODICITY) continue;
                double s = weight(b.weight(), b.markerId(), in.markersOff());
                Prevalence p = in.prevalence().getOrDefault(b.templateId(), new Prevalence(0, 0));
                double r = LayerBScore.rarity(p.cohort(), p.otherDevices());
                double c = LayerBScore.change(false, 0.0, false, true);
                out.add(row(in, b.templateId(), b.markerId(), b.templateId().startsWith("p"), b.text(), s, List.of("SILENCE"), r, c,
                        LayerBScore.z(0, b.median(), b.mad()), b.median(), b.mad(), 0, 0, in.spanStart(), in.spanEnd(),
                        List.of(), p, b.presenceDays(), learning, false));
            }
        }
        List<FindingRow> grouped = groupIncidents(in.deviceId(), in.day(), out, incidentGap);
        grouped.sort(Comparator.comparingDouble((FindingRow f) -> -f.layerB().score()).thenComparing(f -> f.layerB().templateId()));
        return grouped;
    }

    /**
     * Whether a template that is new on the device is judged against the version cohort (design 6.4): a version segment that
     * applies, the template not rare among the cohort devices already on that version, no expected window over the finding, and
     * not a marker template of S at least {@value #EXPECTED_WINDOW_UNCAPPED_WEIGHT} (never softened by an upgrade).
     */
    private static boolean upgradeNoveltyApplies(DayInput in, TemplateDay t, double s) {
        VersionSegment segment = in.versionSegment();
        if (segment == null || !segment.applies()) return false;
        if (t.markerId() != null && s >= EXPECTED_WINDOW_UNCAPPED_WEIGHT) return false;
        if (expectedWindowKind(in, t.markerId(), s, t.first(), t.last()) != null) return false; // the window wins
        Prevalence onVersion = segment.prevalence(t.templateId());
        return !fleetRare(onVersion.cohort(), onVersion.otherDevices());
    }

    /**
     * The one definition of "rare in the fleet" (design 4.3, FLEET_RARE share): a cohort of at least
     * {@value LogSeverity#MIN_COHORT} devices and at most {@value #FLEET_RARE_SHARE} of it carrying the template apart from the
     * device itself. The fleet rare-events view uses this same function.
     */
    static boolean fleetRare(int cohort, int otherDevices) {
        return cohort >= LogSeverity.MIN_COHORT && (double) otherDevices / cohort <= FLEET_RARE_SHARE;
    }

    /** S of a template; with the marker list switched off (the 4.5 information run) a marker template weighs 0.3. */
    static double weight(double weight, String markerId, boolean markersOff) {
        double s = markersOff && markerId != null ? LogSeverity.DEFAULT_WEIGHT : weight;
        return Math.max(0.05, Math.min(1.0, s));
    }

    /** Severity by rule (design 7.1); never CRITICAL. */
    static String[] severity(List<String> kinds, double s) {
        if (s < ATTENTION_MIN_WEIGHT) return new String[] {LogSeverity.FINDING_INFO, "B_WEIGHT_BELOW_0_3"};
        if (kinds.contains("FLEET_RARE")) return new String[] {LogSeverity.FINDING_ATTENTION, "B_FLEET_RARE_S_AT_LEAST_0_3"};
        if (kinds.contains("RATE_SPIKE")) return new String[] {LogSeverity.FINDING_ATTENTION, "B_RATE_SPIKE_S_AT_LEAST_0_3"};
        if (kinds.contains("SILENCE")) return new String[] {LogSeverity.FINDING_INFO, "B_SILENCE_NOT_HEALTH_CLASSED"};
        return new String[] {LogSeverity.FINDING_INFO, "B_NEW_ON_DEVICE_FLEET_COMMON"};
    }

    /** The severity floor of design 7.1: a statistical finding alone is never CRITICAL. */
    static String[] floor(String[] decided) {
        if (LogSeverity.FINDING_CRITICAL.equals(decided[0])) return new String[] {LogSeverity.FINDING_ATTENTION, "B_STATISTICAL_FLOOR"};
        return decided;
    }

    private static FindingRow row(DayInput in, String templateId, String markerId, boolean provisional, String text, double s, List<String> kinds,
            double r, double c, Double z, Double m, Double mad, long lines, int peak, LocalDateTime start, LocalDateTime end,
            List<Pointer> pointers, Prevalence p, int presenceDays, boolean learning, boolean upgradeNovelty) {
        String[] sev = floor(severity(kinds, s));
        if (upgradeNovelty && kinds.size() == 1 && kinds.get(0).equals("NEW_ON_DEVICE")) {
            sev = new String[] {LogSeverity.FINDING_INFO, UPGRADE_NOVELTY_RULE};
        }
        ExpectedWindow.Kind expected = expectedWindowKind(in, markerId, s, start, end);
        List<String> labels = new ArrayList<>();
        if (learning) labels.add("BASELINE_LEARNING");
        if (upgradeNovelty) labels.add(UPGRADE_NOVELTY_LABEL);
        if (provisional) labels.add("PROVISIONAL_TEMPLATE");
        if (z != null && in.baselineFromCatalog()) labels.add("CATALOG_BASELINE");
        if (in.prevalenceFromCatalog()) labels.add("CATALOG_PREVALENCE");
        if (kinds.contains("RATE_SPIKE") || kinds.contains("SILENCE")) labels.add("HA_ROLE_UNKNOWN"); // pooled baseline (6.4)
        if ("B_STATISTICAL_FLOOR".equals(sev[1])) labels.add("STATISTICAL_FLOOR");
        if (expected != null) { // design 4.6: capped at INFO, the window is the reason shown
            labels.add(EXPECTED_WINDOW_LABEL);
            sev = new String[] {LogSeverity.FINDING_INFO, expected.severityRule()};
        }
        String marker = MARKER_PREFIX + in.sourceKey();
        List<Pointer> bounded = pointers.size() > MAX_POINTERS ? pointers.subList(0, MAX_POINTERS) : pointers;
        LayerB layerB = new LayerB(templateId, text, in.catalogVersion(), LogTemplateNormaliser.VERSION, kinds, r, c,
                LayerBScore.score(s, r, c), z, m, mad, in.deviceFirstSeen().get(templateId), in.fleetFirstSeen().get(templateId));
        return new FindingRow(findingId(in.deviceId(), marker, templateId, in.day()), in.deviceId(), in.sourceKey(), RULE_ID,
                RULE_VERSION, kinds.get(0), marker, templateId, in.day(), start, end, sev[0], sev[1], s,
                LogProvenance.PROVISIONAL.name(), lines, peak, in.historyDays(), in.baselineDays(), presenceDays, p.cohort(),
                p.otherDevices(), false, false, labels, "0000000000000000", in.coverageState(), bounded, LogMasking.RULE_SET,
                HardwareMarkers.LIST_VERSION, CONFIG_VERSION, "OPEN", null, null, null, null, layerB);
    }

    /**
     * The kind of expected window whose span holds the finding's whole observed span {@code start .. end} on this very device
     * (by device id), or null. Fail closed: no window, another device, a span that sticks out on either side, a missing time,
     * or a marker template of S at least {@value #EXPECTED_WINDOW_UNCAPPED_WEIGHT} gives null. When several kinds cover the
     * span the first in the {@link ExpectedWindow.Kind} order wins (failover run, upgrade, policy install), deterministically.
     */
    static ExpectedWindow.Kind expectedWindowKind(DayInput in, String markerId, double s, LocalDateTime start, LocalDateTime end) {
        if (start == null || end == null || end.isBefore(start)) return null;
        if (markerId != null && s >= EXPECTED_WINDOW_UNCAPPED_WEIGHT) return null;
        ExpectedWindow.Kind found = null;
        for (ExpectedWindow w : in.expectedWindows()) {
            if (w.deviceId() == null || !w.deviceId().equals(in.deviceId()) || w.start() == null || w.end() == null) continue;
            if (!start.isBefore(w.start().minus(EXPECTED_WINDOW_MARGIN)) && !end.isAfter(w.end().plus(EXPECTED_WINDOW_MARGIN))
                    && (found == null || w.kind().compareTo(found) < 0)) {
                found = w.kind();
            }
        }
        return found;
    }

    static String findingId(String deviceId, String marker, String templateId, LocalDate day) {
        return LogEvidenceExtractor.sha256Hex(deviceId + "|" + marker + "|" + templateId + "|" + day).substring(0, 32);
    }

    /**
     * Findings of the day whose windows lie within {@code incidentGap} of each other share one incident group (design 3.4 rule 2;
     * the gap is the operator setting {@code incident_gap_minutes}, a window exactly the gap away still joins the group).
     */
    static List<FindingRow> groupIncidents(String deviceId, LocalDate day, List<FindingRow> rows, Duration incidentGap) {
        List<FindingRow> sorted = new ArrayList<>(rows);
        sorted.sort(Comparator.comparing(FindingRow::windowStart).thenComparing(FindingRow::findingId));
        List<FindingRow> out = new ArrayList<>();
        LocalDateTime clusterEnd = null;
        String group = null;
        for (FindingRow f : sorted) {
            if (clusterEnd == null || f.windowStart().isAfter(clusterEnd.plus(incidentGap))) {
                clusterEnd = f.windowEnd();
                group = LogEvidenceExtractor.sha256Hex(deviceId + "|B|" + day + "|" + f.windowStart()).substring(0, 16);
            } else if (f.windowEnd().isAfter(clusterEnd)) {
                clusterEnd = f.windowEnd();
            }
            out.add(f.withIncidentGroup(group));
        }
        return out;
    }
}

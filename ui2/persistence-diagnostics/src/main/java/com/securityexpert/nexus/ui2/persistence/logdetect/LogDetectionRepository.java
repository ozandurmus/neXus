package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The storage port of the log detection engine, phase P1 (V272; LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 8.3).
 * Every method moves counters, device-local times, closed-vocabulary labels and pointers (chunk id, offset, length). No
 * method accepts or returns a log line, masked or not.
 */
public interface LogDetectionRepository {
    /**
     * The tuning numbers (V340): the fleet finding device threshold and the three alert budget targets of design section 7.2;
     * plus the fleet finding first-seen spread in days (the migration of 2026-12-09, PO rule 2026-12-02 "configurable, not
     * constant") and the share of unparsed lines that makes a window UNPARSED_HIGH (V383, basis points) and the two scenario card thresholds of layer C
     * (V384: corrected memory error lines per slot per day, io.error lines per hour) and the incident grouping gap in minutes (the migration of 2026-12-12) and the expected window after a software upgrade or
     * policy install in minutes (V390). Operator settings with the contract defaults; the budget is a tuning target and a release gate, not a
     * runtime filter.
     */
    record Tuning(int fleetFindingMinDevices, int budgetMedianDeviceWeek, int budgetP95DeviceWeek, int budgetFleetDay,
            int fleetFindingSpreadDays, int unparsedShareBp, int cardCeThreshold, int cardIoErrorThreshold,
            int incidentGapMinutes, int expectedWindowMinutes) {
        /** The tuning of before V390: the expected window is its contract default. */
        public Tuning(int fleetFindingMinDevices, int budgetMedianDeviceWeek, int budgetP95DeviceWeek, int budgetFleetDay,
                int fleetFindingSpreadDays, int unparsedShareBp, int cardCeThreshold, int cardIoErrorThreshold,
                int incidentGapMinutes) {
            this(fleetFindingMinDevices, budgetMedianDeviceWeek, budgetP95DeviceWeek, budgetFleetDay, fleetFindingSpreadDays,
                    unparsedShareBp, cardCeThreshold, cardIoErrorThreshold, incidentGapMinutes, DEFAULT_EXPECTED_WINDOW_MINUTES);
        }

        /** The tuning of before V384: the two card thresholds, the incident gap and the expected window are their contract defaults. */
        public Tuning(int fleetFindingMinDevices, int budgetMedianDeviceWeek, int budgetP95DeviceWeek, int budgetFleetDay,
                int fleetFindingSpreadDays, int unparsedShareBp) {
            this(fleetFindingMinDevices, budgetMedianDeviceWeek, budgetP95DeviceWeek, budgetFleetDay, fleetFindingSpreadDays,
                    unparsedShareBp, DEFAULT_CARD_CE_THRESHOLD, DEFAULT_CARD_IO_ERROR_THRESHOLD, DEFAULT_INCIDENT_GAP_MINUTES,
                    DEFAULT_EXPECTED_WINDOW_MINUTES);
        }

        /** The tuning of before the incident gap setting: the gap is its contract default. */
        public Tuning(int fleetFindingMinDevices, int budgetMedianDeviceWeek, int budgetP95DeviceWeek, int budgetFleetDay,
                int fleetFindingSpreadDays, int unparsedShareBp, int cardCeThreshold, int cardIoErrorThreshold) {
            this(fleetFindingMinDevices, budgetMedianDeviceWeek, budgetP95DeviceWeek, budgetFleetDay, fleetFindingSpreadDays,
                    unparsedShareBp, cardCeThreshold, cardIoErrorThreshold, DEFAULT_INCIDENT_GAP_MINUTES,
                    DEFAULT_EXPECTED_WINDOW_MINUTES);
        }

        public static final int DEFAULT_FLEET_FINDING_MIN_DEVICES = 3;
        public static final int DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK = 1;
        public static final int DEFAULT_BUDGET_P95_DEVICE_WEEK = 5;
        public static final int DEFAULT_BUDGET_FLEET_DAY = 20;
        /** First-seen days of one fleet finding at most this many days apart; 1 is today's "within 24 hours" reading. */
        public static final int DEFAULT_FLEET_FINDING_SPREAD_DAYS = 1;
        /** Basis points of a window's lines: more unparsed lines than this share make the window UNPARSED_HIGH (500 = 5 %, PROVISIONAL, design 7.4). */
        public static final int DEFAULT_UNPARSED_SHARE_BP = 500;
        /** card.memory.dimm: corrected memory error lines on one slot-label token in one device-local day (PROVISIONAL, design 5). */
        public static final int DEFAULT_CARD_CE_THRESHOLD = 10;
        /** card.disk: io.error lines in one device-local hour (PROVISIONAL, design 5). */
        public static final int DEFAULT_CARD_IO_ERROR_THRESHOLD = 3;
        /** Findings of one device and one template at most this many minutes apart form one incident (design 3.4 item 2, PROVISIONAL). */
        public static final int DEFAULT_INCIDENT_GAP_MINUTES = 10;
        /** A layer B finding inside this many minutes after a software upgrade or policy install is EXPECTED_WINDOW, capped INFO (design 4.6, PO 2026-11-30). */
        public static final int DEFAULT_EXPECTED_WINDOW_MINUTES = 30;
        public static final int MIN_FLEET_FINDING_MIN_DEVICES = 2;
        public static final int MAX_FLEET_FINDING_MIN_DEVICES = 50;
        /** The data is per device-local day: one day is the finest grain, seven the longest plausible staged rollout. */
        public static final int MIN_FLEET_FINDING_SPREAD_DAYS = 1;
        public static final int MAX_FLEET_FINDING_SPREAD_DAYS = 7;
        /** Engineering range 1 % to 50 % of lines, not a policy limit: the screen warns about the rest. */
        public static final int MIN_UNPARSED_SHARE_BP = 100;
        public static final int MAX_UNPARSED_SHARE_BP = 5000;
        /** Engineering ranges, not policy limits: the screen warns about the rest. */
        public static final int MIN_CARD_CE_THRESHOLD = 2;
        public static final int MAX_CARD_CE_THRESHOLD = 1000;
        public static final int MIN_CARD_IO_ERROR_THRESHOLD = 1;
        public static final int MAX_CARD_IO_ERROR_THRESHOLD = 100;
        public static final int MIN_INCIDENT_GAP_MINUTES = 1;
        public static final int MAX_INCIDENT_GAP_MINUTES = 240;
        public static final int MIN_EXPECTED_WINDOW_MINUTES = 1;
        public static final int MAX_EXPECTED_WINDOW_MINUTES = 240;
        public static final int MIN_BUDGET_MEDIAN_DEVICE_WEEK = 1;
        public static final int MAX_BUDGET_MEDIAN_DEVICE_WEEK = 20;
        public static final int MIN_BUDGET_P95_DEVICE_WEEK = 1;
        public static final int MAX_BUDGET_P95_DEVICE_WEEK = 50;
        public static final int MIN_BUDGET_FLEET_DAY = 1;
        public static final int MAX_BUDGET_FLEET_DAY = 500;
        public static final Tuning DEFAULTS = new Tuning(DEFAULT_FLEET_FINDING_MIN_DEVICES, DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK,
                DEFAULT_BUDGET_P95_DEVICE_WEEK, DEFAULT_BUDGET_FLEET_DAY, DEFAULT_FLEET_FINDING_SPREAD_DAYS, DEFAULT_UNPARSED_SHARE_BP,
                DEFAULT_CARD_CE_THRESHOLD, DEFAULT_CARD_IO_ERROR_THRESHOLD, DEFAULT_INCIDENT_GAP_MINUTES, DEFAULT_EXPECTED_WINDOW_MINUTES);

        /** The incident grouping gap as a duration. */
        public java.time.Duration incidentGap() {
            return java.time.Duration.ofMinutes(incidentGapMinutes);
        }

        /** Whether the incident gap differs from its contract default (an operator changed it). */
        public boolean incidentGapIsOperatorSet() {
            return incidentGapMinutes != DEFAULT_INCIDENT_GAP_MINUTES;
        }

        /** The expected window after a software upgrade or policy install as a duration. */
        public java.time.Duration expectedWindow() {
            return java.time.Duration.ofMinutes(expectedWindowMinutes);
        }

        /** Whether the expected window differs from its contract default (an operator changed it). */
        public boolean expectedWindowIsOperatorSet() {
            return expectedWindowMinutes != DEFAULT_EXPECTED_WINDOW_MINUTES;
        }

        /** The unparsed share limit as a fraction of lines (500 basis points = 0.05). */
        public double unparsedShareLimit() {
            return unparsedShareBp / 10000.0;
        }

        /** Whether the unparsed share limit differs from its contract default (an operator changed it). */
        public boolean unparsedShareIsOperatorSet() {
            return unparsedShareBp != DEFAULT_UNPARSED_SHARE_BP;
        }

        /** Whether either scenario card threshold differs from its contract default (an operator changed it). */
        public boolean cardThresholdIsOperatorSet() {
            return cardCeThreshold != DEFAULT_CARD_CE_THRESHOLD || cardIoErrorThreshold != DEFAULT_CARD_IO_ERROR_THRESHOLD;
        }

        /** Whether the fleet finding threshold differs from its contract default (an operator changed it). */
        public boolean fleetThresholdIsOperatorSet() {
            return fleetFindingMinDevices != DEFAULT_FLEET_FINDING_MIN_DEVICES;
        }

        /** Whether the fleet finding first-seen spread differs from its contract default (an operator changed it). */
        public boolean fleetSpreadIsOperatorSet() {
            return fleetFindingSpreadDays != DEFAULT_FLEET_FINDING_SPREAD_DAYS;
        }

        /** Whether the fleet finding rule (device threshold or spread) differs from its contract default. */
        public boolean fleetRuleIsOperatorSet() {
            return fleetThresholdIsOperatorSet() || fleetSpreadIsOperatorSet();
        }

        /** Whether any of the three budget targets differs from its contract default (an operator changed it). */
        public boolean budgetIsOperatorSet() {
            return budgetMedianDeviceWeek != DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK || budgetP95DeviceWeek != DEFAULT_BUDGET_P95_DEVICE_WEEK
                    || budgetFleetDay != DEFAULT_BUDGET_FLEET_DAY;
        }
    }

    /**
     * The retention ages of the log detection engine (design section 8.5, PROVISIONAL): event counts older than
     * {@code eventCountDays} are rolled up to one row per day; findings, roll-ups, coverage and actions older than
     * {@code keepDays} are removed (an OPEN finding is kept). Operator settings; the defaults are the contract values.
     */
    record Retention(int eventCountDays, int keepDays) {
        public static final int DEFAULT_EVENT_COUNT_DAYS = 30;
        public static final int DEFAULT_KEEP_DAYS = 180;
        /** The baseline reads 28 days, so a rolled day must still be readable from the daily table: not below 14. */
        public static final int MIN_EVENT_COUNT_DAYS = 14;
        public static final int MAX_EVENT_COUNT_DAYS = 90;
        public static final int MIN_KEEP_DAYS = 90;
        public static final int MAX_KEEP_DAYS = 730;
        public static final Retention DEFAULTS = new Retention(DEFAULT_EVENT_COUNT_DAYS, DEFAULT_KEEP_DAYS);

        /** Whether either age differs from its contract default (an operator changed it). */
        public boolean isOperatorSet() {
            return eventCountDays != DEFAULT_EVENT_COUNT_DAYS || keepDays != DEFAULT_KEEP_DAYS;
        }
    }

    /**
     * The P1 switch, the end of the shadow period and the P2 switch (V273, layer B); both switches are off by default.
     * P2 runs only while both are on.
     */
    record Settings(boolean enabled, Instant shadowUntil, Instant updatedAt, String updatedBy, boolean p2Enabled,
            boolean notifyCritical, Tuning tuning, Retention retention) {
        public Settings {
            tuning = tuning == null ? Tuning.DEFAULTS : tuning;
            retention = retention == null ? Retention.DEFAULTS : retention;
        }

        /** The switches and the tuning numbers; the retention ages (V356) are the contract defaults. */
        public Settings(boolean enabled, Instant shadowUntil, Instant updatedAt, String updatedBy, boolean p2Enabled,
                boolean notifyCritical, Tuning tuning) {
            this(enabled, shadowUntil, updatedAt, updatedBy, p2Enabled, notifyCritical, tuning, Retention.DEFAULTS);
        }

        /** P1, P2 and the notification switch; the tuning numbers (V340) are the contract defaults. */
        public Settings(boolean enabled, Instant shadowUntil, Instant updatedAt, String updatedBy, boolean p2Enabled,
                boolean notifyCritical) {
            this(enabled, shadowUntil, updatedAt, updatedBy, p2Enabled, notifyCritical, Tuning.DEFAULTS);
        }

        /** P1 and P2 switches; the CRITICAL notification switch (V337) is off. */
        public Settings(boolean enabled, Instant shadowUntil, Instant updatedAt, String updatedBy, boolean p2Enabled) {
            this(enabled, shadowUntil, updatedAt, updatedBy, p2Enabled, false, Tuning.DEFAULTS);
        }

        /** P1 only (P2 and the notification switch off). */
        public Settings(boolean enabled, Instant shadowUntil, Instant updatedAt, String updatedBy) {
            this(enabled, shadowUntil, updatedAt, updatedBy, false, false, Tuning.DEFAULTS);
        }

        public boolean shadow(Instant now) {
            return shadowUntil != null && shadowUntil.isAfter(now);
        }

        /** Whether the P2 job may run: the P2 switch and the P1 switch are both on. */
        public boolean p2Runs() {
            return enabled && p2Enabled;
        }
    }

    /** One pointer into a stored chunk; resolved to text only through the masked read path. */
    record Pointer(String chunkId, long offset, int length) {
    }

    /** One stored chunk the indexer has not processed under the current masking rule set and marker list. */
    record PendingChunk(String chunkId, String deviceId, String sourceKey, String jobId, LocalDate logDay) {
    }

    /** What the indexer did with one chunk. */
    record IndexState(String chunkId, String maskingRuleSet, String markerListVersion, String deviceId, String sourceKey,
            String jobId, LocalDate logDay, String status, long lines, long matched, long unparsed) {
    }

    /** One evidence row. {@code eventId} is a deterministic id, so a re-index of a chunk writes the same rows. */
    record EventRow(String eventId, String chunkId, String deviceId, String sourceKey, String markerId, String keyToken,
            LocalDateTime bucketStart, double severityWeight, int lineCount, LocalDateTime firstLineTime,
            LocalDateTime lastLineTime, List<Pointer> pointers) {
        public EventRow {
            pointers = List.copyOf(pointers);
        }
    }

    /** The evidence of one (device, source, marker, key) over one device-local day. */
    record DayEvidence(String sourceKey, String markerId, String keyToken, double severityWeight, long lineCount,
            int peakBucketCount, LocalDateTime firstLineTime, LocalDateTime lastLineTime, List<Pointer> pointers) {
        public DayEvidence {
            pointers = List.copyOf(pointers);
        }
    }

    /** A device's own history for one marker: usable days before the day, days with the marker, and the per-day counts. */
    record Baseline(int usableDays, int presenceDays, List<Long> dayCounts) {
        public Baseline {
            dayCounts = List.copyOf(dayCounts);
        }
    }

    /** The collection facts of one (device, source, job) that decide its coverage state. */
    record RunFacts(String outcome, List<String> gapKinds, int chunks) {
        public RunFacts {
            gapKinds = List.copyOf(gapKinds);
        }
    }

    /** One coverage row. */
    record CoverageRow(String deviceId, String sourceKey, String jobId, LocalDate windowDay, String state, String reason,
            int historyDays) {
    }

    /**
     * The layer-B part of a finding (V273, phase P2; design sections 4.3, 4.4 and 7.2): the template, the catalog and
     * normaliser versions, the kinds that hold, the score with its factors and the device's baseline. Null on a layer-A
     * finding. {@code z}, {@code baselineMedian} and {@code baselineMad} are null when no baseline was usable.
     */
    record LayerB(String templateId, String templateText, String catalogVersion, String normaliserVersion,
            List<String> kinds, double rarity, double change, double score, Double z, Double baselineMedian,
            Double baselineMad, LocalDate deviceFirstSeen, LocalDate fleetFirstSeen) {
        public LayerB {
            kinds = List.copyOf(kinds);
        }
    }

    /** One finding row (design section 7.2): layer A (phase P1, {@code layerB} null) or layer B (phase P2). */
    record FindingRow(String findingId, String deviceId, String sourceKey, String ruleId, String ruleVersion, String kind,
            String markerId, String keyToken, LocalDate windowDay, LocalDateTime windowStart, LocalDateTime windowEnd,
            String severity, String severityRule, double severityWeight, String provenance, long eventCount,
            int peakBucketCount, int historyDays, int baselineDays, int presenceDays, int cohortDevices,
            int prevalenceDevices, boolean chronic, boolean fleetBackground, List<String> labels, String incidentGroup,
            String coverageState, List<Pointer> pointers, String maskingRuleSet, String markerListVersion,
            String configVersion, String reviewState, String reviewBy, Instant reviewAt, Instant firstRaisedAt,
            Instant updatedAt, LayerB layerB) {
        public FindingRow {
            labels = List.copyOf(labels);
            pointers = List.copyOf(pointers);
        }

        /** A layer-A (phase P1) finding. */
        public FindingRow(String findingId, String deviceId, String sourceKey, String ruleId, String ruleVersion, String kind,
                String markerId, String keyToken, LocalDate windowDay, LocalDateTime windowStart, LocalDateTime windowEnd,
                String severity, String severityRule, double severityWeight, String provenance, long eventCount,
                int peakBucketCount, int historyDays, int baselineDays, int presenceDays, int cohortDevices,
                int prevalenceDevices, boolean chronic, boolean fleetBackground, List<String> labels, String incidentGroup,
                String coverageState, List<Pointer> pointers, String maskingRuleSet, String markerListVersion,
                String configVersion, String reviewState, String reviewBy, Instant reviewAt, Instant firstRaisedAt,
                Instant updatedAt) {
            this(findingId, deviceId, sourceKey, ruleId, ruleVersion, kind, markerId, keyToken, windowDay, windowStart,
                    windowEnd, severity, severityRule, severityWeight, provenance, eventCount, peakBucketCount, historyDays,
                    baselineDays, presenceDays, cohortDevices, prevalenceDevices, chronic, fleetBackground, labels,
                    incidentGroup, coverageState, pointers, maskingRuleSet, markerListVersion, configVersion, reviewState,
                    reviewBy, reviewAt, firstRaisedAt, updatedAt, null);
        }

        /** {@code P1} (layer A) or {@code P2} (layer B). */
        public String phase() {
            return layerB == null ? "P1" : "P2";
        }

        /** The same finding with another incident group. */
        public FindingRow withIncidentGroup(String group) {
            return new FindingRow(findingId, deviceId, sourceKey, ruleId, ruleVersion, kind, markerId, keyToken, windowDay,
                    windowStart, windowEnd, severity, severityRule, severityWeight, provenance, eventCount, peakBucketCount,
                    historyDays, baselineDays, presenceDays, cohortDevices, prevalenceDevices, chronic, fleetBackground,
                    labels, group, coverageState, pointers, maskingRuleSet, markerListVersion, configVersion, reviewState,
                    reviewBy, reviewAt, firstRaisedAt, updatedAt, layerB);
        }

        /** The evidence of this finding with the review columns of {@code old} (the engine never rewrites a review). */
        public FindingRow withReviewOf(FindingRow old) {
            return new FindingRow(findingId, deviceId, sourceKey, ruleId, ruleVersion, kind, markerId, keyToken, windowDay,
                    windowStart, windowEnd, severity, severityRule, severityWeight, provenance, eventCount, peakBucketCount,
                    historyDays, baselineDays, presenceDays, cohortDevices, prevalenceDevices, chronic, fleetBackground,
                    labels, incidentGroup, coverageState, pointers, maskingRuleSet, markerListVersion, configVersion,
                    old.reviewState(), old.reviewBy(), old.reviewAt(), old.firstRaisedAt(), old.updatedAt(), layerB);
        }
    }

    /**
     * Filters of a findings list; null means no filter. {@code offset} pages through a list whose order is total
     * (severity, day, weight, window end, finding id); a page holds at most 1000 rows.
     */
    record FindingQuery(String deviceId, String severity, String reviewState, LocalDate sinceDay, int limit, int offset) {
        public FindingQuery {
            offset = Math.max(0, offset);
        }

        /** The first page. */
        public FindingQuery(String deviceId, String severity, String reviewState, LocalDate sinceDay, int limit) {
            this(deviceId, severity, reviewState, sinceDay, limit, 0);
        }
    }

    Settings settings();

    /** Audited write of the P1 switch (security_admin); the P2 switch and the notification switch keep their value. */
    default Settings writeSettings(String actorFingerprint, boolean enabled, Instant shadowUntil) {
        return writeSettings(actorFingerprint, enabled, shadowUntil, settings().p2Enabled());
    }

    /** Audited write of both switches (security_admin), one row, one audit path (V272 trigger); the notification switch keeps its value. */
    default Settings writeSettings(String actorFingerprint, boolean enabled, Instant shadowUntil, boolean p2Enabled) {
        return writeSettings(actorFingerprint, enabled, shadowUntil, p2Enabled, settings().notifyCritical());
    }

    /** Audited write of the four tuning numbers only (security_admin), one row, one statement; the switches keep their value. */
    Settings writeTuning(String actorFingerprint, Tuning tuning);

    /** Audited write of the two retention ages only (security_admin), one row, one statement; everything else keeps its value. */
    Settings writeRetention(String actorFingerprint, Retention retention);

    /** Audited write of all three switches (security_admin), one row, one statement, one audit path (V272 trigger). */
    Settings writeSettings(String actorFingerprint, boolean enabled, Instant shadowUntil, boolean p2Enabled, boolean notifyCritical);

    /**
     * Layer A findings (any severity, any review state) of the given markers on device-days from {@code sinceDay}, newest day
     * first then finding id; the input of the scenario cards, for the CRITICAL notifier. A page holds at most 1000 rows.
     */
    List<FindingRow> findingsOfMarkers(Collection<String> markerIds, LocalDate sinceDay, int limit, int offset);

    /** Chunks not yet processed under these versions, newest log day first (then collection order); pruned chunks are not offered. */
    List<PendingChunk> pendingChunks(String maskingRuleSet, String markerListVersion, int limit);

    /** In one transaction: removes the chunk's earlier evidence rows, writes {@code events} and the index state. */
    void replaceChunkIndex(IndexState state, List<EventRow> events);

    /** Records a refused or failed chunk (no evidence rows), replacing an earlier state of the same versions. */
    void recordIndexState(IndexState state);

    /** The device-local days of this device's evidence for a job's chunks. */
    List<LocalDate> daysOfJob(String deviceId, String jobId);

    /** Distinct devices that have evidence rows on the device-local day, in id order. */
    List<String> devicesWithEvidence(LocalDate day);

    List<DayEvidence> dayEvidence(String deviceId, LocalDate day);

    /**
     * Distinct usable days (every closed chunk of the day indexed, no gap record that day) in {@code [day - 28, day)},
     * or empty while an earlier closed chunk in that window is still unprocessed.
     */
    Baseline baseline(String deviceId, String sourceKey, String markerId, LocalDate day);

    /** Distinct days with at least one indexed chunk, all time. */
    int historyDays(String deviceId, String sourceKey);

    /**
     * Distinct complete indexed days on or before {@code day} once {@code [day - 28, day)} has no unprocessed closed chunk;
     * while an earlier closed chunk in {@code [day - 28, day)} is still unprocessed, at most {@code day} itself (0 or 1), so
     * a newer day evaluated before its history arrives stays {@code NOT_EVALUABLE} ({@code HISTORY_UNDER_7_DAYS}) and an
     * older day never counts newer days as its history.
     */
    default int historyDays(String deviceId, String sourceKey, LocalDate day) {
        return historyDays(deviceId, sourceKey);
    }

    /**
     * Evaluated coverage rows ({@code NOT_EVALUABLE}, {@code BASELINE_LEARNING}, {@code EVALUATED}) of {@code (deviceId, sourceKey)}
     * after {@code afterDay} whose {@code [window_day - 28, window_day)} history has no unprocessed closed chunks left.
     */
    default List<CoverageRow> readyCoverageAfter(String deviceId, String sourceKey, LocalDate afterDay) {
        return List.of();
    }

    /**
     * Distinct device-local days on or after {@code fromDay} on which {@code (deviceId, sourceKey)} has evidence rows and
     * {@code [day - 28, day)} has no unprocessed closed chunks left.
     */
    default List<LocalDate> readyEvidenceDaysAfter(String deviceId, String sourceKey, LocalDate fromDay) {
        return List.of();
    }

    /**
     * What one device holds for one source on one device-local day, read for another member's finding (design section 9, the
     * peer line): the total {@code lineCount} of the marker or template summed over every key (the key token is
     * device-specific), the number of count rows behind it, whether any chunk of the source was indexed that day, and the
     * state word of every coverage window of the day. Counters and state words only; the reader decides what they mean.
     */
    record PeerDay(long lines, int countRows, boolean indexed, List<String> coverageStates) {
        public PeerDay {
            coverageStates = List.copyOf(coverageStates);
        }

        /** Nothing recorded: not indexed, no coverage row. */
        public static final PeerDay NOTHING = new PeerDay(0, 0, false, List.of());
    }

    /** The peer device's lines of one marker on its device-local day, summed over keys (layer A), with its coverage. */
    default PeerDay peerDayCount(String peerDeviceId, String sourceKey, String markerId, LocalDate logDay) {
        return PeerDay.NOTHING;
    }

    /** The peer device's lines of one template of one catalog version on its device-local day (layer B), with its coverage. */
    default PeerDay peerTemplateDayCount(String peerDeviceId, String sourceKey, String templateId, String catalogVersion,
            LocalDate logDay) {
        return PeerDay.NOTHING;
    }

    /** Devices with an evaluable coverage row for the source on the day. */
    int cohortSize(String sourceKey, LocalDate day);

    /** Devices with evidence of the marker on the day. */
    int prevalence(String sourceKey, String markerId, LocalDate day);

    RunFacts runFacts(String deviceId, String sourceKey, String jobId);

    /** Unparsed and total lines of a job's indexed chunks of one source. */
    long[] lineCounts(String deviceId, String sourceKey, String jobId);

    /** Index status of the job's chunks of one source ({@code status -> chunks}). */
    Map<String, Integer> indexStatuses(String deviceId, String sourceKey, String jobId);

    void upsertCoverage(CoverageRow row);

    /**
     * Marks as {@code EVALUATION_FAILED} the coverage rows of the collection jobs whose evidence lies on the device-local
     * {@code day} ({@code deviceId} null: of every device with evidence that day), so a day whose findings could not be
     * evaluated is UNKNOWN to the reader and never "no findings". Returns how many rows were marked; a job that has no
     * coverage row yet is already UNKNOWN and is not given one.
     */
    int markEvaluationFailed(String deviceId, LocalDate day);

    /** Coverage rows in the {@code EVALUATION_FAILED} state, oldest attempt first: the windows the next pass evaluates again. */
    List<CoverageRow> failedEvaluations(int limit);

    /**
     * What is still stored behind a finding's evidence (design section 8.5): {@code rawRows} evidence rows of its marker (layer A)
     * or template (layer B), key and device-local day, {@code rolledRows} daily roll-up rows of the same (layer A; 0 for layer B),
     * the number of pointers the finding holds and how many distinct chunks of them are still stored (not pruned). Counters only.
     */
    record EvidenceFacts(long rawRows, long rolledRows, int pointers, int liveChunks) {
    }

    /**
     * The evidence facts of each finding, by finding id. A finding missing from the answer is UNKNOWN to the reader; a store that
     * cannot be read throws, and the reader says UNKNOWN for every finding, never "expired". The default answers nothing.
     */
    default Map<String, EvidenceFacts> evidenceFacts(List<FindingRow> findings) {
        return Map.of();
    }

    /** The finding as a reader sees it: the review state is SUPPRESSED while an active suppression holds it. */
    Optional<FindingRow> finding(String findingId);

    /** The finding with its STORED review state, never the derived SUPPRESSED: what the evaluators decide a reopen on. */
    Optional<FindingRow> findingStored(String findingId);

    /**
     * Inserts a finding, or updates the evidence part of an existing one. The review columns ({@code review_state},
     * {@code review_by}, {@code review_at}) of an existing row are never written here: an acknowledgement made between the
     * engine's read and this write must survive it. A new row takes the review state of {@code row} (OPEN). The only
     * engine path that changes an existing review is {@link #reopenFinding}.
     */
    void upsertFinding(FindingRow row);

    /**
     * Audited: stores the evidence of {@code row} over an acknowledged finding, sets its review back to OPEN (review_by and
     * review_at cleared) and records a {@code REOPEN} row of {@code log_finding_action} for it, in one transaction. {@code actorFingerprint} is the system actor of the engine.
     */
    void reopenFinding(String actorFingerprint, FindingRow row, String note);

    List<FindingRow> findings(FindingQuery query);

    /**
     * The number of stored findings per severity that {@link #findings(FindingQuery)} selects for the same filters (device,
     * severity, effective review state, since day), ignoring {@code limit} and {@code offset}: one grouped read, no row is read.
     * Only severities with at least one finding are keys. Counts only; no identity, no text.
     */
    Map<String, Integer> findingSeverityCounts(FindingQuery query);

    List<CoverageRow> coverage(String deviceId, LocalDate sinceDay);

    /**
     * The time span of the evidence of each collection window of {@code deviceId} whose coverage row is on or after
     * {@code sinceDay}: per (source, job), the earliest {@code first_line_time} and the latest {@code last_line_time} of the
     * stored chunks of that device, source and job (device-local, {@code line_time_basis = DEVICE_LOCAL}). One grouped read
     * for the whole answer. Pruned chunks are included on purpose: pruning removes the stored bytes, the row stays as the
     * ledger with its line times, and the span says where the window's evidence lay, not whether the bytes are still held.
     * A window with no chunk, or no chunk with a line time, is absent from the answer (its span is UNKNOWN). The processing
     * times ({@code collected_at}, {@code evaluated_at}) are never a span.
     */
    List<WindowSpan> windowSpans(String deviceId, LocalDate sinceDay);

    /** One window's span: both times are non-null, the first never after the last. */
    record WindowSpan(String sourceKey, String jobId, LocalDateTime firstLineTime, LocalDateTime lastLineTime) {
    }

    /** The most boot anchors one read returns; the newest are kept when a device has more. */
    int BOOT_ANCHOR_LIMIT = 200;

    /**
     * The device-local times of the device's {@code kern.boot} evidence ({@code marker_id = 'kern.boot'}, one per second bucket) on or after the
     * device-local day {@code sinceDay}: distinct, ascending, at most {@link #BOOT_ANCHOR_LIMIT} (the newest are kept when
     * more exist). Times only: no line, no pointer, no key. A boot that left no stored evidence is not in the answer.
     */
    List<LocalDateTime> bootAnchors(String deviceId, LocalDate sinceDay);

    /** Findings of ATTENTION or CRITICAL severity per device and day since {@code sinceDay}, for the budget view. */
    List<BudgetRow> attentionCounts(LocalDate sinceDay);

    record BudgetRow(String deviceId, LocalDate day, String severity, int findings) {
    }

    /**
     * The same findings as {@link #attentionCounts} (ATTENTION or CRITICAL, not suppressed, since {@code sinceDay}), broken
     * down for the alert budget card (design section 6.2 item 2): {@code totals} counts each finding once per (device, day,
     * vendor, layer, severity); {@code kinds} counts it once per kind it carries (a layer B finding with two kinds appears
     * under both, a layer A finding under its one kind), so the kind counts can sum to more than the totals. The vendor is
     * {@code devices.vendor_hint}; a device with no devices row (or a blank hint) reads {@code UNKNOWN}, never a guessed vendor.
     */
    Breakdown attentionBreakdown(LocalDate sinceDay);

    /** The stored {@code devices.vendor_hint} of each device id named; a device without a row, or with a blank hint, is absent. */
    Map<String, String> deviceVendors(Collection<String> deviceIds);

    record Breakdown(List<BreakdownTotal> totals, List<BreakdownKind> kinds) {
        public Breakdown {
            totals = List.copyOf(totals);
            kinds = List.copyOf(kinds);
        }
    }

    record BreakdownTotal(String deviceId, LocalDate day, String vendor, String layer, String severity, int findings) {
    }

    record BreakdownKind(String deviceId, LocalDate day, String vendor, String layer, String kind, String severity, int findings) {
    }

    /** Audited acknowledgement: records the action and sets the finding's review state in one transaction. */
    Optional<FindingRow> acknowledge(String actorFingerprint, String findingId, String note);

    /**
     * The newest {@code ACKNOWLEDGE} row of {@code log_finding_action} of each finding named, in one read: who (the stored
     * actor fingerprint), when and the optional note ({@code null} when none was written). A finding with no such row is
     * absent from the answer; every id must be a 32-character lowercase hex finding id.
     */
    Map<String, AcknowledgementRow> latestAcknowledgements(Collection<String> findingIds);

    record AcknowledgementRow(String findingId, String actor, Instant at, String note) {
    }

    /** Distinct device ids of the evidence on a day, for the fleet counters of the budget view. */
    int devicesWithCoverage(LocalDate day);

    /**
     * One failover run of the Overwatch ledger ({@code failover_run}, {@code run_kind = 'FAILOVER'}) that a device took part
     * in as a target member: the run id, its start and its end ({@code end} null while the run has no {@code finished_at}).
     * Absolute instants; the device is named by its device id, never by a display name.
     */
    record FailoverWindow(String deviceId, String runId, Instant start, Instant end) {
    }

    /**
     * The failover runs Overwatch ran ({@code run_kind = 'FAILOVER'}, started) whose target members include one of
     * {@code deviceIds} and whose span overlaps {@code [from, to)} (design 4.6, expected windows). Read-only: nothing is
     * written to the ledger. A run without member ids, a readiness run and a run that never started give no window.
     * Ordered by device id, start, run id.
     */
    List<FailoverWindow> failoverWindows(Collection<String> deviceIds, Instant from, Instant to);

    /** {@link EventWindow#kind} of a software upgrade with an exact time; the service maps install log events to it. */
    String EVENT_UPGRADE = "UPGRADE";
    /** {@link EventWindow#kind} of a Check Point software install read from the device's install log. */
    String EVENT_INSTALL = "INSTALL";
    /** {@link EventWindow#kind} of the latest policy install recorded for a device. */
    String EVENT_POLICY_INSTALL = "POLICY_INSTALL";

    /**
     * One event after which findings are expected (design 4.6): the device id, the kind ({@link #EVENT_UPGRADE},
     * {@link #EVENT_INSTALL}, {@link #EVENT_POLICY_INSTALL}), an opaque row id of the event (never a file name or a version
     * text) and the absolute instant of the event.
     */
    record EventWindow(String deviceId, String kind, String eventRef, Instant event) {
    }

    /**
     * A {@link #EVENT_INSTALL} event on the device's own wall clock: {@code eventLocal} carries no zone and is never converted
     * (the same basis as the finding windows).
     */
    record LocalEventWindow(String deviceId, String eventRef, java.time.LocalDateTime eventLocal) {
    }

    /**
     * The events with an absolute instant that fall in {@code [from, to)}, of {@code deviceIds} only, read-only, by device id:
     * {@link #EVENT_POLICY_INSTALL} from {@code device_policy_install.installed_at}. That table keeps one row per device, the
     * latest install only. Software version history rows are not events: they only bound an upgrade between two observations, so
     * they never open a window. An older install it no longer holds is not guessed. A null event time gives no event. The caller
     * widens {@code from} by the window length so a window that starts before {@code from} still counts. Ordered by device
     * id, event, kind, reference; an empty device list gives an empty list.
     */
    List<EventWindow> eventWindows(Collection<String> deviceIds, Instant from, Instant to);

    /**
     * The Check Point install events ({@code device_install_event}) of {@code deviceIds} whose device-local install time lies in
     * {@code [from, to)}, in the device's own wall-clock basis (no zone, not converted). Ordered by device id, time, reference.
     */
    List<LocalEventWindow> installEventWindows(Collection<String> deviceIds, java.time.LocalDateTime from, java.time.LocalDateTime to);

    /**
     * The current software stretch of one device (design 6.4, version segments): {@code versionKey} is the opaque string
     * {@code software_version + "|" + hotfix_level} (a null hotfix is the empty string; never parsed, compared as a number or
     * case-folded) and {@code firstSeenAt} is only when that version was first OBSERVED on the device, never the upgrade time. {@code previousSoftwareVersion} is the recorded earlier version when it is non-null and differs
     * from the current one, else null (no recorded version change).
     */
    record SoftwareStretch(String deviceId, String versionKey, Instant firstSeenAt, String previousSoftwareVersion) {
        /** A stretch with no recorded earlier version: a first observation, never an upgrade. */
        public SoftwareStretch(String deviceId, String versionKey, Instant firstSeenAt) {
            this(deviceId, versionKey, firstSeenAt, null);
        }

        /** True only when the history records an earlier version that differs from this stretch's own version. */
        public boolean versionChanged() {
            return previousSoftwareVersion != null;
        }
    }

    /**
     * The current stretch (the row with the latest {@code first_seen_at}) of each of {@code deviceIds} from
     * {@code device_software_version_history}, read-only. A device without a row has no entry (UNKNOWN). Ordered by device id;
     * an empty device list gives an empty list.
     */
    List<SoftwareStretch> currentSoftwareStretches(Collection<String> deviceIds);

    /** Lines, matched lines and lines without a device-local time of the INDEXED chunks of one source (counters only). */
    record SourceLines(String sourceKey, long lines, long matched, long unparsed) {
    }

    /**
     * How far the indexer is under one masking rule set and marker list version (design 7.4, G980-D15): aggregates only,
     * no device id, no line. {@code storedChunks} are the stored, not pruned chunks of a closed collection window;
     * {@code pendingChunks} is the {@link #pendingChunks} definition counted without a limit; {@code statusChunks} counts the
     * index rows of these versions per status (an older version's row is not counted); {@code sources} cover INDEXED chunks
     * only; {@code newestIndexedAt} is the newest INDEXED row (null when none). Findings are all stored findings:
     * {@code findingsBySeverity} per severity word and {@code findingDevices} distinct devices.
     */
    record IndexProgress(long storedChunks, long pendingChunks, Map<String, Long> statusChunks, List<SourceLines> sources,
            Instant newestIndexedAt, Map<String, Long> findingsBySeverity, long findingDevices) {
        public IndexProgress {
            statusChunks = Map.copyOf(statusChunks);
            sources = List.copyOf(sources);
            findingsBySeverity = Map.copyOf(findingsBySeverity);
        }
    }

    /** The indexer's progress under these versions; one read, counts only. */
    IndexProgress indexProgress(String maskingRuleSet, String markerListVersion);

    /** The one closed reason word of a run detail that is surfaced (the Check Point and Palo Alto executors write it as {@code detail.reason}). */
    String REASON_LOW_SPACE = "ARTEFACT_VOLUME_LOW_SPACE";

    /** The run outcomes that are not a failure to collect: every other outcome counts as "not collected". */
    java.util.Set<String> COLLECTION_OK_OUTCOMES = java.util.Set.of("COLLECTED", "NO_NEW_DATA");

    /**
     * One group of stored collection runs: a source key, an outcome and the reason ({@link #REASON_LOW_SPACE} or null: any other
     * detail value is not surfaced), with the run count, the distinct devices and the newest {@code created_at}. Counts and closed
     * words only: no device id, no detail text.
     */
    record CollectionOutcomeRow(String sourceKey, String outcome, String reason, long runs, long devices, Instant newestAt) {
    }

    /**
     * What the low-space runs of one source recorded (V392; DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 5.1): the smallest
     * {@code free_percent} any of them saw and the {@code guard_percent} of the newest one that recorded it. Each is null (UNKNOWN,
     * never 0) when no low-space run of the source carries the key: older runs, or a volume that could not be measured.
     */
    record LowSpaceSeen(String sourceKey, Integer lowestFreePercent, Integer newestGuardPercent) {
    }

    /**
     * The collection runs recorded since an instant (design 7.4 and 9; DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 9):
     * {@code rows} per (source, outcome, reason); {@code runs} and {@code devices} (distinct) over all of them;
     * {@code outcomeDevices} the distinct devices per outcome across sources; {@code notCollectedDevices} the distinct devices
     * with at least one run whose outcome is not in {@link #COLLECTION_OK_OUTCOMES}. A device in two sources is one device.
     * {@code lowSpaceSeen} is one entry per source that has a low-space run in the window.
     */
    record CollectionRuns(List<CollectionOutcomeRow> rows, long runs, long devices, Map<String, Long> outcomeDevices,
            long notCollectedDevices, List<LowSpaceSeen> lowSpaceSeen) {
        public CollectionRuns {
            rows = List.copyOf(rows);
            outcomeDevices = Map.copyOf(outcomeDevices);
            lowSpaceSeen = List.copyOf(lowSpaceSeen);
        }

        public CollectionRuns(List<CollectionOutcomeRow> rows, long runs, long devices, Map<String, Long> outcomeDevices,
                long notCollectedDevices) {
            this(rows, runs, devices, outcomeDevices, notCollectedDevices, List.of());
        }
    }

    /** The stored collection runs with {@code created_at >= since} (the instant itself is in); one read, counts only. */
    CollectionRuns collectionRuns(Instant since);
}

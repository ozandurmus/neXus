package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;

/** A synthetic in-memory {@link LogDetectionRepository}: the same contract, no database. Counters and labels only. */
class InMemoryLogDetectionRepository implements LogDetectionRepository {
    Settings settings = new Settings(true, null, null, null);
    final List<PendingChunk> pending = new ArrayList<>();
    final List<EventRow> events = new ArrayList<>();
    final Map<String, IndexState> states = new LinkedHashMap<>();
    final Map<String, CoverageRow> coverage = new LinkedHashMap<>();
    /** The stored chunks' line times (device-local, either may be null); {@link #windowSpans} groups them like the SQL. */
    final List<ChunkLineTimes> chunkLineTimes = new ArrayList<>();
    int windowSpanReads;

    record ChunkLineTimes(String deviceId, String sourceKey, String jobId, LocalDateTime first, LocalDateTime last) {
    }
    final Map<String, FindingRow> findings = new LinkedHashMap<>();
    final Map<String, RunFacts> runs = new HashMap<>();
    /** Configurable device history for chronic tests: key {@code source|marker}. */
    final Map<String, Baseline> baselines = new HashMap<>();
    int cohort;
    int prevalence;
    /** When true, cohort and prevalence are computed from the stored coverage and evidence like the SQL does. */
    boolean computeFleet;
    Integer historyOverride;
    /** The failover windows the fake ledger holds (FAILOVER runs that started, one row per member device). */
    final List<FailoverWindow> failoverWindows = new ArrayList<>();
    /** The upgrade and policy-install events the fake holds (absolute instants), and the install events (device-local times). */
    final List<EventWindow> eventWindows = new ArrayList<>();
    final List<LocalEventWindow> installEventWindows = new ArrayList<>();
    /** Current software stretches by device id (the newest row of the version history). */
    final Map<String, SoftwareStretch> softwareStretches = new TreeMap<>();
    /** When set, the event reads fail with it (a failing source gives no window, never a guessed one). */
    RuntimeException eventReadFailure;
    /** When set, a finding that an active suppression holds reads as SUPPRESSED, like the SQL of the Jooq repository. */
    InMemoryLogSuppressionRepository suppressions;
    /** The ACKNOWLEDGE rows of log_finding_action by finding id, oldest first (the newest is the one a reader sees). */
    final Map<String, List<AcknowledgementRow>> acknowledgements = new HashMap<>();
    /** The time the next acknowledgement is stamped with; null: now. */
    Instant acknowledgeAt;
    /** How many times {@link #latestAcknowledgements} was called: a list read must make one call, not one per finding. */
    int acknowledgementReads;

    /** The finding as a reader sees it: SUPPRESSED while an active suppression holds it, else its stored state. */
    private FindingRow view(FindingRow f) {
        if (suppressions == null || f == null || !suppressions.holds(f)) return f;
        return f.withReviewOf(withReview(f, "SUPPRESSED", null, null));
    }

    @Override
    public Settings settings() {
        if (failNextSettingsReads > 0) {
            failNextSettingsReads--;
            throw new IllegalStateException("settings read failed");
        }
        return settings;
    }

    @Override
    public Settings writeSettings(String actor, boolean enabled, Instant shadowUntil) {
        settings = new Settings(enabled, shadowUntil, Instant.now(), actor, settings.p2Enabled(), settings.notifyCritical(), settings.tuning(), settings.retention());
        return settings;
    }

    @Override
    public Settings writeSettings(String actor, boolean enabled, Instant shadowUntil, boolean p2Enabled) {
        settings = new Settings(enabled, shadowUntil, Instant.now(), actor, p2Enabled, settings.notifyCritical(), settings.tuning(), settings.retention());
        return settings;
    }

    @Override
    public Settings writeSettings(String actor, boolean enabled, Instant shadowUntil, boolean p2Enabled, boolean notifyCritical) {
        settings = new Settings(enabled, shadowUntil, Instant.now(), actor, p2Enabled, notifyCritical, settings.tuning(), settings.retention());
        return settings;
    }

    /** Makes the next N settings reads fail (the tuning fallback test). */
    int failNextSettingsReads;

    /** How many audited tuning writes the service made (one per changed write, none for an unchanged value). */
    int tuningWrites;

    @Override
    public Settings writeTuning(String actor, Tuning tuning) {
        tuningWrites++;
        settings = new Settings(settings.enabled(), settings.shadowUntil(), Instant.now(), actor, settings.p2Enabled(),
                settings.notifyCritical(), tuning, settings.retention());
        return settings;
    }

    @Override
    public Settings writeRetention(String actor, Retention retention) {
        settings = new Settings(settings.enabled(), settings.shadowUntil(), Instant.now(), actor, settings.p2Enabled(),
                settings.notifyCritical(), settings.tuning(), retention);
        return settings;
    }

    @Override
    public List<FindingRow> findingsOfMarkers(Collection<String> markerIds, LocalDate sinceDay, int limit, int offset) {
        return findings.values().stream().map(this::view).filter(f -> f.layerB() == null && markerIds.contains(f.markerId()))
                .filter(f -> !f.windowDay().isBefore(sinceDay))
                .sorted(Comparator.comparing(FindingRow::windowDay, Comparator.reverseOrder()).thenComparing(FindingRow::findingId))
                .skip(offset).limit(Math.min(limit, 1000)).toList();
    }

    @Override
    public List<PendingChunk> pendingChunks(String rules, String markers, int limit) {
        return pending.stream().filter(c -> !states.containsKey(c.chunkId()))
                .sorted(Comparator.comparing(PendingChunk::logDay).reversed())
                .limit(limit).toList();
    }

    @Override
    public void replaceChunkIndex(IndexState state, List<EventRow> rows) {
        events.removeIf(e -> e.chunkId().equals(state.chunkId()));
        events.addAll(rows);
        states.put(state.chunkId(), state);
    }

    @Override
    public void recordIndexState(IndexState state) {
        events.removeIf(e -> e.chunkId().equals(state.chunkId()));
        states.put(state.chunkId(), state);
    }

    @Override
    public List<LocalDate> daysOfJob(String deviceId, String jobId) {
        List<LocalDate> days = new ArrayList<>();
        for (EventRow e : events) {
            IndexState s = states.get(e.chunkId());
            if (s != null && s.deviceId().equals(deviceId) && s.jobId().equals(jobId) && !days.contains(e.bucketStart().toLocalDate())) {
                days.add(e.bucketStart().toLocalDate());
            }
        }
        days.sort(Comparator.naturalOrder());
        return days;
    }

    @Override
    public List<String> devicesWithEvidence(LocalDate day) {
        return events.stream().filter(e -> e.bucketStart().toLocalDate().equals(day)).map(EventRow::deviceId).distinct()
                .sorted().toList();
    }

    @Override
    public List<DayEvidence> dayEvidence(String deviceId, LocalDate day) {
        Map<String, List<EventRow>> grouped = new TreeMap<>();
        for (EventRow e : events) {
            if (e.deviceId().equals(deviceId) && e.bucketStart().toLocalDate().equals(day)) {
                grouped.computeIfAbsent(e.sourceKey() + "|" + e.markerId() + "|" + e.keyToken(), k -> new ArrayList<>()).add(e);
            }
        }
        List<DayEvidence> out = new ArrayList<>();
        for (List<EventRow> rows : grouped.values()) {
            EventRow head = rows.get(0);
            long total = 0;
            int peak = 0;
            double w = 0;
            LocalDateTime first = null;
            LocalDateTime last = null;
            List<Pointer> pointers = new ArrayList<>();
            for (EventRow r : rows) {
                total += r.lineCount();
                peak = Math.max(peak, r.lineCount());
                w = Math.max(w, r.severityWeight());
                if (first == null || r.firstLineTime().isBefore(first)) first = r.firstLineTime();
                if (last == null || r.lastLineTime().isAfter(last)) last = r.lastLineTime();
                for (Pointer p : r.pointers()) if (pointers.size() < 40) pointers.add(p);
            }
            out.add(new DayEvidence(head.sourceKey(), head.markerId(), head.keyToken(), w, total, peak, first, last, pointers));
        }
        return out;
    }

    private boolean hasUnprocessedHistory(String deviceId, String sourceKey, LocalDate day) {
        LocalDate from = day.minusDays(28);
        return pending.stream().anyMatch(c -> c.deviceId().equals(deviceId) && c.sourceKey().equals(sourceKey)
                && !c.logDay().isBefore(from) && c.logDay().isBefore(day) && !states.containsKey(c.chunkId()));
    }

    private boolean isDayComplete(String deviceId, String sourceKey, LocalDate d) {
        return pending.stream().filter(c -> c.deviceId().equals(deviceId) && c.sourceKey().equals(sourceKey) && c.logDay().equals(d))
                .allMatch(c -> states.containsKey(c.chunkId()) && "INDEXED".equals(states.get(c.chunkId()).status()));
    }

    private boolean hasGapOnDay(String deviceId, String sourceKey, LocalDate d) {
        for (PendingChunk c : pending) {
            if (!c.deviceId().equals(deviceId) || !c.sourceKey().equals(sourceKey) || !c.logDay().equals(d)) continue;
            RunFacts r = runs.get(deviceId + "|" + sourceKey + "|" + c.jobId());
            if (r != null && (!r.gapKinds().isEmpty() || "GAP".equals(r.outcome()) || "BACKLOG".equals(r.outcome()))) return true;
        }
        return false;
    }

    @Override
    public Baseline baseline(String deviceId, String sourceKey, String markerId, LocalDate day) {
        Baseline configured = baselines.get(sourceKey + "|" + markerId);
        if (configured != null) return configured;
        if (hasUnprocessedHistory(deviceId, sourceKey, day)) return new Baseline(0, 0, List.of());
        LocalDate from = day.minusDays(28);
        List<LocalDate> usable = states.values().stream()
                .filter(s -> s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey)
                        && "INDEXED".equals(s.status()) && !s.logDay().isBefore(from) && s.logDay().isBefore(day)
                        && isDayComplete(deviceId, sourceKey, s.logDay()) && !hasGapOnDay(deviceId, sourceKey, s.logDay()))
                .map(IndexState::logDay).distinct().sorted().toList();
        if (usable.isEmpty()) return new Baseline(0, 0, List.of());
        Map<LocalDate, Long> counts = new LinkedHashMap<>();
        for (EventRow e : events) {
            LocalDate d = e.bucketStart().toLocalDate();
            if (e.deviceId().equals(deviceId) && e.sourceKey().equals(sourceKey) && e.markerId().equals(markerId)
                    && !d.isBefore(from) && d.isBefore(day)) {
                counts.merge(d, (long) e.lineCount(), Long::sum);
            }
        }
        List<Long> perDay = new ArrayList<>();
        int present = 0;
        for (LocalDate d : usable) {
            long n = counts.getOrDefault(d, 0L);
            perDay.add(n);
            if (n > 0) present++;
        }
        return new Baseline(usable.size(), present, perDay);
    }

    @Override
    public int historyDays(String deviceId, String sourceKey) {
        if (historyOverride != null) return historyOverride;
        return (int) states.values().stream().filter(s -> s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey)
                && s.status().equals("INDEXED")).map(IndexState::logDay).distinct().count();
    }

    @Override
    public int historyDays(String deviceId, String sourceKey, LocalDate day) {
        if (historyOverride != null) return historyOverride;
        if (hasUnprocessedHistory(deviceId, sourceKey, day)) {
            return (int) states.values().stream().filter(s -> s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey)
                    && "INDEXED".equals(s.status()) && s.logDay().equals(day) && isDayComplete(deviceId, sourceKey, day))
                    .map(IndexState::logDay).distinct().count();
        }
        return (int) states.values().stream().filter(s -> s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey)
                && "INDEXED".equals(s.status()) && !s.logDay().isAfter(day) && isDayComplete(deviceId, sourceKey, s.logDay()))
                .map(IndexState::logDay).distinct().count();
    }

    @Override
    public List<CoverageRow> readyCoverageAfter(String deviceId, String sourceKey, LocalDate afterDay) {
        return coverage.values().stream().filter(c -> c.deviceId().equals(deviceId) && c.sourceKey().equals(sourceKey)
                && c.windowDay().isAfter(afterDay) && LogCoverage.evaluated(c.state())
                && !hasUnprocessedHistory(deviceId, sourceKey, c.windowDay()))
                .sorted(Comparator.comparing(CoverageRow::windowDay).thenComparing(CoverageRow::jobId)).toList();
    }

    @Override
    public List<LocalDate> readyEvidenceDaysAfter(String deviceId, String sourceKey, LocalDate fromDay) {
        return events.stream().filter(e -> e.deviceId().equals(deviceId) && e.sourceKey().equals(sourceKey)
                && !e.bucketStart().toLocalDate().isBefore(fromDay)
                && !hasUnprocessedHistory(deviceId, sourceKey, e.bucketStart().toLocalDate()))
                .map(e -> e.bucketStart().toLocalDate()).distinct().sorted().toList();
    }

    @Override
    public int cohortSize(String sourceKey, LocalDate day) {
        if (computeFleet) {
            return (int) coverage.values().stream().filter(c -> c.sourceKey().equals(sourceKey) && c.windowDay().equals(day)
                    && (c.state().equals("EVALUATED") || c.state().equals("BASELINE_LEARNING"))).map(CoverageRow::deviceId).distinct().count();
        }
        return cohort;
    }

    @Override
    public int prevalence(String sourceKey, String markerId, LocalDate day) {
        if (computeFleet) {
            return (int) events.stream().filter(e -> e.sourceKey().equals(sourceKey) && e.markerId().equals(markerId)
                    && e.bucketStart().toLocalDate().equals(day)).map(EventRow::deviceId).distinct().count();
        }
        return prevalence;
    }

    @Override
    public List<WindowSpan> windowSpans(String deviceId, LocalDate sinceDay) {
        windowSpanReads++;
        Map<String, List<ChunkLineTimes>> groups = new TreeMap<>();
        for (ChunkLineTimes c : chunkLineTimes) {
            boolean windowRecorded = coverage.values().stream().anyMatch(v -> v.deviceId().equals(c.deviceId())
                    && v.sourceKey().equals(c.sourceKey()) && v.jobId().equals(c.jobId()) && !v.windowDay().isBefore(sinceDay));
            if (c.deviceId().equals(deviceId) && windowRecorded) groups.computeIfAbsent(c.sourceKey() + "|" + c.jobId(), k -> new ArrayList<>()).add(c);
        }
        List<WindowSpan> out = new ArrayList<>();
        for (List<ChunkLineTimes> g : groups.values()) {
            LocalDateTime first = g.stream().map(ChunkLineTimes::first).filter(java.util.Objects::nonNull).min(Comparator.naturalOrder()).orElse(null);
            LocalDateTime last = g.stream().map(ChunkLineTimes::last).filter(java.util.Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
            if (first != null && last != null && !last.isBefore(first)) out.add(new WindowSpan(g.get(0).sourceKey(), g.get(0).jobId(), first, last));
        }
        return out;
    }

    @Override
    public RunFacts runFacts(String deviceId, String sourceKey, String jobId) {
        RunFacts configured = runs.get(deviceId + "|" + sourceKey + "|" + jobId);
        int chunks = (int) pending.stream().filter(c -> c.deviceId().equals(deviceId) && c.sourceKey().equals(sourceKey)
                && c.jobId().equals(jobId)).count();
        return configured == null ? new RunFacts("COLLECTED", List.of(), chunks) : new RunFacts(configured.outcome(), configured.gapKinds(), chunks);
    }

    @Override
    public long[] lineCounts(String deviceId, String sourceKey, String jobId) {
        long lines = 0;
        long unparsed = 0;
        for (IndexState s : states.values()) {
            if (s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey) && s.jobId().equals(jobId) && s.status().equals("INDEXED")) {
                lines += s.lines();
                unparsed += s.unparsed();
            }
        }
        return new long[] {lines, unparsed};
    }

    @Override
    public Map<String, Integer> indexStatuses(String deviceId, String sourceKey, String jobId) {
        Map<String, Integer> out = new TreeMap<>();
        for (IndexState s : states.values()) {
            if (s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey) && s.jobId().equals(jobId)) out.merge(s.status(), 1, Integer::sum);
        }
        return out;
    }

    @Override
    public void upsertCoverage(CoverageRow row) {
        coverage.put(row.deviceId() + "|" + row.sourceKey() + "|" + row.jobId(), row);
    }

    @Override
    public int markEvaluationFailed(String deviceId, LocalDate day) {
        int marked = 0;
        for (var entry : coverage.entrySet()) {
            CoverageRow c = entry.getValue();
            boolean feedsDay = events.stream().anyMatch(e -> e.deviceId().equals(c.deviceId())
                    && (deviceId == null || e.deviceId().equals(deviceId)) && e.bucketStart().toLocalDate().equals(day)
                    && states.containsKey(e.chunkId()) && states.get(e.chunkId()).jobId().equals(c.jobId()));
            if (!feedsDay) continue;
            entry.setValue(new CoverageRow(c.deviceId(), c.sourceKey(), c.jobId(), c.windowDay(), LogCoverage.EVALUATION_FAILED,
                    LogCoverage.EVALUATION_FAILED, c.historyDays()));
            marked++;
        }
        return marked;
    }

    @Override
    public List<CoverageRow> failedEvaluations(int limit) {
        return coverage.values().stream().filter(c -> c.state().equals(LogCoverage.EVALUATION_FAILED)).limit(limit).toList();
    }

    @Override
    public Optional<FindingRow> findingStored(String findingId) {
        return Optional.ofNullable(findings.get(findingId));
    }

    @Override
    public Optional<FindingRow> finding(String findingId) {
        return Optional.ofNullable(view(findings.get(findingId)));
    }

    /** Like the SQL: an existing row keeps its review columns; only a new row takes the review state of {@code row}. */
    @Override
    public void upsertFinding(FindingRow row) {
        FindingRow old = findings.get(row.findingId());
        findings.put(row.findingId(), old == null ? row : withReview(row, old.reviewState(), old.reviewBy(), old.reviewAt()));
    }

    static FindingRow withReview(FindingRow f, String state, String by, Instant at) {
        return new FindingRow(f.findingId(), f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(),
                f.keyToken(), f.windowDay(), f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), f.severityWeight(),
                f.provenance(), f.eventCount(), f.peakBucketCount(), f.historyDays(), f.baselineDays(), f.presenceDays(),
                f.cohortDevices(), f.prevalenceDevices(), f.chronic(), f.fleetBackground(), f.labels(), f.incidentGroup(),
                f.coverageState(), f.pointers(), f.maskingRuleSet(), f.markerListVersion(), f.configVersion(), state, by, at,
                f.firstRaisedAt(), f.updatedAt());
    }

    /** The reopen calls: {@code actor|findingId|note}. */
    final List<String> reopens = new ArrayList<>();

    @Override
    public void reopenFinding(String actor, FindingRow row, String note) {
        reopens.add(actor + "|" + row.findingId() + "|" + note);
        findings.put(row.findingId(), withReview(row, "OPEN", null, null));
    }

    @Override
    public List<FindingRow> findings(FindingQuery q) {
        return findings.values().stream().map(this::view).filter(f -> q.deviceId() == null || f.deviceId().equals(q.deviceId()))
                .filter(f -> q.severity() == null || f.severity().equals(q.severity()))
                .filter(f -> q.reviewState() == null || f.reviewState().equals(q.reviewState()))
                .filter(f -> q.sinceDay() == null || !f.windowDay().isBefore(q.sinceDay()))
                .sorted(Comparator.comparingInt((FindingRow f) -> -LogSeverity.rank(f.severity())).thenComparing(FindingRow::windowStart)
                        .thenComparing(FindingRow::findingId))
                .skip(q.offset()).limit(Math.min(q.limit(), 1000)).toList();
    }

    /** Test hook: when set, the grouped severity count throws; {@code findingCountCalls} counts the reads. */
    RuntimeException findingCountFailure;
    int findingCountCalls;

    @Override
    public Map<String, Integer> findingSeverityCounts(FindingQuery q) {
        findingCountCalls++;
        if (findingCountFailure != null) throw findingCountFailure;
        Map<String, Integer> counts = new LinkedHashMap<>();
        findings.values().stream().map(this::view).filter(f -> q.deviceId() == null || f.deviceId().equals(q.deviceId()))
                .filter(f -> q.severity() == null || f.severity().equals(q.severity()))
                .filter(f -> q.reviewState() == null || f.reviewState().equals(q.reviewState()))
                .filter(f -> q.sinceDay() == null || !f.windowDay().isBefore(q.sinceDay()))
                .forEach(f -> counts.merge(f.severity(), 1, Integer::sum));
        return counts;
    }

    @Override
    public List<CoverageRow> coverage(String deviceId, LocalDate sinceDay) {
        return coverage.values().stream().filter(c -> deviceId == null || c.deviceId().equals(deviceId))
                .filter(c -> !c.windowDay().isBefore(sinceDay)).toList();
    }

    @Override
    public List<LocalDateTime> bootAnchors(String deviceId, LocalDate sinceDay) {
        List<LocalDateTime> newestFirst = events.stream().filter(e -> e.deviceId().equals(deviceId) && e.markerId().equals("kern.boot")
                && !e.bucketStart().toLocalDate().isBefore(sinceDay)).map(EventRow::bucketStart).distinct()
                .sorted(Comparator.reverseOrder()).limit(BOOT_ANCHOR_LIMIT).collect(java.util.stream.Collectors.toCollection(ArrayList::new));
        java.util.Collections.reverse(newestFirst);
        return newestFirst;
    }

    @Override
    public List<EventWindow> eventWindows(Collection<String> deviceIds, Instant from, Instant to) {
        if (eventReadFailure != null) throw eventReadFailure;
        return eventWindows.stream().filter(w -> deviceIds.contains(w.deviceId()) && w.event() != null && !w.event().isBefore(from)
                && w.event().isBefore(to))
                .sorted(Comparator.comparing(EventWindow::deviceId).thenComparing(EventWindow::event)
                        .thenComparing(EventWindow::kind).thenComparing(EventWindow::eventRef)).toList();
    }

    @Override
    public List<LocalEventWindow> installEventWindows(Collection<String> deviceIds, LocalDateTime from, LocalDateTime to) {
        if (eventReadFailure != null) throw eventReadFailure;
        return installEventWindows.stream().filter(w -> deviceIds.contains(w.deviceId()) && w.eventLocal() != null
                && !w.eventLocal().isBefore(from) && w.eventLocal().isBefore(to))
                .sorted(Comparator.comparing(LocalEventWindow::deviceId).thenComparing(LocalEventWindow::eventLocal)
                        .thenComparing(LocalEventWindow::eventRef)).toList();
    }

    @Override
    public List<SoftwareStretch> currentSoftwareStretches(Collection<String> deviceIds) {
        if (eventReadFailure != null) throw eventReadFailure;
        return softwareStretches.values().stream().filter(s -> deviceIds.contains(s.deviceId()))
                .sorted(Comparator.comparing(SoftwareStretch::deviceId)).toList();
    }

    @Override
    public List<FailoverWindow> failoverWindows(Collection<String> deviceIds, Instant from, Instant to) {
        return failoverWindows.stream().filter(w -> deviceIds.contains(w.deviceId()) && w.start() != null && w.start().isBefore(to)
                && (w.end() == null || w.end().isAfter(from)))
                .sorted(Comparator.comparing(FailoverWindow::deviceId).thenComparing(FailoverWindow::start)
                        .thenComparing(FailoverWindow::runId)).toList();
    }

    @Override
    public List<BudgetRow> attentionCounts(LocalDate sinceDay) {
        Map<String, Integer> counts = new TreeMap<>();
        for (FindingRow f : findings.values()) {
            if (f.windowDay().isBefore(sinceDay) || LogSeverity.rank(f.severity()) < 2) continue;
            if (suppressions != null && suppressions.holds(f)) continue;
            counts.merge(f.deviceId() + "|" + f.windowDay() + "|" + f.severity(), 1, Integer::sum);
        }
        List<BudgetRow> out = new ArrayList<>();
        counts.forEach((k, v) -> {
            String[] p = k.split("\\|");
            out.add(new BudgetRow(p[0], LocalDate.parse(p[1]), p[2], v));
        });
        return out;
    }

    /** The vendor_hint the fake devices table holds per device id; a device that is not here has no devices row. */
    final Map<String, String> vendors = new TreeMap<>();

    @Override
    public Breakdown attentionBreakdown(LocalDate sinceDay) {
        Map<String, Integer> totals = new TreeMap<>();
        Map<String, Integer> kinds = new TreeMap<>();
        for (FindingRow f : findings.values()) {
            if (f.windowDay().isBefore(sinceDay) || LogSeverity.rank(f.severity()) < 2) continue;
            if (suppressions != null && suppressions.holds(f)) continue;
            String vendor = vendors.getOrDefault(f.deviceId(), "");
            if (vendor.isBlank()) vendor = "UNKNOWN";
            String layer = f.layerB() == null ? "A" : "B";
            String head = f.deviceId() + "|" + f.windowDay() + "|" + vendor + "|" + layer + "|";
            totals.merge(head + f.severity(), 1, Integer::sum);
            List<String> own = f.layerB() != null && !f.layerB().kinds().isEmpty() ? f.layerB().kinds() : List.of(f.kind());
            for (String kind : new java.util.LinkedHashSet<>(own)) kinds.merge(head + kind + "|" + f.severity(), 1, Integer::sum);
        }
        List<BreakdownTotal> t = new ArrayList<>();
        totals.forEach((k, v) -> {
            String[] p = k.split("\\|");
            t.add(new BreakdownTotal(p[0], LocalDate.parse(p[1]), p[2], p[3], p[4], v));
        });
        List<BreakdownKind> kk = new ArrayList<>();
        kinds.forEach((k, v) -> {
            String[] p = k.split("\\|");
            kk.add(new BreakdownKind(p[0], LocalDate.parse(p[1]), p[2], p[3], p[4], p[5], v));
        });
        return new Breakdown(t, kk);
    }

    @Override
    public Map<String, String> deviceVendors(java.util.Collection<String> deviceIds) {
        Map<String, String> out = new TreeMap<>();
        for (String d : deviceIds) {
            String v = vendors.get(d);
            if (v != null && !v.isBlank()) out.put(d, v);
        }
        return out;
    }

    @Override
    public Optional<FindingRow> acknowledge(String actor, String findingId, String note) {
        FindingRow f = findings.get(findingId);
        if (f == null) return Optional.empty();
        Instant at = acknowledgeAt == null ? Instant.now() : acknowledgeAt;
        FindingRow acked = withReview(f, "ACKNOWLEDGED", actor, at);
        findings.put(findingId, acked);
        acknowledgements.computeIfAbsent(findingId, k -> new ArrayList<>()).add(new AcknowledgementRow(findingId, actor, at, note));
        return Optional.of(acked);
    }

    @Override
    public Map<String, AcknowledgementRow> latestAcknowledgements(Collection<String> findingIds) {
        acknowledgementReads++;
        Map<String, AcknowledgementRow> out = new LinkedHashMap<>();
        for (String id : findingIds) {
            List<AcknowledgementRow> rows = acknowledgements.get(id);
            if (rows != null && !rows.isEmpty()) out.put(id, rows.get(rows.size() - 1));
        }
        return out;
    }

    @Override
    public int devicesWithCoverage(LocalDate day) {
        return (int) coverage.values().stream().filter(c -> c.windowDay().equals(day)).map(CoverageRow::deviceId).distinct().count();
    }

    /** Index states by chunk id are single-version here, so a state counts only when its versions are the asked ones. */
    @Override
    public IndexProgress indexProgress(String rules, String markers) {
        List<IndexState> current = states.values().stream()
                .filter(s -> s.maskingRuleSet().equals(rules) && s.markerListVersion().equals(markers)).toList();
        Map<String, Long> statuses = new TreeMap<>();
        Map<String, long[]> perSource = new TreeMap<>();
        for (IndexState s : current) {
            statuses.merge(s.status(), 1L, Long::sum);
            if ("INDEXED".equals(s.status())) {
                long[] t = perSource.computeIfAbsent(s.sourceKey(), k -> new long[3]);
                t[0] += s.lines();
                t[1] += s.matched();
                t[2] += s.unparsed();
            }
        }
        List<SourceLines> sources = new ArrayList<>();
        perSource.forEach((k, t) -> sources.add(new SourceLines(k, t[0], t[1], t[2])));
        java.util.Set<String> done = new java.util.HashSet<>(current.stream().map(IndexState::chunkId).toList());
        long pendingCount = pending.stream().filter(c -> !done.contains(c.chunkId())).count();
        Map<String, Long> bySeverity = new TreeMap<>();
        findings.values().forEach(f -> bySeverity.merge(f.severity(), 1L, Long::sum));
        long devices = findings.values().stream().map(FindingRow::deviceId).distinct().count();
        return new IndexProgress(pending.size(), pendingCount, statuses, sources, indexedAt.get(), bySeverity, devices);
    }

    /** One stored collection run of the fake (the columns {@link #collectionRuns} reads). */
    record CollectionRun(String deviceId, String sourceKey, String outcome, String reason, Instant createdAt, Integer freePercent,
            Integer guardPercent) {
        CollectionRun(String deviceId, String sourceKey, String outcome, String reason, Instant createdAt) {
            this(deviceId, sourceKey, outcome, reason, createdAt, null, null);
        }
    }

    /** The collection runs the fake holds, and the failure the next reads throw with (a run store that cannot be read). */
    final List<CollectionRun> collectionRuns = new ArrayList<>();
    RuntimeException collectionReadFailure;

    @Override
    public CollectionRuns collectionRuns(Instant since) {
        if (collectionReadFailure != null) throw collectionReadFailure;
        List<CollectionRun> in = collectionRuns.stream().filter(r -> !r.createdAt().isBefore(since)).toList();
        record Key(String source, String outcome, String reason) {
        }
        Map<Key, List<CollectionRun>> grouped = new TreeMap<>(java.util.Comparator.comparing(Key::source).thenComparing(Key::outcome)
                .thenComparing(k -> k.reason() == null ? "" : k.reason()));
        for (CollectionRun r : in) {
            String reason = REASON_LOW_SPACE.equals(r.reason()) ? r.reason() : null;
            grouped.computeIfAbsent(new Key(r.sourceKey(), r.outcome(), reason), k -> new ArrayList<>()).add(r);
        }
        List<CollectionOutcomeRow> rows = new ArrayList<>();
        grouped.forEach((k, v) -> rows.add(new CollectionOutcomeRow(k.source(), k.outcome(), k.reason(), v.size(),
                v.stream().map(CollectionRun::deviceId).distinct().count(),
                v.stream().map(CollectionRun::createdAt).max(Instant::compareTo).orElse(null))));
        Map<String, Long> byOutcome = new TreeMap<>();
        in.stream().map(CollectionRun::outcome).distinct().forEach(o -> byOutcome.put(o,
                in.stream().filter(r -> r.outcome().equals(o)).map(CollectionRun::deviceId).distinct().count()));
        // The low-space runs the way the stored query reads them: the smallest free percent, and the guard of the newest run that has one.
        List<LowSpaceSeen> seen = new ArrayList<>();
        in.stream().filter(r -> "STORAGE_REFUSED".equals(r.outcome()) && REASON_LOW_SPACE.equals(r.reason()))
                .map(CollectionRun::sourceKey).distinct().sorted().forEach(source -> {
                    List<CollectionRun> low = in.stream().filter(r -> r.sourceKey().equals(source)
                            && "STORAGE_REFUSED".equals(r.outcome()) && REASON_LOW_SPACE.equals(r.reason())).toList();
                    Integer lowest = low.stream().map(CollectionRun::freePercent).filter(java.util.Objects::nonNull)
                            .min(Integer::compareTo).orElse(null);
                    Integer guard = low.stream().filter(r -> r.guardPercent() != null)
                            .max(java.util.Comparator.comparing(CollectionRun::createdAt)).map(CollectionRun::guardPercent).orElse(null);
                    seen.add(new LowSpaceSeen(source, lowest, guard));
                });
        return new CollectionRuns(rows, in.size(), in.stream().map(CollectionRun::deviceId).distinct().count(), byOutcome,
                in.stream().filter(r -> !COLLECTION_OK_OUTCOMES.contains(r.outcome())).map(CollectionRun::deviceId).distinct().count(),
                seen);
    }

    /** The newest indexed time the fake reports (the in-memory states carry no clock); null for none. */
    final java.util.concurrent.atomic.AtomicReference<Instant> indexedAt = new java.util.concurrent.atomic.AtomicReference<>();
}

package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PendingChunk;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository;

/**
 * A synthetic in-memory {@link LogTemplateRepository}: the same contract, no database. Layer-B findings go into the
 * {@code findings} map of the given P1 double, so the read side sees both layers. It refuses what V273 refuses that a
 * test can reach: a CRITICAL layer-B finding, a stored form outside the closed character set, and a change to a FROZEN
 * catalog.
 */
class InMemoryLogTemplateRepository implements LogTemplateRepository {
    private static final Pattern STORED_FORM = Pattern.compile("[\\[\\]A-Za-z0-9 <>_.:/#()=,*+%&|!?@~$^{}-]{1,4000}");
    final InMemoryLogDetectionRepository p1;
    final Map<String, CatalogRow> catalogs = new TreeMap<>();
    final Map<String, List<TemplateRow>> templates = new HashMap<>();
    final Map<String, List<DeviceWindowRow>> windows = new HashMap<>();
    final Map<String, List<DeviceStatRow>> stats = new HashMap<>();
    final List<TrainingChunk> training = new ArrayList<>();
    final Map<String, Set<LocalDate>> gaps = new HashMap<>();
    final List<PendingChunk> pending = new ArrayList<>();
    final Map<String, TemplateIndexState> states = new LinkedHashMap<>();
    final List<CountRow> counts = new ArrayList<>();
    final Map<String, ProvisionalTemplate> provisional = new TreeMap<>();
    final List<Reclassification> reclassified = new ArrayList<>();
    int reopenCount;
    /** Number of repository calls of the online path (switch-off proof). */
    int onlineCalls;

    InMemoryLogTemplateRepository(InMemoryLogDetectionRepository p1) {
        this.p1 = p1;
    }

    private static int number(String version) {
        return Integer.parseInt(version.substring(4));
    }

    @Override
    public List<TrainingChunk> trainingChunks(Collection<String> sources, LocalDate from, LocalDate to, int limit) {
        return training.stream().filter(c -> sources.contains(c.sourceKey()) && !c.logDay().isBefore(from) && !c.logDay().isAfter(to))
                .sorted(Comparator.comparing(TrainingChunk::sourceKey).thenComparing(TrainingChunk::logDay)
                        .thenComparing(TrainingChunk::deviceId).thenComparing(TrainingChunk::chunkId))
                .limit(limit).toList();
    }

    @Override
    public Map<String, Set<LocalDate>> gapDays(Collection<String> sources, LocalDate from, LocalDate to) {
        Map<String, Set<LocalDate>> out = new TreeMap<>();
        gaps.forEach((k, v) -> {
            if (!sources.contains(k.substring(k.indexOf('|') + 1))) return;
            for (LocalDate d : v) if (!d.isBefore(from) && !d.isAfter(to)) out.computeIfAbsent(k, x -> new TreeSet<>()).add(d);
        });
        return out;
    }

    @Override
    public String nextCatalogVersion() {
        return "cat-" + (catalogs.keySet().stream().mapToInt(InMemoryLogTemplateRepository::number).max().orElse(0) + 1);
    }

    @Override
    public void saveDraft(String actor, CatalogRow c, List<TemplateRow> t, List<DeviceWindowRow> w, List<DeviceStatRow> s) {
        if (catalogs.containsKey(c.catalogVersion())) throw new IllegalStateException("duplicate key log_template_catalog");
        for (TemplateRow r : t) {
            if (!STORED_FORM.matcher(r.templateText()).matches() || !STORED_FORM.matcher(r.matchForm()).matches()) {
                throw new IllegalStateException("violates check constraint log_template_template_text_check");
            }
        }
        catalogs.put(c.catalogVersion(), new CatalogRow(c.catalogVersion(), "DRAFT", null, c.manifestJson(), c.digest(),
                c.templateCount(), "{}", Instant.now(), null));
        templates.put(c.catalogVersion(), List.copyOf(t));
        windows.put(c.catalogVersion(), List.copyOf(w));
        stats.put(c.catalogVersion(), List.copyOf(s));
    }

    @Override
    public Optional<CatalogRow> catalog(String version) {
        return Optional.ofNullable(catalogs.get(version));
    }

    @Override
    public List<CatalogRow> catalogs() {
        return catalogs.values().stream().sorted(Comparator.comparingInt((CatalogRow c) -> number(c.catalogVersion())).reversed()).toList();
    }

    @Override
    public Optional<CatalogRow> activeCatalog() {
        return catalogs.values().stream().filter(CatalogRow::frozen).max(Comparator.comparingInt(c -> number(c.catalogVersion())));
    }

    @Override
    public List<TemplateRow> templates(String version) {
        return templates.getOrDefault(version, List.of());
    }

    @Override
    public Optional<CatalogRow> freeze(String actor, String version, String previous, String diff) {
        CatalogRow c = catalogs.get(version);
        if (c == null || c.frozen()) return Optional.empty();
        CatalogRow frozen = new CatalogRow(version, "FROZEN", previous, c.manifestJson(), c.digest(), c.templateCount(), diff,
                c.createdAt(), Instant.now());
        catalogs.put(version, frozen);
        return Optional.of(frozen);
    }

    @Override
    public ReclassifyOutcome reclassify(String actor, String version, String templateId, String toClass, double toS, String reason,
            java.util.function.Function<List<TemplateRow>, String> digester) {
        CatalogRow c = catalogs.get(version);
        if (c == null) return new ReclassifyOutcome("CATALOG_NOT_FOUND", null, null, null);
        if (c.frozen()) return new ReclassifyOutcome("CATALOG_NOT_DRAFT", null, null, null);
        List<TemplateRow> rows = new ArrayList<>(templates.getOrDefault(version, List.of()));
        int at = -1;
        for (int i = 0; i < rows.size(); i++) if (rows.get(i).templateId().equals(templateId)) at = i;
        if (at < 0) return new ReclassifyOutcome("TEMPLATE_NOT_FOUND", null, null, null);
        TemplateRow old = rows.get(at);
        double s = Math.round(toS * 100.0) / 100.0;
        TemplateRow updated = new TemplateRow(old.catalogVersion(), old.templateId(), old.sourceKey(), old.templateText(), old.matchForm(),
                old.tokenCount(), old.markerId(), s, toClass, old.provenance(), old.lineCount(), old.prevalenceDevices(),
                old.cohortDevices(), old.fleetFirstSeen());
        rows.set(at, updated);
        templates.put(version, List.copyOf(rows));
        reclassified.add(new Reclassification("r-" + (reclassified.size() + 1), version, templateId, old.templateClass(), toClass,
                old.severityWeight(), s, reason, actor, Instant.now()));
        String digest = digester.apply(rows);
        catalogs.put(version, new CatalogRow(version, c.state(), c.previousVersion(), c.manifestJson(), digest, c.templateCount(),
                c.diffJson(), c.createdAt(), c.frozenAt()));
        return new ReclassifyOutcome("OK", old, updated, digest);
    }

    @Override
    public List<Reclassification> reclassifications(String version) {
        return reclassified.stream().filter(r -> r.catalogVersion().equals(version)).toList();
    }

    @Override
    public List<DeviceStatRow> deviceStats(String version, String deviceId, String sourceKey) {
        return stats.getOrDefault(version, List.of()).stream()
                .filter(s -> s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey)).toList();
    }

    @Override
    public Optional<DeviceWindowRow> deviceWindow(String version, String deviceId, String sourceKey) {
        return windows.getOrDefault(version, List.of()).stream()
                .filter(w -> w.deviceId().equals(deviceId) && w.sourceKey().equals(sourceKey)).findFirst();
    }

    @Override
    public Map<String, Integer> catalogPrevalence(String version, String sourceKey, Collection<String> ids) {
        Map<String, Integer> out = new TreeMap<>();
        for (TemplateRow t : templates(version)) {
            if (t.sourceKey().equals(sourceKey) && ids.contains(t.templateId())) out.put(t.templateId(), t.prevalenceDevices());
        }
        return out;
    }

    /** Set to make {@link #templateStatAggregates} fail, as a failing read would. */
    public boolean failStatAggregates;

    @Override
    public Map<String, TemplateStatAggregate> templateStatAggregates(String version, int minUsableDays, double chronicPresenceShare) {
        if (failStatAggregates) throw new IllegalStateException("stat aggregate read failed");
        Map<String, java.util.Set<String>> devices = new TreeMap<>();
        Map<String, java.util.Set<String>> chronic = new TreeMap<>();
        Map<String, long[]> sums = new TreeMap<>();
        for (DeviceStatRow s : stats.getOrDefault(version, List.of())) {
            if (!"ALL".equals(s.segment())) continue;
            devices.computeIfAbsent(s.templateId(), k -> new java.util.TreeSet<>()).add(s.deviceId());
            if (s.usableDays() >= minUsableDays && s.presenceShare() >= chronicPresenceShare) {
                chronic.computeIfAbsent(s.templateId(), k -> new java.util.TreeSet<>()).add(s.deviceId());
            }
            long[] sum = sums.computeIfAbsent(s.templateId(), k -> new long[2]);
            sum[0] += s.lineCount();
            sum[1] += s.usableDays();
        }
        Map<String, TemplateStatAggregate> out = new TreeMap<>();
        devices.forEach((id, d) -> out.put(id, new TemplateStatAggregate(id, d.size(),
                chronic.getOrDefault(id, java.util.Set.of()).size(), sums.get(id)[0], sums.get(id)[1])));
        return out;
    }

    @Override
    public List<PendingChunk> pendingChunks(String version, String rules, String normaliser, Collection<String> sources, int limit) {
        onlineCalls++;
        return pending.stream().filter(c -> sources.contains(c.sourceKey()) && !states.containsKey(c.chunkId() + "|" + version))
                .sorted(Comparator.comparing(PendingChunk::logDay).reversed())
                .limit(limit).toList();
    }

    @Override
    public boolean hasUnprocessedHistory(String version, String rules, String normaliser, String deviceId, String sourceKey,
            LocalDate from, LocalDate toExclusive) {
        return pending.stream().anyMatch(c -> c.deviceId().equals(deviceId) && c.sourceKey().equals(sourceKey)
                && !c.logDay().isBefore(from) && c.logDay().isBefore(toExclusive)
                && !states.containsKey(c.chunkId() + "|" + version));
    }

    @Override
    public List<LocalDate> readyCountDaysAfter(String version, String rules, String normaliser, String deviceId,
            String sourceKey, LocalDate fromDay) {
        return counts.stream().filter(c -> c.catalogVersion().equals(version) && c.deviceId().equals(deviceId)
                && c.sourceKey().equals(sourceKey) && !c.bucketStart().toLocalDate().isBefore(fromDay)
                && !hasUnprocessedHistory(version, rules, normaliser, deviceId, sourceKey,
                        c.bucketStart().toLocalDate().minusDays(28), c.bucketStart().toLocalDate()))
                .map(c -> c.bucketStart().toLocalDate()).distinct().sorted().toList();
    }

    @Override
    public void replaceChunkCounts(TemplateIndexState state, List<CountRow> rows, List<ProvisionalTemplate> prov) {
        onlineCalls++;
        counts.removeIf(c -> c.chunkId().equals(state.chunkId()) && c.catalogVersion().equals(state.catalogVersion()));
        counts.addAll(rows);
        for (ProvisionalTemplate p : prov) {
            if (!STORED_FORM.matcher(p.templateText()).matches()) throw new IllegalStateException("violates check constraint");
            provisional.merge(p.templateId(), p, (a, b) -> a.firstSeenDay().isBefore(b.firstSeenDay()) ? a : b);
        }
        states.put(state.chunkId() + "|" + state.catalogVersion(), state);
    }

    @Override
    public void recordIndexState(TemplateIndexState state) {
        onlineCalls++;
        counts.removeIf(c -> c.chunkId().equals(state.chunkId()) && c.catalogVersion().equals(state.catalogVersion()));
        states.put(state.chunkId() + "|" + state.catalogVersion(), state);
    }

    @Override
    public List<CountRow> counts(String version, String deviceId, String sourceKey, LocalDate from, LocalDate toExclusive) {
        return counts.stream().filter(c -> c.catalogVersion().equals(version) && c.deviceId().equals(deviceId)
                && c.sourceKey().equals(sourceKey) && !c.bucketStart().toLocalDate().isBefore(from)
                && c.bucketStart().toLocalDate().isBefore(toExclusive))
                .sorted(Comparator.comparing(CountRow::bucketStart).thenComparing(CountRow::templateId).thenComparing(CountRow::countId))
                .toList();
    }

    @Override
    public Set<String> templatesBefore(String version, String deviceId, String sourceKey, LocalDate day) {
        Set<String> out = new TreeSet<>();
        for (CountRow c : counts) {
            if (c.catalogVersion().equals(version) && c.deviceId().equals(deviceId) && c.sourceKey().equals(sourceKey)
                    && c.bucketStart().toLocalDate().isBefore(day)) out.add(c.templateId());
        }
        return out;
    }

    @Override
    public List<LocalDate> indexedDays(String version, String deviceId, String sourceKey, LocalDate from, LocalDate toExclusive) {
        Set<LocalDate> out = new TreeSet<>();
        for (TemplateIndexState s : states.values()) {
            if (s.catalogVersion().equals(version) && s.deviceId().equals(deviceId) && s.sourceKey().equals(sourceKey)
                    && "INDEXED".equals(s.status()) && !s.logDay().isBefore(from) && s.logDay().isBefore(toExclusive)) out.add(s.logDay());
        }
        return new ArrayList<>(out);
    }

    @Override
    public Map<String, Integer> indexedDaysPerDevice(String version, String sourceKey, LocalDate from, LocalDate toExclusive) {
        Map<String, Set<LocalDate>> days = new TreeMap<>();
        for (TemplateIndexState s : states.values()) {
            if (s.catalogVersion().equals(version) && s.sourceKey().equals(sourceKey) && "INDEXED".equals(s.status())
                    && !s.logDay().isBefore(from) && s.logDay().isBefore(toExclusive)) {
                days.computeIfAbsent(s.deviceId(), k -> new TreeSet<>()).add(s.logDay());
            }
        }
        Map<String, Integer> out = new TreeMap<>();
        days.forEach((k, v) -> out.put(k, v.size()));
        return out;
    }

    @Override
    public Map<String, Set<String>> templateDevices(String version, String sourceKey, Collection<String> ids, LocalDate from,
            LocalDate toInclusive) {
        Map<String, Set<String>> out = new TreeMap<>();
        for (CountRow c : counts) {
            LocalDate d = c.bucketStart().toLocalDate();
            if (c.catalogVersion().equals(version) && c.sourceKey().equals(sourceKey) && ids.contains(c.templateId())
                    && !d.isBefore(from) && !d.isAfter(toInclusive)) {
                out.computeIfAbsent(c.templateId(), k -> new TreeSet<>()).add(c.deviceId());
            }
        }
        return out;
    }

    @Override
    public List<TemplateExamplePointer> templateExamplePointers(String version, String sourceKey, String templateId, LocalDate from,
            LocalDate toExclusive, int limit) {
        Map<String, CountRow> newest = new TreeMap<>();
        Comparator<CountRow> order = Comparator.comparing(CountRow::bucketStart).thenComparing(CountRow::lastLineTime)
                .thenComparing(CountRow::countId, Comparator.reverseOrder());
        for (CountRow c : counts) {
            LocalDate d = c.bucketStart().toLocalDate();
            if (c.catalogVersion().equals(version) && c.sourceKey().equals(sourceKey) && c.templateId().equals(templateId)
                    && !d.isBefore(from) && d.isBefore(toExclusive) && !c.pointers().isEmpty()) {
                newest.merge(c.deviceId(), c, (a, b) -> order.compare(a, b) >= 0 ? a : b);
            }
        }
        return newest.values().stream()
                .sorted(Comparator.comparing(CountRow::bucketStart).thenComparing(CountRow::lastLineTime).reversed()
                        .thenComparing(CountRow::deviceId))
                .limit(limit)
                .map(c -> new TemplateExamplePointer(c.deviceId(), c.sourceKey(), c.bucketStart().toLocalDate(), c.pointers().get(0)))
                .toList();
    }

    @Override
    public List<String> devicesWithCounts(String version, String sourceKey, LocalDate day) {
        return counts.stream().filter(c -> c.catalogVersion().equals(version) && c.sourceKey().equals(sourceKey)
                && c.bucketStart().toLocalDate().equals(day)).map(CountRow::deviceId).distinct().sorted().toList();
    }

    @Override
    public Map<String, String> provisionalTexts(Collection<String> ids) {
        Map<String, String> out = new TreeMap<>();
        for (String id : ids) if (provisional.containsKey(id)) out.put(id, provisional.get(id).templateText());
        return out;
    }

    @Override
    public void upsertLayerBFinding(FindingRow row) {
        if ("CRITICAL".equals(row.severity())) throw new IllegalStateException("violates check constraint log_finding_layer_b_never_critical");
        FindingRow old = p1.findings.get(row.findingId());
        p1.findings.put(row.findingId(), old == null ? row : row.withReviewOf(old));
    }

    @Override
    public int deleteStaleLayerBFindings(String deviceId, String sourceKey, LocalDate day, Collection<String> keep) {
        List<String> stale = p1.findings.values().stream().filter(f -> f.layerB() != null && "OPEN".equals(f.reviewState())
                && f.deviceId().equals(deviceId) && f.sourceKey().equals(sourceKey) && f.windowDay().equals(day)
                && !keep.contains(f.findingId())).map(FindingRow::findingId).toList();
        stale.forEach(p1.findings::remove);
        return stale.size();
    }

    @Override
    public void reopenLayerBFinding(String actor, FindingRow row, String note) {
        reopenCount++;
        p1.findings.put(row.findingId(), row);
    }

    // ---- fleet rare-events reads (same contract as the SQL of JooqLogTemplateRepository)

    @Override
    public List<TemplateWindowRow> templateWindowStats(String version, String sourceKey, LocalDate from, LocalDate toExclusive,
            int maxDevices) {
        Map<String, List<CountRow>> byTemplate = new TreeMap<>();
        for (CountRow c : counts) {
            LocalDate d = c.bucketStart().toLocalDate();
            if (c.catalogVersion().equals(version) && c.sourceKey().equals(sourceKey) && !d.isBefore(from) && d.isBefore(toExclusive)) {
                byTemplate.computeIfAbsent(c.templateId(), k -> new ArrayList<>()).add(c);
            }
        }
        List<TemplateWindowRow> out = new ArrayList<>();
        for (var e : byTemplate.entrySet()) {
            List<CountRow> rows = e.getValue();
            int devices = (int) rows.stream().map(CountRow::deviceId).distinct().count();
            if (devices > maxDevices) continue;
            out.add(new TemplateWindowRow(sourceKey, e.getKey(), rows.stream().anyMatch(CountRow::provisional),
                    rows.stream().mapToDouble(CountRow::severityWeight).max().orElse(0),
                    rows.stream().map(CountRow::markerId).filter(java.util.Objects::nonNull).min(String::compareTo).orElse(null),
                    devices, rows.stream().mapToLong(CountRow::lineCount).sum(),
                    rows.stream().map(c -> c.bucketStart().toLocalDate()).min(LocalDate::compareTo).orElseThrow(),
                    rows.stream().map(c -> c.bucketStart().toLocalDate()).max(LocalDate::compareTo).orElseThrow()));
        }
        return out;
    }

    @Override
    public List<TemplateDayRow> templateDayStats(String version, String sourceKey, Collection<String> ids, LocalDate from,
            LocalDate toExclusive) {
        Map<String, Map<LocalDate, List<CountRow>>> grouped = new TreeMap<>();
        for (CountRow c : counts) {
            LocalDate d = c.bucketStart().toLocalDate();
            if (c.catalogVersion().equals(version) && c.sourceKey().equals(sourceKey) && ids.contains(c.templateId())
                    && !d.isBefore(from) && d.isBefore(toExclusive)) {
                grouped.computeIfAbsent(c.templateId(), k -> new TreeMap<>()).computeIfAbsent(d, k -> new ArrayList<>()).add(c);
            }
        }
        List<TemplateDayRow> out = new ArrayList<>();
        grouped.forEach((id, days) -> days.forEach((day, rows) -> out.add(new TemplateDayRow(id, day,
                (int) rows.stream().map(CountRow::deviceId).distinct().count(), rows.stream().mapToLong(CountRow::lineCount).sum()))));
        return out;
    }

    @Override
    public List<LocalDate> fleetIndexedDays(String version, String sourceKey, LocalDate from, LocalDate toExclusive) {
        Set<LocalDate> out = new TreeSet<>();
        for (TemplateIndexState s : states.values()) {
            if (s.catalogVersion().equals(version) && s.sourceKey().equals(sourceKey) && "INDEXED".equals(s.status())
                    && !s.logDay().isBefore(from) && s.logDay().isBefore(toExclusive)) out.add(s.logDay());
        }
        return new ArrayList<>(out);
    }

    @Override
    public Map<String, ProvisionalTemplate> provisionalTemplates(Collection<String> ids) {
        Map<String, ProvisionalTemplate> out = new TreeMap<>();
        for (String id : ids) if (provisional.containsKey(id)) out.put(id, provisional.get(id));
        return out;
    }

    @Override
    public Map<String, Double> templateMaxScores(Collection<String> ids, LocalDate from, LocalDate toExclusive) {
        Map<String, Double> out = new TreeMap<>();
        for (FindingRow f : p1.findings.values()) {
            if (f.layerB() == null || !ids.contains(f.layerB().templateId()) || f.windowDay().isBefore(from)
                    || !f.windowDay().isBefore(toExclusive)) continue;
            out.merge(f.layerB().templateId(), f.layerB().score(), Math::max);
        }
        return out;
    }

    @Override
    public List<TemplateFindingRow> templateFindings(String templateId, LocalDate from, LocalDate toExclusive, int limit) {
        return p1.findings.values().stream()
                .filter(f -> f.layerB() != null && f.layerB().templateId().equals(templateId) && !f.windowDay().isBefore(from)
                        && f.windowDay().isBefore(toExclusive))
                .sorted(Comparator.comparingDouble((FindingRow f) -> -f.layerB().score()).thenComparing(FindingRow::windowDay,
                        Comparator.reverseOrder()).thenComparing(FindingRow::findingId))
                .limit(Math.max(1, Math.min(limit, 500)))
                .map(f -> new TemplateFindingRow(f.findingId(), f.deviceId(), f.severity(), f.layerB().score(), f.reviewState(),
                        f.windowDay())).toList();
    }
}

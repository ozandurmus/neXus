package com.securityexpert.nexus.ui2.service.policy;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;

/**
 * An in-memory {@link RouLedgerRepository} that follows the written contract of the interface for the parts the day intake uses (6.3: supersede,
 * identical digest, overlap, sealed; 7.4: rule and member facts), so the intake's own rules can be tested without a database. The database
 * behaviour itself is proven by the PostgreSQL test of the storage and of the intake. Not production code.
 */
final class InMemoryRouLedger implements RouLedgerRepository {
    record Held(Upload upload, String status, List<DailyRow> daily, List<String> covered, List<ValueSetRow> valueSets) {
        Held(Upload upload, String status, List<DailyRow> daily, List<String> covered) { this(upload, status, daily, covered, List.of()); }
    }
    final Map<String, Held> uploads = new LinkedHashMap<>();
    final Map<String, RuleRecord> rules = new LinkedHashMap<>();
    final Map<MemberFact, Object[]> members = new LinkedHashMap<>(); // {since, removedOn}
    final List<GatewayAlias> aliases = new ArrayList<>();
    final List<String> actors = new ArrayList<>();
    final List<LocalDate> coverageClearedDays = new ArrayList<>();
    int putCalls, coverageSummaryCalls, usageCalls;
    boolean unreadable;

    @Override public UploadResult putUpload(String actor, Upload upload, List<String> coveredGateways, List<DailyRow> daily, List<ValueSetRow> valueSets, LocalDate today) {
        putCalls++;
        if (RouLedgerRepository.isSealed(upload.day(), today)) return new UploadResult(UploadOutcome.DAY_SEALED, upload.uploadId());
        List<String> set = new ArrayList<>(new TreeSet<>(upload.gatewaySet()));
        boolean superseded = false;
        for (var entry : new ArrayList<>(uploads.entrySet())) {
            Upload old = entry.getValue().upload();
            if (!old.scope().equals(upload.scope()) || !old.day().equals(upload.day())) continue;
            boolean overlaps = old.gatewaySet().stream().anyMatch(set::contains);
            if (!overlaps) continue;
            boolean same = new TreeSet<>(old.gatewaySet()).equals(new TreeSet<>(set)) && old.variant().equals(upload.variant());
            if (!same) return new UploadResult(UploadOutcome.DAY_OVERLAP, upload.uploadId());
            if (old.digestSha256().equals(upload.digestSha256())) return new UploadResult(UploadOutcome.ALREADY_INGESTED, old.uploadId());
            uploads.remove(entry.getKey());
            superseded = true;
        }
        actors.add(actor);
        uploads.put(upload.uploadId(), new Held(upload, "LIVE", List.copyOf(daily), List.copyOf(coveredGateways), List.copyOf(valueSets)));
        return new UploadResult(superseded ? UploadOutcome.SUPERSEDED : UploadOutcome.ACCEPTED, upload.uploadId());
    }

    @Override public DeleteOutcome deleteUpload(String actor, String scope, String uploadId, LocalDate today) {
        Held held = uploads.get(uploadId);
        if (held == null || !held.upload().scope().equals(scope)) return DeleteOutcome.NOT_FOUND;
        if ("SEALED".equals(held.status()) || RouLedgerRepository.isSealed(held.upload().day(), today)) return DeleteOutcome.DAY_SEALED;
        uploads.remove(uploadId);
        coverageClearedDays.add(held.upload().day());
        actors.add(actor);
        return DeleteOutcome.DELETED;
    }

    @Override public java.util.Set<String> ruleKeysWithRows(String scope, LocalDate day) {
        var keys = new java.util.LinkedHashSet<String>();
        for (Held h : uploads.values()) {
            if (h.upload().scope().equals(scope) && h.upload().day().equals(day)) h.daily().forEach(r -> keys.add(r.ruleKey()));
        }
        return keys;
    }

    @Override public List<StoredUpload> uploadsOfDay(String scope, LocalDate day) {
        List<StoredUpload> out = new ArrayList<>();
        for (Held h : uploads.values()) {
            Upload u = h.upload();
            if (u.scope().equals(scope) && u.day().equals(day)) out.add(new StoredUpload(u.uploadId(), scope, day, u.gatewaySet(), u.variant(),
                u.digestSha256(), h.status(), u.rowCount(), u.attributedCount(), u.unattributableCount(), u.notInSnapshotCount(), h.covered()));
        }
        return out;
    }

    @Override public List<StoredUpload> uploadsSince(String scope, LocalDate from) {
        List<StoredUpload> out = new ArrayList<>();
        for (Held h : uploads.values()) {
            Upload u = h.upload();
            if (u.scope().equals(scope) && !u.day().isBefore(from)) out.add(new StoredUpload(u.uploadId(), scope, u.day(), u.gatewaySet(), u.variant(),
                u.digestSha256(), h.status(), u.rowCount(), u.attributedCount(), u.unattributableCount(), u.notInSnapshotCount(), h.covered()));
        }
        out.sort(Comparator.comparing(StoredUpload::day).reversed());
        return out;
    }

    @Override public List<UploadSummary> uploadSummaries(String scope) {
        List<UploadSummary> out = new ArrayList<>();
        for (Held h : uploads.values()) {
            Upload u = h.upload();
            if (u.scope().equals(scope)) out.add(new UploadSummary(u.uploadId(), u.day(), u.variant(), h.status(), Instant.parse("2026-11-25T10:00:00Z"), u.gatewaySet().size(),
                u.rowCount(), u.attributedCount(), u.unattributableCount(), u.notInSnapshotCount(), new TreeMap<>(u.invalidByReason())));
        }
        out.sort(Comparator.comparing(UploadSummary::day).reversed());
        return out;
    }

    @Override public List<RuleRecord> rules(String scope) { return new ArrayList<>(rules.values()); }
    @Override public void recordRule(String actor, String scope, String ruleKey, boolean identityFallback, LocalDate addedOn) {
        RuleRecord old = rules.get(ruleKey);
        if (old == null) rules.put(ruleKey, new RuleRecord(ruleKey, identityFallback, addedOn, null));
        else if (old.removedOn() != null) rules.put(ruleKey, new RuleRecord(ruleKey, old.identityFallback(), old.addedOn(), null));
    }
    @Override public void markRuleRemoved(String actor, String scope, String ruleKey, LocalDate removedOn) {
        RuleRecord old = rules.get(ruleKey);
        if (old != null && old.removedOn() == null) rules.put(ruleKey, new RuleRecord(ruleKey, old.identityFallback(), old.addedOn(),
            removedOn.isBefore(old.addedOn()) ? old.addedOn() : removedOn));
    }
    @Override public void recordMember(String actor, String scope, String ruleKey, Dimension dimension, String objectId, LocalDate since) {
        MemberFact key = new MemberFact(ruleKey, dimension, objectId);
        Object[] old = members.get(key);
        if (old == null || old[1] != null) members.put(key, new Object[] {since, null});
    }
    @Override public void markMemberRemoved(String actor, String scope, String ruleKey, Dimension dimension, String objectId, LocalDate removedOn) {
        Object[] old = members.get(new MemberFact(ruleKey, dimension, objectId));
        if (old != null && old[1] == null) old[1] = removedOn;
    }

    /** Usage rows a test seeds directly (appended to the ones derived from the uploads). */
    final List<UsageRow> seededUsage = new ArrayList<>();
    @Override public List<UsageRow> usage(String scope, String ruleKey) {
        usageCalls++;
        if (unreadable) throw new IllegalStateException("synthetic ledger outage");
        Map<MemberFact, long[]> flows = new LinkedHashMap<>();
        Map<MemberFact, Instant[]> span = new HashMap<>();
        Map<MemberFact, java.util.Set<LocalDate>> days = new HashMap<>();
        for (Held h : uploads.values()) {
            if (!h.upload().scope().equals(scope)) continue;
            for (DailyRow r : h.daily()) {
                MemberFact key = new MemberFact(r.ruleKey(), r.dimension(), r.objectId());
                flows.computeIfAbsent(key, k -> new long[1])[0] += r.flowCount();
                Instant[] s = span.computeIfAbsent(key, k -> new Instant[] {r.firstSeen(), r.lastSeen()});
                if (r.firstSeen().isBefore(s[0])) s[0] = r.firstSeen();
                if (r.lastSeen().isAfter(s[1])) s[1] = r.lastSeen();
                days.computeIfAbsent(key, k -> new TreeSet<>()).add(h.upload().day());
            }
        }
        java.util.Set<MemberFact> all = new java.util.LinkedHashSet<>(flows.keySet());
        all.addAll(members.keySet());
        List<UsageRow> out = new ArrayList<>();
        for (MemberFact key : all) {
            if (ruleKey != null && !ruleKey.equals(key.ruleKey())) continue;
            Object[] member = members.get(key);
            long[] f = flows.get(key); Instant[] s = span.get(key);
            out.add(new UsageRow(key.ruleKey(), key.dimension(), key.objectId(), s == null ? null : s[0], s == null ? null : s[1], f == null ? 0 : f[0],
                days.containsKey(key) ? days.get(key).size() : 0, member == null ? null : (LocalDate) member[0], member == null ? null : (LocalDate) member[1],
                member != null && member[1] != null));
        }
        for (UsageRow row : seededUsage) if (ruleKey == null || ruleKey.equals(row.ruleKey())) out.add(row);
        return out;
    }

    @Override public void putAlias(String actor, GatewayAlias alias) { aliases.add(alias); }
    @Override public boolean deleteAlias(String actor, String aliasId) { return aliases.removeIf(a -> a.aliasId().equals(aliasId)); }
    @Override public Optional<String> resolveAlias(String scope, String logValue) {
        return aliases.stream().filter(a -> a.scope().equals(scope) && a.logValue().equals(logValue)).map(GatewayAlias::deviceId).findFirst();
    }
    @Override public List<GatewayAlias> aliases(String scope) { return aliases.stream().filter(a -> a.scope().equals(scope)).toList(); }

    /** The scope@day of every replaceCoverage call, with the number of rows written. */
    final List<String> coverageReplaced = new ArrayList<>();
    @Override public void replaceCoverage(String actor, String scope, LocalDate day, List<CoverageRow> rows) { coverageReplaced.add(scope + "@" + day + ":" + rows.size()); }
    @Override public List<CoverageRow> coverage(String scope, String ruleKey) { throw new UnsupportedOperationException(); }
    /** Coverage seeded by a test, per scope; the summary folds it the way the database read does. */
    final Map<String, List<CoverageRow>> seededCoverage = new LinkedHashMap<>();
    @Override public List<CoverageSummaryRow> coverageSummary(String scope) {
        coverageSummaryCalls++;
        if (unreadable) throw new IllegalStateException("synthetic ledger outage");
        Map<String, List<CoverageRow>> byKey = new TreeMap<>();
        for (CoverageRow row : seededCoverage.getOrDefault(scope, List.of())) byKey.computeIfAbsent(row.ruleKey(), k -> new ArrayList<>()).add(row);
        List<CoverageSummaryRow> out = new ArrayList<>();
        for (var entry : byKey.entrySet()) {
            List<CoverageRow> rows = entry.getValue();
            CoverageRow latest = rows.stream().max(Comparator.comparing(CoverageRow::day)).orElseThrow();
            int covered = (int) rows.stream().filter(r -> r.word() == CoverageWord.COVERED).map(CoverageRow::day).distinct().count();
            out.add(new CoverageSummaryRow(entry.getKey(), covered, rows.stream().map(CoverageRow::day).min(Comparator.naturalOrder()).orElseThrow(),
                latest.day(), latest.word()));
        }
        return out;
    }
    /** Set by a test to make the value set read fail the way an unreadable database does. */
    boolean valueSetsUnreadable;
    int valueSetCalls;
    @Override public List<StoredValueSet> valueSets(String scope, String ruleKey) {
        valueSetCalls++;
        if (unreadable || valueSetsUnreadable) throw new IllegalStateException("synthetic ledger outage");
        List<StoredValueSet> out = new ArrayList<>();
        for (Held h : uploads.values()) {
            if (!h.upload().scope().equals(scope)) continue;
            for (ValueSetRow row : h.valueSets()) {
                if (row.ruleKey().equals(ruleKey)) out.add(new StoredValueSet(h.upload().uploadId(), row.ruleKey(), row.cell(), row.entryCount(),
                    row.tooDiverse(), row.sealed(), h.upload().day().atStartOfDay().toInstant(java.time.ZoneOffset.UTC)));
            }
        }
        return out;
    }
    @Override public FoldResult fold(String actor, LocalDate today, String onlyScope) { throw new UnsupportedOperationException(); }
    @Override public RetentionResult retain(String actor, Instant now, LocalDate today, int valueSetDays, int removalDays, String onlyScope) { throw new UnsupportedOperationException(); }
    /** Observed value sets held per scope, seeded by a test (only the count is modelled; nothing is sealed here). */
    final Map<String, Long> valueSetCounts = new LinkedHashMap<>();
    final List<String> valueSetDeletes = new ArrayList<>();
    @Override public long deleteValueSets(String actor, String scope) {
        valueSetDeletes.add(actor + "@" + scope); actors.add(actor);
        Long held = valueSetCounts.remove(scope);
        return held == null ? 0 : held;
    }
    @Override public long countValueSets(String scope) {
        if (unreadable) throw new IllegalStateException("synthetic: unreadable");
        return valueSetCounts.getOrDefault(scope, 0L);
    }
    @Override public void deleteScope(String actor, String scope) { throw new UnsupportedOperationException(); }
}

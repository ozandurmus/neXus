package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository;

/** A synthetic in-memory {@link LogReviewSampleRepository}: the same contract as the PostgreSQL one, no database. */
class InMemoryLogReviewSampleRepository implements LogReviewSampleRepository {
    final List<Candidate> pool = new ArrayList<>();
    final Set<String> suppressed = new HashSet<>();
    final Map<String, SampleRow> samples = new LinkedHashMap<>();
    final Map<String, List<ItemRow>> items = new LinkedHashMap<>();
    final List<LabelRow> labels = new ArrayList<>();
    final Map<String, String> sampleOfLabel = new LinkedHashMap<>();
    int poolReads;

    @Override
    public List<Candidate> pool(LocalDate from, LocalDate to) {
        poolReads++;
        return pool.stream().filter(c -> !suppressed.contains(c.findingId())).toList();
    }

    @Override
    public SampleRow create(String actorFingerprint, SampleRow sample, List<ItemRow> rows) {
        samples.put(sample.sampleId(), sample);
        items.put(sample.sampleId(), List.copyOf(rows));
        return sample;
    }

    @Override
    public Optional<SampleRow> find(String sampleId) {
        return Optional.ofNullable(samples.get(sampleId));
    }

    @Override
    public List<SampleRow> list(int limit) {
        List<SampleRow> rows = new ArrayList<>(samples.values());
        java.util.Collections.reverse(rows);
        return rows;
    }

    @Override
    public List<ItemRow> items(String sampleId) {
        return items.getOrDefault(sampleId, List.of());
    }

    @Override
    public List<LabelRow> labels(String sampleId) {
        return labels.stream().filter(l -> sampleId.equals(sampleOfLabel.get(key(l)))).toList();
    }

    private static String key(LabelRow l) {
        return l.findingId() + "|" + l.labeller();
    }

    @Override
    public LabelOutcome putLabel(String actorFingerprint, String sampleId, String findingId, String label, Instant at) {
        if (items(sampleId).stream().noneMatch(i -> i.findingId().equals(findingId))) return LabelOutcome.NOT_IN_SAMPLE;
        for (int i = 0; i < labels.size(); i++) {
            LabelRow l = labels.get(i);
            if (sampleId.equals(sampleOfLabel.get(key(l))) && l.findingId().equals(findingId) && l.labeller().equals(actorFingerprint)) {
                if (l.label().equals(label)) return LabelOutcome.UNCHANGED;
                labels.set(i, new LabelRow(findingId, actorFingerprint, label, at));
                return LabelOutcome.CHANGED;
            }
        }
        Set<String> others = new HashSet<>();
        boolean already = false;
        for (LabelRow l : labels(sampleId)) {
            if (l.labeller().equals(actorFingerprint)) already = true;
            else others.add(l.labeller());
        }
        if (!already && others.size() >= MAX_LABELLERS) return LabelOutcome.LABELLERS_FULL;
        LabelRow row = new LabelRow(findingId, actorFingerprint, label, at);
        labels.add(row);
        sampleOfLabel.put(key(row), sampleId);
        return LabelOutcome.CREATED;
    }
}

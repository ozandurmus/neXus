package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;

/**
 * The storage port of the log finding review sample (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6): the
 * stratified sample of findings, its items and the labels of its labellers. No row holds a log line or free text; a label is one
 * of four words and the labeller is the authenticated actor fingerprint.
 */
public interface LogReviewSampleRepository {
    String LABEL_ACTIONABLE = "ACTIONABLE";
    String LABEL_INFORMATIVE = "INFORMATIVE";
    String LABEL_NOISE = "NOISE";
    String LABEL_CANNOT_TELL = "CANNOT_TELL";
    List<String> LABELS = List.of(LABEL_ACTIONABLE, LABEL_INFORMATIVE, LABEL_NOISE, LABEL_CANNOT_TELL);
    String STRATUM_TOP_DECILE = "TOP_DECILE";
    String STRATUM_RANDOM = "RANDOM";
    String STRATUM_BOTTOM_HALF = "BOTTOM_HALF";
    /** The ordering key recorded on every sample row (an engineering choice, shown on the card). */
    String ORDERING_RULE = "LAYER_B_SCORE_OR_LAYER_A_SEVERITY_WEIGHT_X100";
    /** The design asks for two independent labellers (the Product Owner and an engineering agent). */
    int MAX_LABELLERS = 2;
    int MAX_LIST = 50;

    /** One finding of the pool a sample is drawn from: its layer ({@code A} or {@code B}), severity and ordering key value. */
    record Candidate(String findingId, String layer, String severity, double keyValue) {
    }

    /** One drawn sample. {@code shortfallNote} is a closed-vocabulary sentence or null. */
    record SampleRow(String sampleId, LocalDate periodFrom, LocalDate periodTo, long seed, String orderingRule, int poolSize,
            String createdBy, Instant createdAt, int itemCount, String shortfallNote) {
    }

    /** One finding of a sample with its stratum, its 1-based rank in the stratum and its ordering key value. */
    record ItemRow(String findingId, String stratum, int rankInStratum, double keyValue) {
    }

    /** One label of one labeller on one item. */
    record LabelRow(String findingId, String labeller, String label, Instant labelledAt) {
    }

    /** What storing a label did. */
    enum LabelOutcome { CREATED, CHANGED, UNCHANGED, NOT_IN_SAMPLE, LABELLERS_FULL }

    /**
     * The findings of the closed period {@code [from, to]} (by window day) that are not SUPPRESSED by an active suppression,
     * each with the ordering key: the layer B score, or {@code severity_weight x 100} for a layer A finding. Ordered by finding id.
     */
    List<Candidate> pool(LocalDate from, LocalDate to);

    /** Stores the sample row and all its items in one audited transaction. */
    SampleRow create(String actorFingerprint, SampleRow sample, List<ItemRow> items);

    Optional<SampleRow> find(String sampleId);

    /** Newest first, at most {@code limit} (bounded by {@link #MAX_LIST}). */
    List<SampleRow> list(int limit);

    /** The items of a sample ordered by stratum (top decile, random, bottom half) and rank. */
    List<ItemRow> items(String sampleId);

    /** Every label of a sample, ordered by labeller then finding id. */
    List<LabelRow> labels(String sampleId);

    /**
     * Stores {@code label} for the actor's own row of the item: a first label is inserted, a different word replaces the actor's
     * own earlier word (an audited update of the actor's row only), the same word writes nothing. A third labeller of a sample is
     * refused ({@link LabelOutcome#LABELLERS_FULL}); an item that is not in the sample is {@link LabelOutcome#NOT_IN_SAMPLE}.
     */
    LabelOutcome putLabel(String actorFingerprint, String sampleId, String findingId, String label, Instant at);
}

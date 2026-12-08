package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link LogReviewSampleRepository} over {@code log_review_sample}, {@code log_review_sample_item} and {@code log_review_label}
 * (V331). The two writes (the draw and a label) are audited: the sample row and the label rows carry the audit trigger, the
 * items are written in the draw's transaction. The pool excludes findings an active suppression holds, by the one SQL fragment
 * the findings read uses ({@code JooqLogSuppressionRepository.EFFECTIVE_STATE}).
 */
public final class JooqLogReviewSampleRepository implements LogReviewSampleRepository {
    public static final String DRAW_ACTION = "log_review_sample_draw";
    public static final String LABEL_ACTION = "log_review_sample_label";
    private static final String SAMPLE_COLUMNS = "sample_id, period_from, period_to, seed, ordering_rule, pool_size, created_by, "
            + "created_at, item_count, shortfall_note";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqLogReviewSampleRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public List<Candidate> pool(LocalDate from, LocalDate to) {
        return transactions.inTransaction(dsl -> dsl.fetch("select f.finding_id, f.layer, f.severity, "
                + "(case when f.layer = 'B' then coalesce(f.score, f.severity_weight * 100) else f.severity_weight * 100 end) as key_value "
                + "from log_finding f where f.window_day between cast({0} as date) and cast({1} as date) and "
                + JooqLogSuppressionRepository.EFFECTIVE_STATE + " <> 'SUPPRESSED' order by f.finding_id", from.toString(), to.toString())
                .map(r -> new Candidate(r.get("finding_id", String.class), r.get("layer", String.class),
                        r.get("severity", String.class), r.get("key_value", BigDecimal.class).doubleValue())));
    }

    @Override
    public SampleRow create(String actorFingerprint, SampleRow sample, List<ItemRow> items) {
        return audited.inTransaction(actorFingerprint, DRAW_ACTION, dsl -> {
            dsl.execute("insert into log_review_sample(sample_id, period_from, period_to, seed, ordering_rule, pool_size, created_by, "
                    + "created_at, item_count, shortfall_note) values ({0}, cast({1} as date), cast({2} as date), {3}, {4}, {5}, {6}, {7}, {8}, {9})",
                    sample.sampleId(), sample.periodFrom().toString(), sample.periodTo().toString(), sample.seed(), sample.orderingRule(), sample.poolSize(),
                    actorFingerprint, utc(sample.createdAt()), sample.itemCount(), sample.shortfallNote());
            for (ItemRow i : items) {
                dsl.execute("insert into log_review_sample_item(sample_id, finding_id, stratum, rank_in_stratum, key_value) "
                        + "values ({0}, {1}, {2}, {3}, {4})", sample.sampleId(), i.findingId(), i.stratum(), i.rankInStratum(),
                        BigDecimal.valueOf(i.keyValue()).setScale(2, java.math.RoundingMode.HALF_UP));
            }
            return select(dsl, sample.sampleId()).orElseThrow();
        });
    }

    @Override
    public Optional<SampleRow> find(String sampleId) {
        return transactions.inTransaction(dsl -> select(dsl, sampleId));
    }

    @Override
    public List<SampleRow> list(int limit) {
        int bounded = Math.max(1, Math.min(limit, MAX_LIST));
        return transactions.inTransaction(dsl -> dsl.fetch("select " + SAMPLE_COLUMNS
                + " from log_review_sample order by created_at desc, sample_id limit " + bounded)
                .map(JooqLogReviewSampleRepository::sample));
    }

    @Override
    public List<ItemRow> items(String sampleId) {
        return transactions.inTransaction(dsl -> dsl.fetch("select finding_id, stratum, rank_in_stratum, key_value "
                + "from log_review_sample_item where sample_id = {0} order by "
                + "(case stratum when 'TOP_DECILE' then 1 when 'RANDOM' then 2 else 3 end), rank_in_stratum", sampleId)
                .map(r -> new ItemRow(r.get("finding_id", String.class), r.get("stratum", String.class),
                        r.get("rank_in_stratum", Integer.class), r.get("key_value", BigDecimal.class).doubleValue())));
    }

    @Override
    public List<LabelRow> labels(String sampleId) {
        return transactions.inTransaction(dsl -> dsl.fetch("select finding_id, labeller, label, labelled_at from log_review_label "
                + "where sample_id = {0} order by labeller, finding_id", sampleId)
                .map(r -> new LabelRow(r.get("finding_id", String.class), r.get("labeller", String.class),
                        r.get("label", String.class), instant(r, "labelled_at"))));
    }

    @Override
    public LabelOutcome putLabel(String actorFingerprint, String sampleId, String findingId, String label, Instant at) {
        return audited.inTransaction(actorFingerprint, LABEL_ACTION, dsl -> {
            // Serialises the labellers of one sample, so the two-labeller cap holds under concurrent first labels.
            dsl.execute("select pg_advisory_xact_lock(hashtext({0}))", "log_review_label:" + sampleId);
            if (dsl.fetchOptional("select 1 from log_review_sample_item where sample_id = {0} and finding_id = {1}", sampleId, findingId)
                    .isEmpty()) {
                return LabelOutcome.NOT_IN_SAMPLE;
            }
            Optional<String> own = dsl.fetchOptional("select label from log_review_label where sample_id = {0} and finding_id = {1} "
                    + "and labeller = {2}", sampleId, findingId, actorFingerprint).map(r -> r.get("label", String.class));
            if (own.isPresent()) {
                if (own.get().equals(label)) return LabelOutcome.UNCHANGED;
                dsl.execute("update log_review_label set label = {3}, labelled_at = {4} where sample_id = {0} and finding_id = {1} "
                        + "and labeller = {2}", sampleId, findingId, actorFingerprint, label, utc(at));
                return LabelOutcome.CHANGED;
            }
            int others = dsl.fetchOne("select count(distinct labeller) as n from log_review_label where sample_id = {0} "
                    + "and labeller <> {1}", sampleId, actorFingerprint).get("n", Integer.class);
            boolean alreadyLabeller = dsl.fetchOne("select count(*) as n from log_review_label where sample_id = {0} and labeller = {1}",
                    sampleId, actorFingerprint).get("n", Integer.class) > 0;
            if (!alreadyLabeller && others >= MAX_LABELLERS) return LabelOutcome.LABELLERS_FULL;
            dsl.execute("insert into log_review_label(label_id, sample_id, finding_id, labeller, label, labelled_at) "
                    + "values ({0}, {1}, {2}, {3}, {4}, {5})", UUID.randomUUID().toString(), sampleId, findingId, actorFingerprint,
                    label, utc(at));
            return LabelOutcome.CREATED;
        });
    }

    private static Optional<SampleRow> select(DSLContext dsl, String sampleId) {
        return dsl.fetchOptional("select " + SAMPLE_COLUMNS + " from log_review_sample where sample_id = {0}", sampleId)
                .map(JooqLogReviewSampleRepository::sample);
    }

    private static SampleRow sample(Record r) {
        return new SampleRow(r.get("sample_id", String.class), r.get("period_from", java.sql.Date.class).toLocalDate(),
                r.get("period_to", java.sql.Date.class).toLocalDate(), r.get("seed", Long.class), r.get("ordering_rule", String.class),
                r.get("pool_size", Integer.class), r.get("created_by", String.class), instant(r, "created_at"),
                r.get("item_count", Integer.class), r.get("shortfall_note", String.class));
    }

    private static Instant instant(Record r, String field) {
        OffsetDateTime v = r.get(field, OffsetDateTime.class);
        return v == null ? null : v.toInstant();
    }

    private static OffsetDateTime utc(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }
}

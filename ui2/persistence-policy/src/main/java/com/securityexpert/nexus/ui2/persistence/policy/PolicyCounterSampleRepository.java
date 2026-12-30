package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Counter samples (V406; docs/design/POLICY_INSIGHTS_COUNTER_SAMPLES_STORAGE_CONTRACT_2026_11_26.md, FROZEN). Two append-only tables:
 * one row per attempted sampling of a policy snapshot, and one row per rule key, target and collection. The rule key and the target
 * are SHA-256 digests; this class never sees rule text and never returns a policy id, so a caller cannot leak one through it.
 *
 * <p>The normal writer is the database trigger beside the rule-history capture, in the transaction that publishes a snapshot
 * (V406 {@code fn_policy_counter_capture}); {@link #record} runs the same SQL function over the stored snapshot, for tests and for a
 * deliberate re-run. The rule key and the marker are computed in SQL from {@code fn_policy_history_rules} (V120), so the key cannot
 * drift from the history key. Reads take the evaluation time as a parameter: nothing here reads the clock.</p>
 */
public final class PolicyCounterSampleRepository {
    /** The audit action and actor the delete guard of V406 admits: the retention pruner only. */
    public static final String PRUNE_ACTION = "policy_counter_sample_prune";
    public static final String PRUNE_ACTOR = "system:policy-counter-sample-retention";
    /** The closed marker set of contract section 3, as the schema checks it. */
    public static final String FIRST_SAMPLE = "FIRST_SAMPLE", CONTINUES = "CONTINUES", HITS_DECREASED = "HITS_DECREASED",
        LAST_HIT_BACKWARDS = "LAST_HIT_BACKWARDS", FIRST_HIT_FORWARD = "FIRST_HIT_FORWARD", REAPPEARED = "REAPPEARED",
        LAST_HIT_IN_FUTURE = "LAST_HIT_IN_FUTURE";
    public static final List<String> MARKERS = List.of(FIRST_SAMPLE, CONTINUES, HITS_DECREASED, LAST_HIT_BACKWARDS,
        FIRST_HIT_FORWARD, REAPPEARED, LAST_HIT_IN_FUTURE);

    /** One collection header; {@code evidenceAt} and {@code targetsExpected} are null when nothing was sampled. */
    public record Header(long collectionId, Instant snapshotCollectedAt, Instant evidenceAt, Instant recordedAt, String outcome,
            String reason, Integer targetsExpected, int sampleCount) {}

    /** One sample of one rule key and target; the digests are lower-case hex of the stored 32 bytes. */
    public record Sample(String targetRef, Instant evidenceAt, long hits, Instant lastHit, Instant firstHit, String marker, long collectionId) {}

    /** What one collection removal took out. */
    public record Removed(int samples, int collections) {}

    private final TransactionBoundary transactions;
    public PolicyCounterSampleRepository(TransactionBoundary transactions) { this.transactions = Objects.requireNonNull(transactions, "transactions"); }

    /**
     * Records one collection from the stored snapshot of the policy, exactly as the publishing trigger does, and returns its collection
     * id; empty when the policy has no stored snapshot, is not a Check Point policy, or the same collection was already recorded.
     * Runs in an audited transaction because the tables' statement audit needs the context.
     */
    public Optional<Long> record(String policyId, String actor, String action) {
        return new AuditedTransactionBoundary(transactions).inTransaction(actor, action, db ->
            db.fetch("select fn_policy_counter_record(policy_id, metadata, snapshot, collected_at) as id from policy_snapshot where policy_id = {0}", policyId)
                .stream().findFirst().map(row -> row.get("id", Long.class)));
    }

    /** The collection headers of one policy recorded at or after {@code notBefore}, oldest first (collection order). */
    public List<Header> headers(String policyId, Instant notBefore) {
        return transactions.inTransaction(db -> db.fetch("select collection_id, snapshot_collected_at, evidence_at, recorded_at, outcome, reason, "
                + "targets_expected, sample_count from policy_counter_collection where policy_id = {0} and recorded_at >= {1}::timestamptz "
                + "order by collection_id", policyId, notBefore.toString())
            .map(row -> new Header(row.get("collection_id", Long.class), instant(row.get("snapshot_collected_at", OffsetDateTime.class)),
                instant(row.get("evidence_at", OffsetDateTime.class)), instant(row.get("recorded_at", OffsetDateTime.class)),
                row.get("outcome", String.class), row.get("reason", String.class),
                row.get("targets_expected", Integer.class), row.get("sample_count", Integer.class))));
    }

    /**
     * The samples of the given rule key digests (lower-case hex of the 32 bytes) of one policy, keyed by digest, each list ordered by
     * target and evidence time. Samples whose collection was recorded before {@code notBefore} are not returned, even when the pruner
     * has not removed them yet (the read side is retention-exact).
     */
    public Map<String, List<Sample>> samples(String policyId, Collection<String> ruleKeyDigestsHex, Instant notBefore) {
        if (ruleKeyDigestsHex.isEmpty()) return Map.of();
        String[] digests = ruleKeyDigestsHex.toArray(String[]::new);
        return transactions.inTransaction(db -> {
            var result = new LinkedHashMap<String, List<Sample>>();
            db.fetch("select encode(s.rule_key, 'hex') as rule_key, encode(s.target_ref, 'hex') as target_ref, s.evidence_at, s.hits, s.last_hit, "
                    + "s.first_hit, s.marker, s.collection_id from policy_counter_sample s "
                    + "join policy_counter_collection c on c.collection_id = s.collection_id "
                    + "where s.policy_id = {0} and s.rule_key = any(array(select decode(d, 'hex') from unnest({1}::text[]) d)) "
                    + "and c.recorded_at >= {2}::timestamptz order by s.rule_key, s.target_ref, s.evidence_at",
                    policyId, (Object) digests, notBefore.toString())
                .forEach(row -> result.computeIfAbsent(row.get("rule_key", String.class), k -> new ArrayList<>()).add(new Sample(
                    row.get("target_ref", String.class), instant(row.get("evidence_at", OffsetDateTime.class)), row.get("hits", Long.class),
                    instant(row.get("last_hit", OffsetDateTime.class)), instant(row.get("first_hit", OffsetDateTime.class)),
                    row.get("marker", String.class), row.get("collection_id", Long.class))));
            return result;
        });
    }

    /**
     * Rule key digests (lower-case hex) whose hit count rose between two consecutive samples of one target, both taken inside
     * {@code [from, to)}, the later one marked {@link #CONTINUES} (a reset or a gap in the series proves nothing).
     */
    public Set<String> increasedRuleKeys(String policyId, Instant from, Instant to) {
        return transactions.inTransaction(db -> new LinkedHashSet<>(db.fetch("select distinct encode(rule_key, 'hex') as rule_key from ("
                + "select s.rule_key, s.marker, s.hits, lag(s.hits) over (partition by s.rule_key, s.target_ref order by s.evidence_at) as previous "
                + "from policy_counter_sample s join policy_counter_collection c on c.collection_id = s.collection_id "
                + "where c.policy_id = {0} and c.evidence_at >= {1}::timestamptz and s.policy_id = {0} "
                + "and s.evidence_at >= {1}::timestamptz and s.evidence_at < {2}::timestamptz) x "
                + "where marker = 'CONTINUES' and hits > previous", policyId, from.toString(), to.toString())
            .map(row -> row.get("rule_key", String.class))));
    }

    /** Collection ids recorded before {@code cutoff}, oldest first, at most {@code limit} (the pruner's expired set). */
    public List<Long> expiredCollectionIds(Instant cutoff, int limit) {
        return transactions.inTransaction(db -> db.fetch("select collection_id from policy_counter_collection where recorded_at < {0}::timestamptz "
                + "order by recorded_at, collection_id limit {1}", cutoff.toString(), limit)
            .map(row -> row.get("collection_id", Long.class)));
    }

    /** How many collections were recorded before {@code cutoff} (for the overdue warning of the pruner). */
    public long collectionsBefore(Instant cutoff) {
        return transactions.inTransaction(db -> db.fetch("select count(*) as n from policy_counter_collection where recorded_at < {0}::timestamptz",
            cutoff.toString()).get(0).get("n", Long.class));
    }

    /**
     * Removes one collection older than {@code cutoff}: its samples first, then its row, in one transaction under the pruner's audit
     * context (the only one the delete guard admits). Idempotent: a collection already removed, or not older than the cutoff, removes
     * nothing, so two replicas pruning at once remove each row once.
     */
    public Removed deleteCollection(long collectionId, Instant cutoff) {
        return new AuditedTransactionBoundary(transactions).inTransaction(PRUNE_ACTOR, PRUNE_ACTION, db -> {
            db.execute("set local lock_timeout = '5s'");
            int samples = db.execute("delete from policy_counter_sample where collection_id in "
                + "(select collection_id from policy_counter_collection where collection_id = {0} and recorded_at < {1}::timestamptz)",
                collectionId, cutoff.toString());
            int collections = db.execute("delete from policy_counter_collection where collection_id = {0} and recorded_at < {1}::timestamptz",
                collectionId, cutoff.toString());
            return new Removed(samples, collections);
        });
    }

    private static Instant instant(OffsetDateTime time) { return time == null ? null : time.toInstant(); }
}

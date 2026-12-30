package com.securityexpert.nexus.ui2.persistence.rouledger;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Storage of the rule object usage ledger (docs/design/RULE_OBJECT_USAGE_LEDGER_AMENDMENT_DRAFT_2026_11_30.md, FROZEN,
 * sections 6.3, 10, 11; step L4). Aggregates only (ROU-5): this port has no method that accepts or returns a raw log row,
 * a file, a header or a column mapping. Keys ({@code scope} = the policy id, rule keys, object ids, device ids, gateway log
 * values) are opaque text: they are stored and compared exactly as given and never parsed, trimmed or case-folded
 * (identity law). Every write runs under the one existing action {@code policy_offline_write}, one upload at a time per
 * scope.
 *
 * <p>The day clock is the caller's: {@code today} is the ledger day (installation time zone, D8), never read from the
 * system clock here, so every rule below is testable at its boundary.</p>
 */
public interface RouLedgerRepository {
    /** A day older than this many days is sealed: no re-upload, its daily rows fold into the cumulative rows (6.3). */
    int CORRECTION_WINDOW_DAYS = 35;
    /** Observed value sets are tuple-derived traffic metadata: kept 90 days (PO Q6, D15). The default and the settable ceiling of the value-set window. */
    int VALUE_SET_RETENTION_DAYS = 90;
    /** Cumulative and coverage rows of a removed rule or member, and the registry rows that proved them, outlive removal by this many days (D15). The default of the removal window. */
    int REMOVAL_RETENTION_DAYS = 400;
    /** Smallest settable value-set window: yesterday's value sets are still kept. */
    int MIN_VALUE_SET_RETENTION_DAYS = 1;
    /** Smallest settable removal window: the frozen D1 evidence needs more than 90 days, so a removed rule keeps at least 100. */
    int MIN_REMOVAL_RETENTION_DAYS = 100;
    /** Largest settable removal window: the amendment's one-year-end reasoning (400 days) plus a margin. */
    int MAX_REMOVAL_RETENTION_DAYS = 800;

    /** True when {@code day} is sealed on ledger day {@code today}: older than the correction window. */
    static boolean isSealed(LocalDate day, LocalDate today) {
        return day.isBefore(today.minusDays(CORRECTION_WINDOW_DAYS));
    }

    /** Closed dimension words of a ledger row; {@code RULE} is the rule's own row and has an empty object id. */
    enum Dimension { RULE, SOURCE, DESTINATION, SERVICE, APPLICATION }

    /** The four cells that carry an observed value set. */
    enum Cell { SOURCE, DESTINATION, SERVICE, APPLICATION }

    /** The closed coverage words of amendment section 6.4. */
    enum CoverageWord {
        COVERED, COUNTER_COVERED, PARTIAL_GATEWAYS, NOT_LOGGED, LOG_UNKNOWN, RULE_CHANGED, LOG_COUNTER_MISMATCH, DEGRADED
    }

    /** D11: the snapshot a rule-day was attributed against. */
    enum SnapshotBasis { SNAPSHOT_IN_FORCE, SNAPSHOT_NEAREST }

    /** Closed result words of {@link #putUpload} (6.3). */
    enum UploadOutcome { ACCEPTED, SUPERSEDED, ALREADY_INGESTED, DAY_OVERLAP, DAY_SEALED }

    /**
     * One upload's registry entry. {@code gatewaySet} is the manifest's device ids (the repository sorts them by UTF-8 byte
     * order and removes duplicates: a set has no order; the ids themselves are untouched). {@code digestSha256} is 64
     * lower-case hex characters of the decompressed bytes. {@code invalidByReason} maps a closed reason word to a count.
     * {@code createdAt} null means "now" in the database.
     */
    record Upload(String uploadId, String scope, LocalDate day, List<String> gatewaySet, String variant, String collapsePrefix,
            String queryVersion, String ledgerTimeZone, String digestSha256, Instant createdAt, long rowCount, long attributedCount,
            long unattributableCount, long notInSnapshotCount, Map<String, Long> invalidByReason) {}

    /** One day's aggregate of a rule ({@link Dimension#RULE}, empty object id) or of one object of a rule. */
    record DailyRow(String ruleKey, Dimension dimension, String objectId, long flowCount, Instant firstSeen, Instant lastSeen) {}

    /** The observed value set of one rule cell for one upload, as ciphertext only; {@code sealed} is null exactly when {@code tooDiverse}. */
    record ValueSetRow(String ruleKey, Cell cell, int entryCount, boolean tooDiverse, ObservedValueSetSealer.Sealed sealed) {}

    /** Closed result words of {@link #deleteUpload}. */
    enum DeleteOutcome { DELETED, DAY_SEALED, NOT_FOUND }

    /** What {@link #putUpload} did. */
    record UploadResult(UploadOutcome outcome, String uploadId) {}

    /** A registry row as stored. */
    record StoredUpload(String uploadId, String scope, LocalDate day, List<String> gatewaySet, String variant, String digestSha256,
            String status, long rowCount, long attributedCount, long unattributableCount, long notInSnapshotCount,
            List<String> coveredGateways) {}

    /** One rule or rule-object row of the ledger: folded cumulative rows plus the live daily rows. */
    record UsageRow(String ruleKey, Dimension dimension, String objectId, Instant firstSeen, Instant lastSeen, long flowCount,
            int daysSeen, LocalDate memberSince, LocalDate removedOn, boolean memberRemoved) {}

    /** One rule-day coverage word. */
    record CoverageRow(String ruleKey, LocalDate day, CoverageWord word, int missingGateways, SnapshotBasis basis) {}

    /**
     * The coverage of one rule key over every stored day, folded in the database: {@code coveredDays} = distinct days with word
     * {@code COVERED} (the only word that counts, 6.8), the first and last day with any coverage row, and the word of the latest day.
     */
    record CoverageSummaryRow(String ruleKey, int coveredDays, LocalDate firstDay, LocalDate lastDay, CoverageWord latestWord) {}

    /** A stored value set row (ciphertext); opened only by {@link ObservedValueSetSealer}. */
    record StoredValueSet(String uploadId, String ruleKey, Cell cell, int entryCount, boolean tooDiverse,
            ObservedValueSetSealer.Sealed sealed, Instant createdAt) {}

    /** A confirmed gateway alias (D7). */
    record GatewayAlias(String aliasId, String scope, String logValue, String deviceId, String confirmedBy, Instant confirmedAt) {}

    /** One registry row for the summary read: the opaque upload id, the counts of an upload and the number of gateways it covered; no digest, no gateway id. */
    record UploadSummary(String uploadId, LocalDate day, String variant, String status, Instant createdAt, int gatewayCount, long rowCount,
            long attributedCount, long unattributableCount, long notInSnapshotCount, Map<String, Long> invalidByReason) {}

    /** One rule of the ledger as recorded by {@link #recordRule}: the key, whether it is a name-fallback key, and its dates. */
    record RuleRecord(String ruleKey, boolean identityFallback, LocalDate addedOn, LocalDate removedOn) {}

    /** One member of a rule: a (rule, dimension, object) triple. */
    record MemberFact(String ruleKey, Dimension dimension, String objectId) {}

    /** What one fold pass did. */
    record FoldResult(int scopes, int uploadsSealed, long usageRowsFolded, long dailyRowsDeleted) {}

    /** What one retention pass deleted. */
    record RetentionResult(long valueSets, long cumulativeRows, long coverageRows, long ruleRows, long uploads) {}

    // ---- uploads (6.3)

    /**
     * Records one accepted upload with its daily rows and value sets in one transaction, serialized per scope.
     * Same day, same gateway set and variant: an identical digest is {@link UploadOutcome#ALREADY_INGESTED} (nothing
     * changes); another digest replaces the old upload exactly (its registry row, daily rows and value sets go, the new
     * ones come: {@link UploadOutcome#SUPERSEDED}), so a re-upload never double counts (D2). Same day with an overlapping
     * but different gateway set (or the same set under the other variant): {@link UploadOutcome#DAY_OVERLAP}, nothing
     * written. A sealed day: {@link UploadOutcome#DAY_SEALED}, nothing written. The uploader of the registry row is
     * {@code actor}.
     */
    default UploadResult putUpload(String actor, Upload upload, List<DailyRow> daily, List<ValueSetRow> valueSets, LocalDate today) {
        return putUpload(actor, upload, List.of(), daily, valueSets, today);
    }

    /**
     * As {@link #putUpload(String, Upload, List, List, LocalDate)}, and stores {@code coveredGateways}: the device ids the
     * day's log rows resolved to ({@code RouLedgerDayCoverage.Result#coveredGateways}). An empty list covers no gateway.
     */
    UploadResult putUpload(String actor, Upload upload, List<String> coveredGateways, List<DailyRow> daily,
            List<ValueSetRow> valueSets, LocalDate today);

    /**
     * Deletes one upload of a scope in one transaction, serialized per scope with {@link #putUpload}: its registry row, its daily rows,
     * its value sets and the coverage rows of its day (a coverage word was derived from the day's uploads; the caller recomputes the day
     * when other uploads of it remain). Nothing else is recomputed, and the cumulative rows folded for older days are never touched.
     * {@link DeleteOutcome#DAY_SEALED}: the upload is sealed or its day is past the correction window on {@code today}; nothing changes
     * (its daily rows are folded and cannot be taken back out). {@link DeleteOutcome#NOT_FOUND}: the scope holds no such upload; nothing
     * changes. The audited action is the one of {@link #putUpload}, with {@code actor}.
     */
    DeleteOutcome deleteUpload(String actor, String scope, String uploadId, LocalDate today);

    /** The registry rows of one scope and day (several when disjoint gateway sets were uploaded). */
    List<StoredUpload> uploadsOfDay(String scope, LocalDate day);

    /** The rule keys with at least one daily row in the day's live uploads (ledger step L11); a sealed day has none left. */
    Set<String> ruleKeysWithRows(String scope, LocalDate day);

    /** Every registry row of one scope, newest day first, as counts only (the summary read). */
    List<UploadSummary> uploadSummaries(String scope);

    /** The registry rows of one scope whose day is {@code from} or later, newest day first (the gateway day calendar read; the gateway set is what it needs). */
    List<StoredUpload> uploadsSince(String scope, LocalDate from);

    // ---- rule and member identity (7.4)

    /** Every rule recorded for the scope, removed ones included. */
    List<RuleRecord> rules(String scope);

    /** {@link #recordRule} for many rules in one call; each rule's {@code addedOn} is used and {@code removedOn} ignored. An implementation may run them in one transaction. */
    default void recordRules(String actor, String scope, List<RuleRecord> rules) {
        for (RuleRecord rule : rules) recordRule(actor, scope, rule.ruleKey(), rule.identityFallback(), rule.addedOn());
    }

    /** {@link #markRuleRemoved} for many rules in one call; an implementation may run them in one transaction. */
    default void markRulesRemoved(String actor, String scope, List<String> ruleKeys, LocalDate removedOn) {
        for (String key : ruleKeys) markRuleRemoved(actor, scope, key, removedOn);
    }

    /** {@link #recordMember} for many members in one call; an implementation may run them in one transaction. */
    default void recordMembers(String actor, String scope, List<MemberFact> members, LocalDate since) {
        for (MemberFact member : members) recordMember(actor, scope, member.ruleKey(), member.dimension(), member.objectId(), since);
    }

    /** {@link #markMemberRemoved} for many members in one call; an implementation may run them in one transaction. */
    default void markMembersRemoved(String actor, String scope, List<MemberFact> members, LocalDate removedOn) {
        for (MemberFact member : members) markMemberRemoved(actor, scope, member.ruleKey(), member.dimension(), member.objectId(), removedOn);
    }

    /** Records a rule key as part of the ledger (idempotent; a removed rule that reappears under the same key is reopened). */
    void recordRule(String actor, String scope, String ruleKey, boolean identityFallback, LocalDate addedOn);

    /** Marks a rule removed from the policy on {@code removedOn}; its history stays read-only and starts the 400-day retention. */
    void markRuleRemoved(String actor, String scope, String ruleKey, LocalDate removedOn);

    /** A member (rule x object) entered the rule on {@code since}; a re-added member restarts memberSince and keeps its last seen (ROU-L7). */
    void recordMember(String actor, String scope, String ruleKey, Dimension dimension, String objectId, LocalDate since);

    /** A member left the rule on {@code removedOn}; the row and its history are kept (7.4). */
    void markMemberRemoved(String actor, String scope, String ruleKey, Dimension dimension, String objectId, LocalDate removedOn);

    // ---- coverage (6.4)

    /** Replaces every coverage row of one scope and day exactly with {@code rows}. */
    void replaceCoverage(String actor, String scope, LocalDate day, List<CoverageRow> rows);

    /** The coverage rows of one rule, oldest day first; a null {@code ruleKey} reads every rule of the scope in one read (ordered by rule key, then day). */
    List<CoverageRow> coverage(String scope, String ruleKey);

    /** One row per rule key of the scope that has any coverage row, from one grouped read (the readiness roll-up); a key with no coverage row is absent. */
    List<CoverageSummaryRow> coverageSummary(String scope);

    // ---- reads

    /** Cumulative = folded rows + live daily rows, merged per (rule, dimension, object); {@code ruleKey} null reads the whole scope. */
    List<UsageRow> usage(String scope, String ruleKey);

    List<StoredValueSet> valueSets(String scope, String ruleKey);

    // ---- fold and retention (10, 11)

    /** Folds the daily rows of every sealed live upload into the cumulative rows and deletes them; idempotent. */
    default FoldResult fold(String actor, LocalDate today) {
        return fold(actor, today, null);
    }

    /** As {@link #fold(String, LocalDate)}, limited to one scope when {@code onlyScope} is not null. */
    FoldResult fold(String actor, LocalDate today, String onlyScope);

    /**
     * Deletes what section 11 lets go: value sets {@code valueSetDays} days after creation; cumulative, coverage, rule and registry
     * rows {@code removalDays} days after removal (defaults {@link #VALUE_SET_RETENTION_DAYS} and {@link #REMOVAL_RETENTION_DAYS};
     * the windows are operator settings and the caller passes them, so no clock and no setting is read in here). A window below 1
     * day is refused with {@link IllegalArgumentException}; the settable bounds are the caller's. Limited to one scope when
     * {@code onlyScope} is not null.
     */
    RetentionResult retain(String actor, Instant now, LocalDate today, int valueSetDays, int removalDays, String onlyScope);

    /** Deletes the observed value sets of one scope on demand (PO Q6). Returns the rows deleted. */
    long deleteValueSets(String actor, String scope);

    /** How many observed value sets one scope holds: a read-only {@code count(*)}; a sealed value is never opened. */
    long countValueSets(String scope);

    /** Deletes everything the ledger holds for a scope (the policy was deleted). */
    void deleteScope(String actor, String scope);

    // ---- gateway aliases (D7)

    /** Stores one confirmation; {@code logValue} exactly as the log writes it. A second confirmation of the same value in a scope is refused by the database. */
    void putAlias(String actor, GatewayAlias alias);

    boolean deleteAlias(String actor, String aliasId);

    /** Exact-equality lookup of a stored log value: no trim, no case fold, no other normalization. */
    Optional<String> resolveAlias(String scope, String logValue);

    List<GatewayAlias> aliases(String scope);
}

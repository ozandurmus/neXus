package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Policy Insights S4 insight counts (V411; docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_2026_12_16.md, FROZEN -- PO APPROVED
 * 2026-12-17). Two write-once tables: a header per package, collection, threshold set and definition version, and its count rows. Counts
 * and closed words only: the vocabularies below are the schema's CHECK lists, word for word ({@code PolicyInsightCountsSchemaTest}).
 *
 * <p>Reads never touch a snapshot document: the due list and the package read take {@code policy_snapshot.metadata} and
 * {@code collected_at} only. Nothing here reads the clock; the evidence time of every row is the collection's own time.</p>
 */
public final class PolicyInsightCountRepository {
    /** The audit action and actor of the writer (PolicyInsightCountWriter). */
    public static final String WRITE_ACTION = "policy_insight_count_write";
    public static final String WRITE_ACTOR = "system:policy-insight-count-writer";

    public static final String COUNTED = "COUNTED", NOT_COUNTED = "NOT_COUNTED";
    public static final String COLLECTION_INCOMPLETE = "COLLECTION_INCOMPLETE", ENGINE_FAILED = "ENGINE_FAILED";
    public static final List<String> COUNT_STATES = List.of(COUNTED, NOT_COUNTED);
    public static final List<String> NOT_COUNTED_REASONS = List.of(COLLECTION_INCOMPLETE, ENGINE_FAILED);
    public static final List<String> VENDORS = List.of("CP", "PAN");

    public static final String TYPE_TOTAL = "TYPE_TOTAL", FINDING = "FINDING", NOT_EVALUABLE = "NOT_EVALUABLE", ADVISORY = "ADVISORY";
    public static final List<String> ROW_KINDS = List.of(TYPE_TOTAL, FINDING, NOT_EVALUABLE, ADVISORY);
    public static final String NONE = "NONE";
    public static final List<String> INSIGHT_TYPES = List.of("I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11", "I12", "I13", "I14", NONE);
    public static final List<String> GRADES = List.of("PROVEN", "SUPPORTED", "INDICATED", "NOT_ESTABLISHED", "NOT_EVALUABLE", NONE);
    public static final String EXPIRED = "EXPIRED", EXPIRING = "EXPIRING", SCHEDULE_UNKNOWN = "SCHEDULE_UNKNOWN", REDUNDANT = "REDUNDANT",
        CONFLICT = "CONFLICT", PARTIAL = "PARTIAL", OLD_LAST_HIT = "OLD_LAST_HIT", ZERO_HITS = "ZERO_HITS";
    public static final List<String> SUB_KINDS = List.of(NONE, EXPIRED, EXPIRING, SCHEDULE_UNKNOWN, REDUNDANT, CONFLICT, PARTIAL, OLD_LAST_HIT, ZERO_HITS);
    /** An engine sentence no code names: still counted, never dropped (fail closed). */
    public static final String UNLISTED = "UNLISTED";
    /** The closed reason codes of NOT_EVALUABLE and ADVISORY rows (contract U3: one constant, enumerated from source by the build). */
    public static final List<String> REASONS = List.of(NONE, UNLISTED,
        "I6_PERMISSIVENESS_UNKNOWN", "LEDGER_UNREADABLE", "LEDGER_EMPTY", "RULE_KEY_MISSING",
        "UNDER_OBSERVATION", "TOO_DIVERSE", "TOO_DIVERSE_TO_REPLACE", "CELL_NOT_RESOLVED",
        "VALUE_SET_UNREADABLE", "LEDGER_OBJECT_NOT_EVALUATED_PAN", "HITS_NOT_COLLECTED",
        "HITS_TARGET_MISSING", "OBJECT_INVENTORY_NOT_COLLECTED", "OBJECTS_NOT_COMPARABLE",
        "PAN_SCOPE_FAILED", "PAN_SCOPE_OLDER_RUN", "PAN_NO_SNAPSHOT", "PAN_SNAPSHOT_INCOMPLETE",
        "PAN_AMBIGUOUS", "PAN_PRECEDENCE", "PAN_DYNAMIC_OBJECT", "PAN_DYNAMIC_GROUP",
        "UNSUPPORTED_RULEBASE", "SNAPSHOT_INCOMPLETE", "ORDER_UNPROVEN", "NOT_RESOLVED", "OPAQUE",
        "ANALYSIS_BUDGET", "SHADOW_NOT_READABLE",
        "POLICY_HITS_UNAVAILABLE", "POLICY_DB_INVENTORY_WRITE_FAILED", "NAT_PART_UNKNOWN");
    public static final String SCOPE_RULES = "RULES", SCOPE_OBJECTS = "OBJECTS", SCOPE_PACKAGE = "PACKAGE";
    public static final List<String> SCOPES = List.of(NONE, SCOPE_RULES, SCOPE_OBJECTS, SCOPE_PACKAGE);

    /** One stored CP/PAN package as the due list and the package read see it: opaque refs, vendor and the current collection time. */
    public record PackageRef(String policyId, Instant collectedAt, String vendor, String sourceId, String containerId) {}

    /** The rule counts by rulebase ({@code PolicySnapshot.RuleCounts}) and the card denominators; never a mixed total. */
    public record Facts(int rulesAccess, int rulesInlineLayer, int rulesNat, int rulesOther, int rulesInheritedAccess, int rulesInheritedNat,
            int securityRulesEnabled, int disabledRules, int outsideSecurityRules, int hitsCollected, int hitsMissing) {}

    /**
     * One header. {@code facts} and {@code ledgerDay} are null exactly when {@code countState} is NOT_COUNTED; {@code id} is null before it
     * is written.
     */
    public record Header(Long id, String policyId, Instant snapshotCollectedAt, String sourceId, String containerId, String vendor,
            String countState, String notCountedReason, int unusedDays, int expiringHorizonDays, LocalDate ledgerDay, int definitionVersion,
            Facts facts) {}

    /** One count row of a header; {@code itemCount} null only for a package-wide TYPE_TOTAL or NOT_EVALUABLE row. */
    public record CountRow(String rowKind, String insightType, String evidenceGrade, String subKind, String reason, String scope, Integer itemCount) {}

    /** What one write did. */
    public enum Written { WRITTEN, ALREADY_COUNTED, SNAPSHOT_CHANGED }

    private final TransactionBoundary transactions;

    public PolicyInsightCountRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    /**
     * The CP and PAN packages whose current collection has no header for the given thresholds and definition version, oldest collection
     * first. Reads {@code policy_snapshot.metadata} and {@code collected_at} only (never the document) plus one indexed lookup per row;
     * a steady fleet returns no row.
     */
    public List<PackageRef> due(int unusedDays, int expiringHorizonDays, int definitionVersion) {
        return transactions.inTransaction(db -> db.fetch("select s.policy_id, s.collected_at, s.metadata->>'vendor' as vendor, "
                + "s.metadata->>'sourceId' as source_id, s.metadata->>'containerId' as container_id from policy_snapshot s "
                + "where s.metadata->>'vendor' in ('CP', 'PAN') and not exists (select 1 from policy_insight_count_collection c "
                + "where c.policy_id = s.policy_id and c.snapshot_collected_at = s.collected_at and c.unused_days = {0} "
                + "and c.expiring_horizon_days = {1} and c.definition_version = {2}) order by s.collected_at, s.policy_id",
                unusedDays, expiringHorizonDays, (short) definitionVersion)
            .map(row -> new PackageRef(row.get("policy_id", String.class), instant(row.get("collected_at", OffsetDateTime.class)),
                row.get("vendor", String.class), row.get("source_id", String.class), row.get("container_id", String.class))));
    }

    /** The stored package (metadata and collection time only), any vendor; empty when no snapshot row exists. */
    public Optional<PackageRef> packageRef(String policyId) {
        return transactions.inTransaction(db -> db.fetch("select policy_id, collected_at, metadata->>'vendor' as vendor, "
                + "metadata->>'sourceId' as source_id, metadata->>'containerId' as container_id from policy_snapshot where policy_id = {0}", policyId)
            .stream().findFirst().map(row -> new PackageRef(row.get("policy_id", String.class), instant(row.get("collected_at", OffsetDateTime.class)),
                row.get("vendor", String.class), row.get("source_id", String.class), row.get("container_id", String.class))));
    }

    /**
     * Writes one header and its rows in one audited transaction, all or nothing. The package's stored row must still be the counted
     * collection (locked for the transaction): a snapshot replaced or deleted meanwhile writes nothing ({@link Written#SNAPSHOT_CHANGED})
     * and the newer collection is counted on a later tick. A second writer of the same key writes nothing ({@link Written#ALREADY_COUNTED}).
     */
    public Written write(Header header, List<CountRow> rows) {
        Objects.requireNonNull(header, "header");
        List<CountRow> counted = rows == null ? List.of() : List.copyOf(rows);
        if (NOT_COUNTED.equals(header.countState()) && !counted.isEmpty()) throw new IllegalArgumentException("a NOT_COUNTED header has no rows");
        return new AuditedTransactionBoundary(transactions).inTransaction(WRITE_ACTOR, WRITE_ACTION, db -> {
            boolean current = !db.fetch("select 1 from policy_snapshot where policy_id = {0} and collected_at = {1}::timestamptz for share",
                header.policyId(), header.snapshotCollectedAt().toString()).isEmpty();
            if (!current) return Written.SNAPSHOT_CHANGED;
            var f = header.facts();
            var id = db.fetch("insert into policy_insight_count_collection(policy_id, snapshot_collected_at, source_id, container_id, vendor, count_state, "
                    + "not_counted_reason, unused_days, expiring_horizon_days, ledger_day, definition_version, rules_access, rules_inline_layer, rules_nat, "
                    + "rules_other, rules_inherited_access, rules_inherited_nat, security_rules_enabled, disabled_rules, outside_security_rules, "
                    + "hits_collected, hits_missing) values ({0}, {1}::timestamptz, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}::date, {10}, {11}, {12}, {13}, "
                    + "{14}, {15}, {16}, {17}, {18}, {19}, {20}, {21}) on conflict on constraint policy_insight_count_collection_key do nothing "
                    + "returning count_collection_id",
                    header.policyId(), header.snapshotCollectedAt().toString(), header.sourceId(), header.containerId(), header.vendor(),
                    header.countState(), header.notCountedReason(), header.unusedDays(), header.expiringHorizonDays(),
                    header.ledgerDay() == null ? null : header.ledgerDay().toString(), (short) header.definitionVersion(),
                    f == null ? null : f.rulesAccess(), f == null ? null : f.rulesInlineLayer(), f == null ? null : f.rulesNat(),
                    f == null ? null : f.rulesOther(), f == null ? null : f.rulesInheritedAccess(), f == null ? null : f.rulesInheritedNat(),
                    f == null ? null : f.securityRulesEnabled(), f == null ? null : f.disabledRules(), f == null ? null : f.outsideSecurityRules(),
                    f == null ? null : f.hitsCollected(), f == null ? null : f.hitsMissing())
                .stream().findFirst().map(row -> row.get("count_collection_id", Long.class));
            if (id.isEmpty()) return Written.ALREADY_COUNTED;
            if (!counted.isEmpty()) {
                int n = counted.size();
                String[] kinds = new String[n], types = new String[n], grades = new String[n], subKinds = new String[n], reasons = new String[n], scopes = new String[n];
                Integer[] items = new Integer[n];
                for (int i = 0; i < n; i++) {
                    var r = counted.get(i);
                    kinds[i] = r.rowKind(); types[i] = r.insightType(); grades[i] = r.evidenceGrade(); subKinds[i] = r.subKind();
                    reasons[i] = r.reason(); scopes[i] = r.scope(); items[i] = r.itemCount();
                }
                db.execute("insert into policy_insight_count(count_collection_id, row_kind, insight_type, evidence_grade, sub_kind, reason, scope, item_count) "
                    + "select {0}, k, t, g, s, r, sc, i from unnest({1}::text[], {2}::text[], {3}::text[], {4}::text[], {5}::text[], {6}::text[], {7}::int[]) "
                    + "as u(k, t, g, s, r, sc, i)", id.get(), kinds, types, grades, subKinds, reasons, scopes, items);
            }
            return Written.WRITTEN;
        });
    }

    /**
     * The headers of one package under one definition version, newest collection first (ties: newest header first), with
     * {@code snapshot_collected_at} strictly before {@code before} when given; at most {@code limit} rows.
     */
    public List<Header> headers(String policyId, int definitionVersion, Instant before, int limit) {
        return transactions.inTransaction(db -> db.fetch(HEADER_COLUMNS + " where policy_id = {0} "
                + "and definition_version = {1} and ({2}::timestamptz is null or snapshot_collected_at < {2}::timestamptz) "
                + "order by snapshot_collected_at desc, count_collection_id desc limit {3}",
                policyId, (short) definitionVersion, before == null ? null : before.toString(), Math.max(0, limit))
            .map(PolicyInsightCountRepository::toHeader));
    }

    /**
     * The newest header of one package under the given thresholds and definition version ({@code countedOnly}: the newest COUNTED one),
     * by collection time then header id; empty when none exists. One indexed read (contract section 10, S5 steps 2 and 3).
     */
    public Optional<Header> newest(String policyId, int definitionVersion, int unusedDays, int expiringHorizonDays, boolean countedOnly) {
        return transactions.inTransaction(db -> db.fetch("select count_collection_id from policy_insight_count_collection where policy_id = {0} "
                + "and definition_version = {1} and unused_days = {2} and expiring_horizon_days = {3} and ({4} = false or count_state = 'COUNTED') "
                + "order by snapshot_collected_at desc, count_collection_id desc limit 1",
                policyId, (short) definitionVersion, unusedDays, expiringHorizonDays, countedOnly)
            .stream().findFirst().map(row -> row.get("count_collection_id", Long.class)))
            .flatMap(id -> header(id));
    }

    /** One header by id. */
    public Optional<Header> header(long countCollectionId) {
        return transactions.inTransaction(db -> db.fetch(HEADER_COLUMNS + " where count_collection_id = {0}", countCollectionId)
            .map(PolicyInsightCountRepository::toHeader)).stream().findFirst();
    }

    private static final String HEADER_COLUMNS = "select count_collection_id, policy_id, snapshot_collected_at, source_id, container_id, vendor, "
        + "count_state, not_counted_reason, unused_days, expiring_horizon_days, ledger_day::text as ledger_day, definition_version, rules_access, "
        + "rules_inline_layer, rules_nat, rules_other, rules_inherited_access, rules_inherited_nat, security_rules_enabled, disabled_rules, "
        + "outside_security_rules, hits_collected, hits_missing from policy_insight_count_collection";

    private static Header toHeader(org.jooq.Record row) {
        Integer access = row.get("rules_access", Integer.class);
        Facts facts = access == null ? null : new Facts(access, row.get("rules_inline_layer", Integer.class), row.get("rules_nat", Integer.class),
            row.get("rules_other", Integer.class), row.get("rules_inherited_access", Integer.class), row.get("rules_inherited_nat", Integer.class),
            row.get("security_rules_enabled", Integer.class), row.get("disabled_rules", Integer.class), row.get("outside_security_rules", Integer.class),
            row.get("hits_collected", Integer.class), row.get("hits_missing", Integer.class));
        String day = row.get("ledger_day", String.class);
        return new Header(row.get("count_collection_id", Long.class), row.get("policy_id", String.class),
            instant(row.get("snapshot_collected_at", OffsetDateTime.class)), row.get("source_id", String.class), row.get("container_id", String.class),
            row.get("vendor", String.class), row.get("count_state", String.class), row.get("not_counted_reason", String.class),
            row.get("unused_days", Integer.class), row.get("expiring_horizon_days", Integer.class), day == null ? null : LocalDate.parse(day),
            row.get("definition_version", Short.class), facts);
    }

    // ------------------------------------------------------------------------------------------------------------------ S5 fleet reads

    /**
     * One stored CP or PAN package for the fleet overview (contract section 10, S5 step 1): the opaque refs, the current collection time
     * and the display names from {@code policy_snapshot.metadata}. Names are raw here; the read projects them through the privacy layer.
     */
    public record FleetPackage(String policyId, Instant collectedAt, String vendor, String sourceId, String containerId,
            String packageName, String containerName, String sourceName) {}

    /** Stored packages of a vendor the counts do not cover, counted per vendor word (null vendor reads "UNKNOWN"). */
    public record NotCovered(String vendor, long packages) {}

    /**
     * S5 step 1: every stored CP and PAN package, from {@code policy_snapshot} {@code policy_id}, {@code collected_at} and the
     * {@code metadata} column only (never the snapshot document), in policy id order. One statement.
     */
    public List<FleetPackage> fleetPackages() {
        return transactions.inTransaction(db -> db.fetch("select policy_id, collected_at, metadata->>'vendor' as vendor, metadata->>'sourceId' as source_id, "
                + "metadata->>'containerId' as container_id, metadata->>'name' as package_name, metadata->>'containerName' as container_name, "
                + "metadata->>'sourceName' as source_name from policy_snapshot where metadata->>'vendor' in ('CP', 'PAN') order by policy_id")
            .map(row -> new FleetPackage(row.get("policy_id", String.class), instant(row.get("collected_at", OffsetDateTime.class)),
                row.get("vendor", String.class), row.get("source_id", String.class), row.get("container_id", String.class),
                row.get("package_name", String.class), row.get("container_name", String.class), row.get("source_name", String.class))));
    }

    /** The stored packages of other vendors, per vendor word: listed as not covered, never as zeros (contract section 10, S5 step 1). One statement. */
    public List<NotCovered> fleetNotCovered() {
        return transactions.inTransaction(db -> db.fetch("select coalesce(metadata->>'vendor', 'UNKNOWN') as vendor, count(*) as n from policy_snapshot "
                + "where coalesce(metadata->>'vendor', '') not in ('CP', 'PAN') group by 1 order by 1")
            .map(row -> new NotCovered(row.get("vendor", String.class), row.get("n", Long.class))));
    }

    /** One stored package of a vendor the counts do not cover, by id: the form a label filter can narrow. */
    public record NotCoveredPackage(String policyId, String vendor) {}

    /** The packages {@link #fleetNotCovered()} counts, one row each, in vendor order. One statement. */
    public List<NotCoveredPackage> fleetNotCoveredPackages() {
        return transactions.inTransaction(db -> db.fetch("select policy_id, coalesce(metadata->>'vendor', 'UNKNOWN') as vendor from policy_snapshot "
                + "where coalesce(metadata->>'vendor', '') not in ('CP', 'PAN') order by 2, 1")
            .map(row -> new NotCoveredPackage(row.get("policy_id", String.class), row.get("vendor", String.class))));
    }

    /**
     * S5 steps 2 and 3: the newest header per package under the given thresholds and definition version ({@code countedOnly}: the newest
     * COUNTED one), by collection time then header id, as {@code DISTINCT ON (policy_id)}. One statement each; keyed by policy id.
     */
    public Map<String, Header> fleetNewest(int definitionVersion, int unusedDays, int expiringHorizonDays, boolean countedOnly) {
        return transactions.inTransaction(db -> {
            Map<String, Header> out = new LinkedHashMap<>();
            db.fetch(HEADER_COLUMNS.replace("select count_collection_id", "select distinct on (policy_id) count_collection_id")
                    + " where definition_version = {0} and unused_days = {1} and expiring_horizon_days = {2} and ({3} = false or count_state = 'COUNTED') "
                    + "order by policy_id, snapshot_collected_at desc, count_collection_id desc",
                    (short) definitionVersion, unusedDays, expiringHorizonDays, countedOnly)
                .forEach(row -> { var h = toHeader(row); out.put(h.policyId(), h); });
            return out;
        });
    }

    /** How many headers of the package exist under other definition versions (a trend never joins them silently). */
    public long headersOfOtherVersions(String policyId, int definitionVersion) {
        return transactions.inTransaction(db -> db.fetch("select count(*) as n from policy_insight_count_collection where policy_id = {0} "
                + "and definition_version <> {1}", policyId, (short) definitionVersion).get(0).get("n", Long.class));
    }

    /** The count rows of the given headers, keyed by header id, each list in key order. */
    public Map<Long, List<CountRow>> rows(Collection<Long> headerIds) {
        if (headerIds.isEmpty()) return Map.of();
        Long[] ids = headerIds.toArray(Long[]::new);
        return transactions.inTransaction(db -> {
            Map<Long, List<CountRow>> out = new LinkedHashMap<>();
            db.fetch("select count_collection_id, row_kind, insight_type, evidence_grade, sub_kind, reason, scope, item_count from policy_insight_count "
                    + "where count_collection_id = any({0}::bigint[]) order by count_collection_id, row_kind, insight_type, evidence_grade, sub_kind, reason, scope",
                    (Object) ids)
                .forEach(row -> out.computeIfAbsent(row.get("count_collection_id", Long.class), k -> new ArrayList<>()).add(new CountRow(
                    row.get("row_kind", String.class), row.get("insight_type", String.class), row.get("evidence_grade", String.class),
                    row.get("sub_kind", String.class), row.get("reason", String.class), row.get("scope", String.class), row.get("item_count", Integer.class))));
            return out;
        });
    }

    private static Instant instant(OffsetDateTime time) { return time == null ? null : time.toInstant(); }
}

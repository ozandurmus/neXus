package com.securityexpert.nexus.ui2.persistence.rouledger;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link RouLedgerRepository} over the V-rou-ledger tables. Every write goes through {@link AuditedTransactionBoundary}
 * with the existing action {@value #ACTION}; the database refuses a write to a ledger table outside that action. Uploads
 * of one scope are serialized by a transaction-level advisory lock, so two uploads of one scope never interleave (one
 * upload at a time). Bulk rows go in as parallel arrays (one statement per {@value #CHUNK} rows), never one statement per
 * row. Keys are bound as given; nothing here trims, folds or parses them.
 */
public final class JooqRouLedgerRepository implements RouLedgerRepository {
    public static final String ACTION = "policy_offline_write";
    static final int CHUNK = 5_000;
    private static final int MAX_FOLD_SCOPES = 200;

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqRouLedgerRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    // ------------------------------------------------------------------------------------------------ uploads

    @Override
    public UploadResult putUpload(String actor, Upload upload, List<String> coveredGateways, List<DailyRow> daily,
            List<ValueSetRow> valueSets, LocalDate today) {
        Objects.requireNonNull(upload, "upload");
        Objects.requireNonNull(coveredGateways, "coveredGateways");
        List<String> gateways = canonicalGatewaySet(upload.gatewaySet());
        List<String> covered = new ArrayList<>(new LinkedHashSet<>(coveredGateways));
        covered.sort(Comparator.comparing((String s) -> s.getBytes(StandardCharsets.UTF_8), Arrays::compareUnsigned));
        for (DailyRow row : daily) {
            if ((row.dimension() == Dimension.RULE) != row.objectId().isEmpty()) {
                throw new IllegalArgumentException("a RULE row has an empty object id and an object row has a non-empty one");
            }
        }
        for (ValueSetRow row : valueSets) {
            if (row.tooDiverse() != (row.sealed() == null)) throw new IllegalArgumentException("a value set is sealed exactly when it is not too diverse");
        }
        if (RouLedgerRepository.isSealed(upload.day(), today)) return new UploadResult(UploadOutcome.DAY_SEALED, upload.uploadId());
        String gatewayArray = textArray(gateways);
        return audited.inTransaction(actor, ACTION, dsl -> {
            lockScope(dsl, upload.scope());
            boolean superseded = false;
            for (Record existing : dsl.fetch("select upload_id, digest_sha256, status, variant, gateway_set = cast({2} as text[]) as same_set, "
                    + "gateway_set && cast({2} as text[]) as overlaps from rou_ledger_upload where scope = {0} and day = {1}",
                    upload.scope(), upload.day(), gatewayArray)) {
                boolean sameSet = Boolean.TRUE.equals(existing.get("same_set", Boolean.class));
                boolean overlaps = Boolean.TRUE.equals(existing.get("overlaps", Boolean.class));
                if (!overlaps) continue;
                if (!sameSet || !upload.variant().equals(existing.get("variant", String.class))) {
                    return new UploadResult(UploadOutcome.DAY_OVERLAP, upload.uploadId());
                }
                if ("SEALED".equals(existing.get("status", String.class))) return new UploadResult(UploadOutcome.DAY_SEALED, upload.uploadId());
                if (upload.digestSha256().equals(existing.get("digest_sha256", String.class))) {
                    return new UploadResult(UploadOutcome.ALREADY_INGESTED, existing.get("upload_id", String.class));
                }
                // Supersede: the old upload's registry row goes, and its daily rows and value sets with it (cascade).
                dsl.execute("delete from rou_ledger_upload where upload_id = {0}", existing.get("upload_id", String.class));
                superseded = true;
            }
            dsl.execute("insert into rou_ledger_upload(upload_id, scope, day, gateway_set, variant, collapse_prefix, query_version, "
                    + "ledger_time_zone, digest_sha256, uploader, created_at, row_count, attributed_count, unattributable_count, "
                    + "not_in_snapshot_count, invalid_by_reason, covered_gateways) values ({0}, {1}, {2}, cast({3} as text[]), {4}, {5}, "
                    + "{6}, {7}, {8}, {9}, coalesce({10}, now()), {11}, {12}, {13}, {14}, cast({15} as jsonb), cast({16} as text[]))",
                    upload.uploadId(), upload.scope(), upload.day(), gatewayArray, upload.variant(), upload.collapsePrefix(),
                    upload.queryVersion(), upload.ledgerTimeZone() == null ? "UTC" : upload.ledgerTimeZone(), upload.digestSha256(), actor,
                    utc(upload.createdAt()), upload.rowCount(), upload.attributedCount(), upload.unattributableCount(),
                    upload.notInSnapshotCount(), invalidJson(upload.invalidByReason()), textArray(covered));
            insertDaily(dsl, upload.uploadId(), daily);
            for (ValueSetRow row : valueSets) {
                dsl.execute("insert into rou_ledger_value_set(upload_id, scope, rule_key, cell, entry_count, too_diverse, sealed_payload, "
                        + "wrapped_data_key, key_id, created_at) values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, coalesce({9}, now()))",
                        upload.uploadId(), upload.scope(), row.ruleKey(), row.cell().name(), row.entryCount(), row.tooDiverse(),
                        row.sealed() == null ? null : row.sealed().payload(), row.sealed() == null ? null : row.sealed().wrappedDataKey(),
                        row.sealed() == null ? null : row.sealed().keyId(), utc(upload.createdAt()));
            }
            return new UploadResult(superseded ? UploadOutcome.SUPERSEDED : UploadOutcome.ACCEPTED, upload.uploadId());
        });
    }

    private static void insertDaily(DSLContext dsl, String uploadId, List<DailyRow> rows) {
        for (int from = 0; from < rows.size(); from += CHUNK) {
            List<DailyRow> chunk = rows.subList(from, Math.min(rows.size(), from + CHUNK));
            dsl.execute("insert into rou_ledger_daily(upload_id, rule_key, dimension, object_id, flow_count, first_seen, last_seen) "
                    + "select {0}, t.rk, t.dim, t.oid, t.fc, t.fs, t.ls from unnest(cast({1} as text[]), cast({2} as text[]), "
                    + "cast({3} as text[]), cast({4} as bigint[]), cast({5} as timestamptz[]), cast({6} as timestamptz[])) "
                    + "as t(rk, dim, oid, fc, fs, ls)", uploadId,
                    textArray(chunk.stream().map(DailyRow::ruleKey).toList()),
                    textArray(chunk.stream().map(r -> r.dimension().name()).toList()),
                    textArray(chunk.stream().map(DailyRow::objectId).toList()),
                    plainArray(chunk.stream().map(r -> Long.toString(r.flowCount())).toList()),
                    textArray(chunk.stream().map(r -> r.firstSeen().toString()).toList()),
                    textArray(chunk.stream().map(r -> r.lastSeen().toString()).toList()));
        }
    }

    @Override
    public DeleteOutcome deleteUpload(String actor, String scope, String uploadId, LocalDate today) {
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(uploadId, "uploadId");
        return audited.inTransaction(actor, ACTION, dsl -> {
            lockScope(dsl, scope);
            Record held = dsl.fetchOne("select day, status from rou_ledger_upload where scope = {0} and upload_id = {1}", scope, uploadId);
            if (held == null) return DeleteOutcome.NOT_FOUND;
            LocalDate day = held.get("day", LocalDate.class);
            if ("SEALED".equals(held.get("status", String.class)) || RouLedgerRepository.isSealed(day, today)) return DeleteOutcome.DAY_SEALED;
            // The daily rows and the value sets of the upload go with its registry row (ON DELETE CASCADE); the day's coverage words
            // were derived from the day's uploads and are removed so that no word outlives the evidence it rested on.
            dsl.execute("delete from rou_ledger_upload where scope = {0} and upload_id = {1}", scope, uploadId);
            dsl.execute("delete from rou_ledger_coverage where scope = {0} and day = {1}", scope, day);
            return DeleteOutcome.DELETED;
        });
    }

    @Override
    public List<StoredUpload> uploadsOfDay(String scope, LocalDate day) {
        return transactions.inTransaction(dsl -> dsl.fetch("select upload_id, scope, day, array_to_string(gateway_set, E'\\u001f') as gateways, "
                + "variant, digest_sha256, status, row_count, attributed_count, unattributable_count, not_in_snapshot_count, "
                + "array_to_string(covered_gateways, E'\\u001f') as covered "
                + "from rou_ledger_upload where scope = {0} and day = {1} order by upload_id", scope, day).map(r -> new StoredUpload(
                r.get("upload_id", String.class), r.get("scope", String.class), r.get("day", LocalDate.class),
                Arrays.asList(r.get("gateways", String.class).split("\u001f", -1)), r.get("variant", String.class),
                r.get("digest_sha256", String.class), r.get("status", String.class), r.get("row_count", Long.class),
                r.get("attributed_count", Long.class), r.get("unattributable_count", Long.class), r.get("not_in_snapshot_count", Long.class),
                splitOrEmpty(r.get("covered", String.class)))));
    }

    @Override
    public Set<String> ruleKeysWithRows(String scope, LocalDate day) {
        return transactions.inTransaction(dsl -> new LinkedHashSet<>(dsl.fetch("select distinct d.rule_key from rou_ledger_daily d "
                + "join rou_ledger_upload u on u.upload_id = d.upload_id where u.scope = {0} and u.day = {1}", scope, day)
            .map(r -> r.get("rule_key", String.class))));
    }

    private static List<String> splitOrEmpty(String joined) {
        return joined == null || joined.isEmpty() ? List.of() : Arrays.asList(joined.split("\u001f", -1));
    }

    @Override
    public List<StoredUpload> uploadsSince(String scope, LocalDate from) {
        return transactions.inTransaction(dsl -> dsl.fetch("select upload_id, scope, day, array_to_string(gateway_set, E'\\u001f') as gateways, "
                + "variant, digest_sha256, status, row_count, attributed_count, unattributable_count, not_in_snapshot_count, "
                + "array_to_string(covered_gateways, E'\\u001f') as covered "
                + "from rou_ledger_upload where scope = {0} and day >= {1} order by day desc, upload_id", scope, from).map(r -> new StoredUpload(
                r.get("upload_id", String.class), r.get("scope", String.class), r.get("day", LocalDate.class),
                gateways(r.get("gateways", String.class)), r.get("variant", String.class),
                r.get("digest_sha256", String.class), r.get("status", String.class), r.get("row_count", Long.class),
                r.get("attributed_count", Long.class), r.get("unattributable_count", Long.class), r.get("not_in_snapshot_count", Long.class),
                splitOrEmpty(r.get("covered", String.class)))));
    }

    private static List<String> gateways(String joined) {
        return joined == null || joined.isEmpty() ? List.of() : Arrays.asList(joined.split("\u001f", -1));
    }

    @Override
    public List<UploadSummary> uploadSummaries(String scope) {
        return transactions.inTransaction(dsl -> dsl.fetch("select upload_id, day, variant, status, created_at, cardinality(gateway_set) as gateways, row_count, "
                + "attributed_count, unattributable_count, not_in_snapshot_count, cast(invalid_by_reason as text) as invalid "
                + "from rou_ledger_upload where scope = {0} order by day desc, created_at desc, upload_id", scope).map(r -> new UploadSummary(
                r.get("upload_id", String.class), r.get("day", LocalDate.class), r.get("variant", String.class), r.get("status", String.class), instant(r, "created_at"),
                r.get("gateways", Integer.class), r.get("row_count", Long.class), r.get("attributed_count", Long.class),
                r.get("unattributable_count", Long.class), r.get("not_in_snapshot_count", Long.class), parseInvalid(r.get("invalid", String.class)))));
    }

    /** The closed-word counts of the invalid_by_reason column: a flat object of {@code "WORD": count} pairs written by {@link #invalidJson}. */
    private static Map<String, Long> parseInvalid(String json) {
        Map<String, Long> out = new TreeMap<>();
        if (json == null) return out;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"([A-Z0-9_]+)\"\\s*:\\s*([0-9]+)").matcher(json);
        while (m.find()) out.put(m.group(1), Long.parseLong(m.group(2)));
        return out;
    }

    @Override
    public List<RuleRecord> rules(String scope) {
        return transactions.inTransaction(dsl -> dsl.fetch("select rule_key, identity_fallback, added_on, removed_on from rou_ledger_rule "
                + "where scope = {0} order by rule_key", scope).map(r -> new RuleRecord(r.get("rule_key", String.class),
                Boolean.TRUE.equals(r.get("identity_fallback", Boolean.class)), r.get("added_on", LocalDate.class), r.get("removed_on", LocalDate.class))));
    }

    @Override
    public void recordRules(String actor, String scope, List<RuleRecord> rules) {
        if (rules.isEmpty()) return;
        audited.inTransaction(actor, ACTION, dsl -> {
            for (RuleRecord r : rules) {
                dsl.execute("insert into rou_ledger_rule(scope, rule_key, identity_fallback, added_on) "
                        + "values ({0}, {1}, {2}, {3}) on conflict (scope, rule_key) do update set removed_on = null "
                        + "where rou_ledger_rule.removed_on is not null", scope, r.ruleKey(), r.identityFallback(), r.addedOn());
            }
            return null;
        });
    }

    @Override
    public void markRulesRemoved(String actor, String scope, List<String> ruleKeys, LocalDate removedOn) {
        if (ruleKeys.isEmpty()) return;
        audited.inTransaction(actor, ACTION, dsl -> {
            for (String key : ruleKeys) {
                dsl.execute("update rou_ledger_rule set removed_on = greatest({2}, added_on) "
                        + "where scope = {0} and rule_key = {1} and removed_on is null", scope, key, removedOn);
            }
            return null;
        });
    }

    @Override
    public void recordMembers(String actor, String scope, List<MemberFact> members, LocalDate since) {
        if (members.isEmpty()) return;
        for (MemberFact member : members) requireObject(member.dimension(), member.objectId());
        audited.inTransaction(actor, ACTION, dsl -> {
            for (MemberFact m : members) {
                dsl.execute("insert into rou_ledger_cumulative(scope, rule_key, dimension, object_id, member_since) "
                        + "values ({0}, {1}, {2}, {3}, {4}) on conflict (scope, rule_key, dimension, object_id) do update "
                        + "set member_since = excluded.member_since, state = 'ACTIVE', removed_on = null "
                        + "where rou_ledger_cumulative.state = 'MEMBER_REMOVED'", scope, m.ruleKey(), m.dimension().name(), m.objectId(), since);
            }
            return null;
        });
    }

    @Override
    public void markMembersRemoved(String actor, String scope, List<MemberFact> members, LocalDate removedOn) {
        if (members.isEmpty()) return;
        for (MemberFact member : members) requireObject(member.dimension(), member.objectId());
        audited.inTransaction(actor, ACTION, dsl -> {
            for (MemberFact m : members) {
                dsl.execute("update rou_ledger_cumulative set state = 'MEMBER_REMOVED', removed_on = {4} "
                        + "where scope = {0} and rule_key = {1} and dimension = {2} and object_id = {3} and state = 'ACTIVE'",
                        scope, m.ruleKey(), m.dimension().name(), m.objectId(), removedOn);
            }
            return null;
        });
    }

    // ------------------------------------------------------------------------------------------------ identity

    @Override
    public void recordRule(String actor, String scope, String ruleKey, boolean identityFallback, LocalDate addedOn) {
        audited.inTransaction(actor, ACTION, dsl -> dsl.execute("insert into rou_ledger_rule(scope, rule_key, identity_fallback, added_on) "
                + "values ({0}, {1}, {2}, {3}) on conflict (scope, rule_key) do update set removed_on = null "
                + "where rou_ledger_rule.removed_on is not null", scope, ruleKey, identityFallback, addedOn));
    }

    @Override
    public void markRuleRemoved(String actor, String scope, String ruleKey, LocalDate removedOn) {
        audited.inTransaction(actor, ACTION, dsl -> dsl.execute("update rou_ledger_rule set removed_on = {2} "
                + "where scope = {0} and rule_key = {1} and removed_on is null", scope, ruleKey, removedOn));
    }

    @Override
    public void recordMember(String actor, String scope, String ruleKey, Dimension dimension, String objectId, LocalDate since) {
        requireObject(dimension, objectId);
        audited.inTransaction(actor, ACTION, dsl -> dsl.execute("insert into rou_ledger_cumulative(scope, rule_key, dimension, object_id, member_since) "
                + "values ({0}, {1}, {2}, {3}, {4}) on conflict (scope, rule_key, dimension, object_id) do update "
                + "set member_since = excluded.member_since, state = 'ACTIVE', removed_on = null "
                + "where rou_ledger_cumulative.state = 'MEMBER_REMOVED'", scope, ruleKey, dimension.name(), objectId, since));
    }

    @Override
    public void markMemberRemoved(String actor, String scope, String ruleKey, Dimension dimension, String objectId, LocalDate removedOn) {
        requireObject(dimension, objectId);
        audited.inTransaction(actor, ACTION, dsl -> dsl.execute("update rou_ledger_cumulative set state = 'MEMBER_REMOVED', removed_on = {4} "
                + "where scope = {0} and rule_key = {1} and dimension = {2} and object_id = {3} and state = 'ACTIVE'",
                scope, ruleKey, dimension.name(), objectId, removedOn));
    }

    // ------------------------------------------------------------------------------------------------ coverage

    @Override
    public void replaceCoverage(String actor, String scope, LocalDate day, List<CoverageRow> rows) {
        for (CoverageRow row : rows) {
            if (!row.day().equals(day)) throw new IllegalArgumentException("a coverage row belongs to the replaced day");
        }
        audited.inTransaction(actor, ACTION, dsl -> {
            lockScope(dsl, scope);
            dsl.execute("delete from rou_ledger_coverage where scope = {0} and day = {1}", scope, day);
            for (int from = 0; from < rows.size(); from += CHUNK) {
                List<CoverageRow> chunk = rows.subList(from, Math.min(rows.size(), from + CHUNK));
                dsl.execute("insert into rou_ledger_coverage(scope, rule_key, day, coverage_word, missing_gateways, snapshot_basis) "
                        + "select {0}, t.rk, {1}, t.w, t.m, t.b from unnest(cast({2} as text[]), cast({3} as text[]), "
                        + "cast({4} as integer[]), cast({5} as text[])) as t(rk, w, m, b)", scope, day,
                        textArray(chunk.stream().map(CoverageRow::ruleKey).toList()),
                        textArray(chunk.stream().map(r -> r.word().name()).toList()),
                        plainArray(chunk.stream().map(r -> Integer.toString(r.missingGateways())).toList()),
                        textArray(chunk.stream().map(r -> r.basis().name()).toList()));
            }
            return null;
        });
    }

    @Override
    public List<CoverageRow> coverage(String scope, String ruleKey) {
        return transactions.inTransaction(dsl -> dsl.fetch("select rule_key, day, coverage_word, missing_gateways, snapshot_basis "
                + "from rou_ledger_coverage where scope = {0} and (cast({1} as text) is null or rule_key = {1}) order by rule_key, day", scope, ruleKey).map(r -> new CoverageRow(
                r.get("rule_key", String.class), r.get("day", LocalDate.class), CoverageWord.valueOf(r.get("coverage_word", String.class)),
                r.get("missing_gateways", Integer.class), SnapshotBasis.valueOf(r.get("snapshot_basis", String.class)))));
    }

    @Override
    public List<CoverageSummaryRow> coverageSummary(String scope) {
        return transactions.inTransaction(dsl -> dsl.fetch("select rule_key, count(*) filter (where coverage_word = 'COVERED') as covered_days, "
                + "min(day) as first_day, max(day) as last_day, (array_agg(coverage_word order by day desc))[1] as latest_word "
                + "from rou_ledger_coverage where scope = {0} group by rule_key order by rule_key", scope).map(r -> new CoverageSummaryRow(
                r.get("rule_key", String.class), r.get("covered_days", Long.class).intValue(), r.get("first_day", LocalDate.class),
                r.get("last_day", LocalDate.class), CoverageWord.valueOf(r.get("latest_word", String.class)))));
    }

    // ------------------------------------------------------------------------------------------------ reads

    @Override
    public List<UsageRow> usage(String scope, String ruleKey) {
        return transactions.inTransaction(dsl -> dsl.fetch("select rule_key, dimension, object_id, min(first_seen) as first_seen, "
                + "max(last_seen) as last_seen, coalesce(sum(flow_count), 0) as flow_count, coalesce(sum(days_seen), 0) as days_seen, "
                + "min(member_since) as member_since, max(removed_on) as removed_on, coalesce(bool_or(member_removed), false) as member_removed "
                + "from (select rule_key, dimension, object_id, first_seen, last_seen, flow_count, days_seen, member_since, removed_on, "
                + "(state = 'MEMBER_REMOVED') as member_removed from rou_ledger_cumulative where scope = {0} "
                + "union all select d.rule_key, d.dimension, d.object_id, min(d.first_seen), max(d.last_seen), sum(d.flow_count), "
                + "count(distinct u.day), cast(null as date), null, false from rou_ledger_daily d join rou_ledger_upload u on u.upload_id = d.upload_id "
                + "where u.scope = {0} and u.status = 'LIVE' group by d.rule_key, d.dimension, d.object_id) x "
                + "where cast({1} as text) is null or rule_key = {1} group by rule_key, dimension, object_id "
                + "order by rule_key, dimension, object_id", scope, ruleKey).map(r -> new UsageRow(
                r.get("rule_key", String.class), Dimension.valueOf(r.get("dimension", String.class)), r.get("object_id", String.class),
                instant(r, "first_seen"), instant(r, "last_seen"), r.get("flow_count", Long.class), r.get("days_seen", Long.class).intValue(),
                r.get("member_since", LocalDate.class), r.get("removed_on", LocalDate.class),
                Boolean.TRUE.equals(r.get("member_removed", Boolean.class)))));
    }

    @Override
    public List<StoredValueSet> valueSets(String scope, String ruleKey) {
        return transactions.inTransaction(dsl -> dsl.fetch("select upload_id, rule_key, cell, entry_count, too_diverse, sealed_payload, "
                + "wrapped_data_key, key_id, created_at from rou_ledger_value_set where scope = {0} and rule_key = {1} "
                + "order by created_at, upload_id, cell", scope, ruleKey).map(r -> new StoredValueSet(r.get("upload_id", String.class),
                r.get("rule_key", String.class), Cell.valueOf(r.get("cell", String.class)), r.get("entry_count", Integer.class),
                Boolean.TRUE.equals(r.get("too_diverse", Boolean.class)),
                r.get("sealed_payload", byte[].class) == null ? null : new ObservedValueSetSealer.Sealed(r.get("sealed_payload", byte[].class),
                        r.get("wrapped_data_key", byte[].class), r.get("key_id", String.class)), instant(r, "created_at"))));
    }

    // ------------------------------------------------------------------------------------------------ fold and retention

    @Override
    public FoldResult fold(String actor, LocalDate today, String onlyScope) {
        LocalDate cutoff = today.minusDays(CORRECTION_WINDOW_DAYS);
        List<String> scopes = transactions.inTransaction(dsl -> dsl.fetch("select distinct scope from rou_ledger_upload "
                + "where status = 'LIVE' and day < {0} and (cast({1} as text) is null or scope = {1}) order by scope limit " + MAX_FOLD_SCOPES,
                cutoff, onlyScope).getValues("scope", String.class));
        int sealed = 0;
        long folded = 0, deleted = 0;
        for (String scope : scopes) {
            long[] one = audited.inTransaction(actor, ACTION, dsl -> {
                lockScope(dsl, scope);
                int usage = dsl.execute("insert into rou_ledger_cumulative(scope, rule_key, dimension, object_id, first_seen, last_seen, "
                        + "flow_count, days_seen, member_since) select u.scope, d.rule_key, d.dimension, d.object_id, min(d.first_seen), "
                        + "max(d.last_seen), sum(d.flow_count), count(distinct u.day), cast(null as date) from rou_ledger_daily d "
                        + "join rou_ledger_upload u on u.upload_id = d.upload_id where u.scope = {0} and u.status = 'LIVE' and u.day < {1} "
                        + "group by u.scope, d.rule_key, d.dimension, d.object_id "
                        + "on conflict (scope, rule_key, dimension, object_id) do update set "
                        + "first_seen = least(rou_ledger_cumulative.first_seen, excluded.first_seen), "
                        + "last_seen = greatest(rou_ledger_cumulative.last_seen, excluded.last_seen), "
                        + "flow_count = rou_ledger_cumulative.flow_count + excluded.flow_count, "
                        + "days_seen = rou_ledger_cumulative.days_seen + excluded.days_seen, "
                        + "member_since = rou_ledger_cumulative.member_since", scope, cutoff);
                int dailyDeleted = dsl.execute("delete from rou_ledger_daily where upload_id in (select upload_id from rou_ledger_upload "
                        + "where scope = {0} and status = 'LIVE' and day < {1})", scope, cutoff);
                int uploads = dsl.execute("update rou_ledger_upload set status = 'SEALED' where scope = {0} and status = 'LIVE' and day < {1}",
                        scope, cutoff);
                return new long[] {uploads, usage, dailyDeleted};
            });
            sealed += (int) one[0];
            folded += one[1];
            deleted += one[2];
        }
        return new FoldResult(scopes.size(), sealed, folded, deleted);
    }

    @Override
    public RetentionResult retain(String actor, Instant now, LocalDate today, int valueSetDays, int removalDays, String onlyScope) {
        if (valueSetDays < 1 || removalDays < 1) throw new IllegalArgumentException("a retention window is at least one day");
        OffsetDateTime valueSetCutoff = utc(now.minus(Duration.ofDays(valueSetDays)));
        LocalDate removalCutoff = today.minusDays(removalDays);
        return audited.inTransaction(actor, ACTION, dsl -> {
            long valueSets = dsl.execute("delete from rou_ledger_value_set where created_at <= {0} and (cast({1} as text) is null or scope = {1})",
                    valueSetCutoff, onlyScope);
            long cumulative = dsl.execute("delete from rou_ledger_cumulative where removed_on is not null and removed_on <= {0} "
                    + "and (cast({1} as text) is null or scope = {1})", removalCutoff, onlyScope);
            cumulative += dsl.execute("delete from rou_ledger_cumulative c using rou_ledger_rule r where r.scope = c.scope "
                    + "and r.rule_key = c.rule_key and r.removed_on is not null and r.removed_on <= {0} "
                    + "and (cast({1} as text) is null or c.scope = {1})", removalCutoff, onlyScope);
            long coverage = dsl.execute("delete from rou_ledger_coverage c using rou_ledger_rule r where r.scope = c.scope "
                    + "and r.rule_key = c.rule_key and r.removed_on is not null and r.removed_on <= {0} "
                    + "and (cast({1} as text) is null or c.scope = {1})", removalCutoff, onlyScope);
            long rules = dsl.execute("delete from rou_ledger_rule where removed_on is not null and removed_on <= {0} "
                    + "and (cast({1} as text) is null or scope = {1})", removalCutoff, onlyScope);
            // A registry row proves which days were covered; it goes once its day is past the window and no coverage row of
            // any rule still rests on it.
            long uploads = dsl.execute("delete from rou_ledger_upload u where u.status = 'SEALED' and u.day <= {0} "
                    + "and (cast({1} as text) is null or u.scope = {1}) and not exists "
                    + "(select 1 from rou_ledger_coverage c where c.scope = u.scope and c.day = u.day)", removalCutoff, onlyScope);
            return new RetentionResult(valueSets, cumulative, coverage, rules, uploads);
        });
    }

    @Override
    public long deleteValueSets(String actor, String scope) {
        return audited.inTransaction(actor, ACTION, dsl -> (long) dsl.execute("delete from rou_ledger_value_set where scope = {0}", scope));
    }

    @Override
    public long countValueSets(String scope) {
        return transactions.inTransaction(dsl -> dsl.fetchOne("select count(*) as n from rou_ledger_value_set where scope = {0}", scope).get("n", Long.class));
    }

    @Override
    public void deleteScope(String actor, String scope) {
        audited.inTransaction(actor, ACTION, dsl -> {
            lockScope(dsl, scope);
            dsl.execute("delete from rou_ledger_value_set where scope = {0}", scope);
            dsl.execute("delete from rou_ledger_cumulative where scope = {0}", scope);
            dsl.execute("delete from rou_ledger_coverage where scope = {0}", scope);
            dsl.execute("delete from rou_ledger_rule where scope = {0}", scope);
            dsl.execute("delete from rou_ledger_upload where scope = {0}", scope);
            dsl.execute("delete from rou_ledger_gateway_alias where scope = {0}", scope);
            return null;
        });
    }

    // ------------------------------------------------------------------------------------------------ aliases

    @Override
    public void putAlias(String actor, GatewayAlias alias) {
        audited.inTransaction(actor, ACTION, dsl -> dsl.execute("insert into rou_ledger_gateway_alias(alias_id, scope, log_value, device_id, "
                + "confirmed_by, confirmed_at) values ({0}, {1}, {2}, {3}, {4}, coalesce({5}, now()))", alias.aliasId(), alias.scope(),
                alias.logValue(), alias.deviceId(), actor, utc(alias.confirmedAt())));
    }

    @Override
    public boolean deleteAlias(String actor, String aliasId) {
        return audited.inTransaction(actor, ACTION, dsl -> dsl.execute("delete from rou_ledger_gateway_alias where alias_id = {0}", aliasId) > 0);
    }

    @Override
    public Optional<String> resolveAlias(String scope, String logValue) {
        // Exact equality on the stored text: the comparison is the database's byte equality of a deterministic collation.
        return transactions.inTransaction(dsl -> dsl.fetchOptional("select device_id from rou_ledger_gateway_alias where scope = {0} and log_value = {1}",
                scope, logValue).map(r -> r.get("device_id", String.class)));
    }

    @Override
    public List<GatewayAlias> aliases(String scope) {
        return transactions.inTransaction(dsl -> dsl.fetch("select alias_id, scope, log_value, device_id, confirmed_by, confirmed_at "
                + "from rou_ledger_gateway_alias where scope = {0} order by alias_id", scope).map(r -> new GatewayAlias(
                r.get("alias_id", String.class), r.get("scope", String.class), r.get("log_value", String.class), r.get("device_id", String.class),
                r.get("confirmed_by", String.class), instant(r, "confirmed_at"))));
    }

    // ------------------------------------------------------------------------------------------------ helpers

    private static void lockScope(DSLContext dsl, String scope) {
        dsl.fetch("select pg_advisory_xact_lock(hashtextextended({0}, 0))", "rou-ledger:" + scope);
    }

    private static void requireObject(Dimension dimension, String objectId) {
        if ((dimension == Dimension.RULE) != objectId.isEmpty()) {
            throw new IllegalArgumentException("a RULE row has an empty object id and an object row has a non-empty one");
        }
    }

    /** The gateway set as a set: distinct ids in UTF-8 byte order (the database checks the same order). The ids themselves are untouched. */
    static List<String> canonicalGatewaySet(List<String> ids) {
        List<String> out = new ArrayList<>(new LinkedHashSet<>(ids));
        if (out.isEmpty()) throw new IllegalArgumentException("a manifest names at least one gateway");
        out.sort(Comparator.comparing((String s) -> s.getBytes(StandardCharsets.UTF_8), Arrays::compareUnsigned));
        return out;
    }

    /** A PostgreSQL text[] literal; each element is quoted and escaped, never interpreted. */
    static String textArray(List<String> values) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < values.size(); i++) {
            String v = Objects.requireNonNull(values.get(i), "array element");
            if (v.indexOf('\u0000') >= 0) throw new IllegalArgumentException("a NUL character cannot be stored");
            if (i > 0) sb.append(',');
            sb.append('"').append(v.replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
        }
        return sb.append('}').toString();
    }

    private static String plainArray(List<String> numbers) {
        return "{" + String.join(",", numbers) + "}";
    }

    private static String invalidJson(Map<String, Long> counts) {
        if (counts == null || counts.isEmpty()) return "{}";
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Long> e : new TreeMap<>(counts).entrySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(e.getKey().replace("\\", "\\\\").replace("\"", "\\\"")).append("\":").append(e.getValue().longValue());
        }
        return sb.append('}').toString();
    }

    private static Instant instant(Record r, String field) {
        OffsetDateTime v = r.get(field, OffsetDateTime.class);
        return v == null ? null : v.toInstant();
    }

    private static OffsetDateTime utc(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }
}

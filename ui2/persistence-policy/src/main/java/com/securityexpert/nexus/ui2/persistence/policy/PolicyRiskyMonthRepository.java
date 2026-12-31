package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.util.*;

/**
 * The two tables of the monthly risky rules report (docs/design/MONTHLY_RISKY_RULES_2027_01_01.md) and the three things its reads join
 * to them: the policy's names ({@code policy_snapshot.metadata}), {@code policy_rule_history} and {@code policy_capture_ledger}. No
 * statement reads a snapshot document; every read is bounded by a month or a policy.
 */
public final class PolicyRiskyMonthRepository {
    public static final String WRITE_ACTION = "policy_risky_month_write";
    public static final String WRITE_ACTOR = "system:policy-risky-month-writer";
    public static final String READ = "READ", REBUILT = "REBUILT";
    private static final int BATCH = 1000;

    /** A stored policy whose current collection is newer than the row of its month. */
    public record Due(String policyId, Instant collectedAt) {}

    /** One policy month. {@code month} is the first day of the month. */
    public record Month(String policyId, LocalDate month, Instant collectedAt, String basis, int definitionVersion, int assessed,
            int notAssessed, int risky, int notEvaluable, int anySource, int anyDestination, int anyService, int anyAll, int broadAccess,
            int highRiskService) {}

    /**
     * One rule of a policy month. The component names are the JSON keys of the insert. {@code ambiguous}: the rule key is not unique in
     * the policy. {@code source}, {@code section}, {@code uid} and {@code name} make the history rule key in the database.
     */
    public record NewRule(String source, String section, String uid, String name, String rule_id, int rule_number, boolean ambiguous,
            List<String> marks, List<String> unknown_marks, List<String> source_names, List<String> source_kinds,
            List<String> destination_names, List<String> destination_kinds, List<String> service_names, List<String> service_kinds,
            int source_more, int destination_more, int service_more, List<String> negated_cells) {}

    /** One stored rule row. */
    public record RuleRow(String matchKey, String ruleKey, String ruleId, String uid, int number, String name, String section,
            List<String> marks, List<String> unknown, List<String> sourceNames, List<String> sourceKinds, List<String> destinationNames,
            List<String> destinationKinds, List<String> serviceNames, List<String> serviceKinds, int sourceMore, int destinationMore,
            int serviceMore, List<String> negated) {}

    /** Rules that came in and went out of the risky set between two months; the evaluable counts are apart. */
    public record Delta(int added, int removed, int evaluableAdded, int evaluableRemoved) {}

    public record Names(String policyId, String name, String vendor, String containerName) {}

    /** One history row of a rule; {@code changes} is the stored JSON array of field, before and after. */
    public record Change(String ruleKey, String changeType, Instant collectedAt, Instant changedAt, String changes) {}

    /** One capture of the policy history. */
    public record Capture(Instant collectedAt, String outcome, int ambiguousBefore, int ambiguousAfter, List<String> ambiguousUuidKeys) {}

    public enum Written { WRITTEN, NOT_NEWER, SNAPSHOT_CHANGED }

    private final TransactionBoundary transactions;
    private final com.fasterxml.jackson.databind.ObjectMapper json = new com.fasterxml.jackson.databind.ObjectMapper();

    public PolicyRiskyMonthRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    /** Stored policies of the given vendors, collected at or after {@code since}, that their month's row does not hold yet; oldest first. */
    public List<Due> due(Collection<String> vendors, Instant since, int definitionVersion) {
        String[] words = vendors.toArray(String[]::new);
        return transactions.inTransaction(db -> db.fetch("select s.policy_id, s.collected_at from policy_snapshot s left join policy_risky_month m "
                + "on m.policy_id = s.policy_id and m.month = date_trunc('month', (s.collected_at + interval '3 hours') at time zone 'UTC')::date "
                + "where s.collected_at >= {1}::timestamptz and s.metadata->>'vendor' = any({0}::text[]) and (m.policy_id is null "
                + "or m.collected_at < s.collected_at or (m.collected_at = s.collected_at and m.definition_version <> {2})) "
                + "order by s.collected_at, s.policy_id", words, since.toString(), (short) definitionVersion)
            .map(r -> new Due(r.get("policy_id", String.class), instant(r.get("collected_at", OffsetDateTime.class)))));
    }

    /**
     * Writes the month row and its rules in one audited transaction. Nothing is written when the stored policy is no longer this
     * collection, or when the month already holds this or a newer one.
     */
    public Written write(Month m, List<NewRule> rules) {
        return new AuditedTransactionBoundary(transactions).inTransaction(WRITE_ACTOR, WRITE_ACTION, db -> {
            if (db.fetch("select 1 from policy_snapshot where policy_id = {0} and collected_at = {1}::timestamptz for share",
                    m.policyId(), m.collectedAt().toString()).isEmpty()) return Written.SNAPSHOT_CHANGED;
            boolean taken = !db.fetch("insert into policy_risky_month(policy_id, month, collected_at, basis, definition_version, assessed, not_assessed, "
                    + "risky, not_evaluable, any_source, any_destination, any_service, any_all, broad_access, high_risk_service) values ({0}, {1}::date, "
                    + "{2}::timestamptz, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11}, {12}, {13}, {14}) on conflict (policy_id, month) do update set "
                    + "collected_at = excluded.collected_at, basis = excluded.basis, definition_version = excluded.definition_version, "
                    + "assessed = excluded.assessed, not_assessed = excluded.not_assessed, risky = excluded.risky, not_evaluable = excluded.not_evaluable, "
                    + "any_source = excluded.any_source, any_destination = excluded.any_destination, any_service = excluded.any_service, "
                    + "any_all = excluded.any_all, broad_access = excluded.broad_access, high_risk_service = excluded.high_risk_service, recorded_at = now() "
                    + "where policy_risky_month.collected_at < excluded.collected_at or (policy_risky_month.collected_at = excluded.collected_at "
                    + "and policy_risky_month.definition_version <> excluded.definition_version) returning 1",
                    m.policyId(), m.month().toString(), m.collectedAt().toString(), m.basis(), (short) m.definitionVersion(), m.assessed(),
                    m.notAssessed(), m.risky(), m.notEvaluable(), m.anySource(), m.anyDestination(), m.anyService(), m.anyAll(),
                    m.broadAccess(), m.highRiskService()).isEmpty();
            if (!taken) return Written.NOT_NEWER;
            db.execute("delete from policy_risky_month_rule where policy_id = {0} and month = {1}::date", m.policyId(), m.month().toString());
            for (int from = 0; from < rules.size(); from += BATCH) {
                String batch;
                try {
                    batch = json.writeValueAsString(rules.subList(from, Math.min(rules.size(), from + BATCH)));
                } catch (com.fasterxml.jackson.core.JsonProcessingException impossible) {
                    throw new IllegalStateException("risky month rules not serialisable");
                }
                db.execute("insert into policy_risky_month_rule(policy_id, month, match_key, rule_key, rule_id, rule_uid, rule_number, rule_name, "
                    + "section_name, marks, unknown_marks, source_names, source_kinds, destination_names, destination_kinds, service_names, "
                    + "service_kinds, source_more, destination_more, service_more, negated_cells) "
                    + "select {0}, {1}::date, case when r.ambiguous then k.rule_key || chr(1) || r.rule_id else k.rule_key end, k.rule_key, r.rule_id, "
                    + "r.uid, r.rule_number, r.name, r.section, r.marks, r.unknown_marks, r.source_names, r.source_kinds, r.destination_names, "
                    + "r.destination_kinds, r.service_names, r.service_kinds, r.source_more, r.destination_more, r.service_more, r.negated_cells "
                    + "from jsonb_to_recordset({2}::jsonb) as r(source text, section text, uid text, name text, rule_id text, rule_number int, "
                    + "ambiguous boolean, marks text[], unknown_marks text[], source_names text[], source_kinds text[], destination_names text[], "
                    + "destination_kinds text[], service_names text[], service_kinds text[], source_more int, destination_more int, service_more int, "
                    + "negated_cells text[]) cross join lateral (select case when coalesce(r.uid, '') <> '' then 'uuid:' || r.uid "
                    + "else 'name:' || jsonb_build_array(r.source, r.section, r.name)::text end as rule_key) k",
                    m.policyId(), m.month().toString(), batch);
            }
            return Written.WRITTEN;
        });
    }

    /** Removes the months before {@code oldestKept}, their rules with them; audited only when there is something to remove. */
    public int prune(LocalDate oldestKept) {
        boolean any = transactions.inTransaction(db -> !db.fetch("select 1 from policy_risky_month where month < {0}::date limit 1",
            oldestKept.toString()).isEmpty());
        if (!any) return 0;
        return new AuditedTransactionBoundary(transactions).inTransaction(WRITE_ACTOR, WRITE_ACTION,
            db -> db.execute("delete from policy_risky_month where month < {0}::date", oldestKept.toString()));
    }

    /** The stored months, newest first. */
    public List<LocalDate> months() {
        return transactions.inTransaction(db -> db.fetch("select distinct month::text as month from policy_risky_month order by 1 desc")
            .map(r -> LocalDate.parse(r.get("month", String.class))));
    }

    /** The month rows of the given months, of one policy or (null) of all. */
    public List<Month> monthRows(LocalDate month, LocalDate previous, String policyId) {
        String sql = "select policy_id, month::text as month, collected_at, basis, definition_version, assessed, not_assessed, risky, not_evaluable, "
            + "any_source, any_destination, any_service, any_all, broad_access, high_risk_service from policy_risky_month where month in ({0}::date, {1}::date)"
            + (policyId == null ? "" : " and policy_id = {2}");
        return transactions.inTransaction(db -> db.fetch(sql, month.toString(), previous.toString(), policyId)
            .map(r -> new Month(r.get("policy_id", String.class), LocalDate.parse(r.get("month", String.class)),
                instant(r.get("collected_at", OffsetDateTime.class)), r.get("basis", String.class), r.get("definition_version", Integer.class),
                r.get("assessed", Integer.class), r.get("not_assessed", Integer.class), r.get("risky", Integer.class),
                r.get("not_evaluable", Integer.class), r.get("any_source", Integer.class), r.get("any_destination", Integer.class),
                r.get("any_service", Integer.class), r.get("any_all", Integer.class), r.get("broad_access", Integer.class),
                r.get("high_risk_service", Integer.class))));
    }

    /** Per policy, what came in and went out of the risky set ({@code counted} marks) from {@code previous} to {@code month}. */
    public Map<String, Delta> deltas(LocalDate month, LocalDate previous, List<String> counted) {
        String[] words = counted.toArray(String[]::new);
        String listed = "select policy_id, match_key, unknown_marks, array(select unnest(marks) intersect select unnest({2}::text[])) as m "
            + "from policy_risky_month_rule where month = ";
        return transactions.inTransaction(db -> {
            Map<String, Delta> out = new HashMap<>();
            db.fetch("with c as (" + listed + "{0}::date), p as (" + listed + "{1}::date), j as (select policy_id, "
                    + "coalesce(cardinality(c.m), 0) > 0 as cur, coalesce(cardinality(p.m), 0) > 0 as prev, "
                    + "c.m <@ coalesce(p.unknown_marks, '{}') as was_unknown, p.m <@ coalesce(c.unknown_marks, '{}') as now_unknown "
                    + "from c full join p using (policy_id, match_key)) select policy_id, "
                    + "count(*) filter (where cur and not prev and not coalesce(was_unknown, false)) as added, "
                    + "count(*) filter (where prev and not cur and not coalesce(now_unknown, false)) as removed, "
                    + "count(*) filter (where cur and not prev and coalesce(was_unknown, false)) as evaluable_added, "
                    + "count(*) filter (where prev and not cur and coalesce(now_unknown, false)) as evaluable_removed from j group by policy_id",
                    month.toString(), previous.toString(), words)
                .forEach(r -> out.put(r.get("policy_id", String.class), new Delta(r.get("added", Integer.class), r.get("removed", Integer.class),
                    r.get("evaluable_added", Integer.class), r.get("evaluable_removed", Integer.class))));
            return out;
        });
    }

    public List<RuleRow> rules(String policyId, LocalDate month) {
        return transactions.inTransaction(db -> db.fetch("select match_key, rule_key, rule_id, rule_uid, rule_number, rule_name, section_name, marks, "
                + "unknown_marks, source_names, source_kinds, destination_names, destination_kinds, service_names, service_kinds, source_more, "
                + "destination_more, service_more, negated_cells from policy_risky_month_rule where policy_id = {0} and month = {1}::date "
                + "order by rule_number, match_key", policyId, month.toString())
            .map(r -> new RuleRow(r.get("match_key", String.class), r.get("rule_key", String.class), r.get("rule_id", String.class),
                r.get("rule_uid", String.class), r.get("rule_number", Integer.class), r.get("rule_name", String.class),
                r.get("section_name", String.class), words(r.get("marks", String[].class)), words(r.get("unknown_marks", String[].class)),
                words(r.get("source_names", String[].class)), words(r.get("source_kinds", String[].class)),
                words(r.get("destination_names", String[].class)), words(r.get("destination_kinds", String[].class)),
                words(r.get("service_names", String[].class)), words(r.get("service_kinds", String[].class)),
                r.get("source_more", Integer.class), r.get("destination_more", Integer.class), r.get("service_more", Integer.class),
                words(r.get("negated_cells", String[].class)))));
    }

    /** The names of the given stored policies (null: of every stored one), from the metadata column only; an unknown id is absent. */
    public Map<String, Names> names(Collection<String> policyIds) {
        String[] ids = policyIds == null ? null : policyIds.toArray(String[]::new);
        return transactions.inTransaction(db -> {
            Map<String, Names> out = new HashMap<>();
            db.fetch("select policy_id, metadata->>'name' as name, metadata->>'vendor' as vendor, metadata->>'containerName' as container_name "
                    + "from policy_snapshot" + (ids == null ? "" : " where policy_id = any({0}::text[])"), (Object) ids)
                .forEach(r -> out.put(r.get("policy_id", String.class), new Names(r.get("policy_id", String.class), r.get("name", String.class),
                    r.get("vendor", String.class), r.get("container_name", String.class))));
            return out;
        });
    }

    /** The history rows of the given rule keys after {@code after} and up to {@code upTo}, oldest first. */
    public List<Change> changes(String policyId, Instant after, Instant upTo, Collection<String> ruleKeys) {
        if (ruleKeys.isEmpty()) return List.of();
        String[] keys = ruleKeys.toArray(String[]::new);
        return transactions.inTransaction(db -> db.fetch("select rule_key, change_type, collected_at, "
                + "coalesce(fn_policy_change_time(changed_on), collected_at) as changed_at, changes::text as changes from policy_rule_history "
                + "where policy_id = {0} and collected_at > {1}::timestamptz and collected_at <= {2}::timestamptz and not initial_capture "
                + "and rule_key = any({3}::text[]) order by collected_at, revision_id", policyId, after.toString(), upTo.toString(), keys)
            .map(r -> new Change(r.get("rule_key", String.class), r.get("change_type", String.class),
                instant(r.get("collected_at", OffsetDateTime.class)), instant(r.get("changed_at", OffsetDateTime.class)),
                r.get("changes", String.class))));
    }

    /** The history captures of one policy from {@code from} to {@code to}, both included. */
    public List<Capture> captures(String policyId, Instant from, Instant to) {
        return transactions.inTransaction(db -> db.fetch("select collected_at, outcome, ambiguous_keys_before, ambiguous_keys_after, "
                + "ambiguous_uuid_keys from policy_capture_ledger where policy_id = {0} and collected_at >= {1}::timestamptz "
                + "and collected_at <= {2}::timestamptz order by collected_at", policyId, from.toString(), to.toString())
            .map(r -> new Capture(instant(r.get("collected_at", OffsetDateTime.class)), r.get("outcome", String.class),
                r.get("ambiguous_keys_before", Integer.class), r.get("ambiguous_keys_after", Integer.class),
                words(r.get("ambiguous_uuid_keys", String[].class)))));
    }

    private static List<String> words(String[] values) { return values == null ? List.of() : Arrays.asList(values); }
    private static Instant instant(OffsetDateTime time) { return time == null ? null : time.toInstant(); }
}

package com.securityexpert.nexus.ui2.persistence.policy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.time.Instant;
import java.util.*;

/**
 * Read-only queries of the "Rule cleanup" report over {@code policy_rule_history}. Every method is one statement for a
 * whole batch of policies or rules; nothing is written and no snapshot document leaves the database.
 */
public final class PolicyRuleCleanupRepository {
    /** One stored policy. {@code lastReadAt} is the newest collection the history was compared with. */
    public record PolicyInfo(String policyId, String metadata, Instant lastReadAt, Instant historyFrom, boolean incomplete) {}
    /** One history row that can matter for the report: an added rule, a removed rule or a change of "enabled". */
    public record Event(String policyId, String ruleKey, String ruleId, long revision, String changeType, Instant time,
                        Instant collectedAt, boolean observed, String actor, Boolean enabledBefore, Boolean enabledAfter,
                        String container, String section, Integer number) {}
    public record RuleRef(String policyId, String ruleKey, long revision) {}
    public record RemovedRow(long revision, String changes) {}
    /** A rule of the current snapshot, object references already named. */
    public record CurrentRule(Integer number, String name, String section, String comment,
                              List<String> source, boolean sourceNegated, List<String> destination, boolean destinationNegated,
                              List<String> service, boolean serviceNegated) {}

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TIME = "coalesce(fn_policy_change_time(h.changed_on), h.collected_at)";
    private static final String DISABLE = "[{\"field\":\"enabled\",\"after\":false}]";
    private final TransactionBoundary transactions;

    public PolicyRuleCleanupRepository(TransactionBoundary transactions) { this.transactions = transactions; }

    /** The stored policies; an empty list of ids means all. */
    public List<PolicyInfo> policies(List<String> ids) {
        String sql = "select s.policy_id, s.metadata::text as metadata, " + utc("coalesce(b.collected_at, s.collected_at)") + " as last_read, "
            + utc("least(s.collected_at, b.collected_at, h.at, l.first_at, l.previous_at)") + " as history_from, "
            + "(coalesce(i.complete, true) = false or coalesce(n.outcome, '') = 'SKIPPED_FAILURES') as incomplete "
            + "from policy_snapshot s "
            + "left join (select policy_id, collected_at from policy_rule_history_baseline) b on b.policy_id = s.policy_id "
            + "left join lateral (select collected_at as at from policy_rule_history where policy_id = s.policy_id order by collected_at limit 1) h on true "
            + "left join lateral (select min(collected_at) as first_at, min(previous_baseline_at) as previous_at from policy_capture_ledger "
            + "where policy_id = s.policy_id) l on true "
            + "left join lateral (select outcome from policy_capture_ledger where policy_id = s.policy_id order by collected_at desc limit 1) n on true "
            + "left join policy_rule_index_policy i on i.policy_id = s.policy_id"
            + (ids.isEmpty() ? "" : " where s.policy_id = any({0})");
        return transactions.inTransaction(db -> (ids.isEmpty() ? db.fetch(sql) : db.fetch(sql, (Object) ids.toArray(String[]::new)))
            .map(r -> new PolicyInfo(r.get("policy_id", String.class), r.get("metadata", String.class), instant(r.get("last_read", String.class)),
                instant(r.get("history_from", String.class)), Boolean.TRUE.equals(r.get("incomplete", Boolean.class)))));
    }

    /** Every added, removed and enabled-changing row since {@code from}, up to now (the totals at the start need them all). */
    public List<Event> events(Instant from, List<String> ids) {
        String scope = ids.isEmpty() ? "" : " and h.policy_id = any({2})";
        String sql = "with idx as materialized (select policy_id, uid, min(number) as number, min(section_source) as source, min(section_name) as section "
            + "from policy_rule_index where uid <> ''" + (ids.isEmpty() ? "" : " and policy_id = any({2})") + " group by policy_id, uid) "
            + "select h.policy_id, h.rule_key, h.rule_id, h.revision_id, h.change_type, " + utc(TIME) + " as time, "
            + utc("h.collected_at") + " as collected_at, fn_policy_change_time(h.changed_on) is null as observed, h.changed_by, "
            + "f.enabled ->> 'before' as before, f.enabled ->> 'after' as after, "
            + "coalesce(h.container, f.container ->> 'after', f.container ->> 'before', i.source) as container, "
            + "coalesce(h.section_name, f.section ->> 'after', f.section ->> 'before', i.section) as section, "
            + "coalesce(f.number ->> 'after', f.number ->> 'before', i.number::text) as number "
            + "from policy_rule_history h "
            + "cross join lateral (select "
            + "jsonb_agg(c) filter (where c ->> 'field' = 'enabled') -> 0 as enabled, "
            + "jsonb_agg(c) filter (where c ->> 'field' = 'container') -> 0 as container, "
            + "jsonb_agg(c) filter (where c ->> 'field' = 'section') -> 0 as section, "
            + "jsonb_agg(c) filter (where c ->> 'field' = 'number') -> 0 as number "
            + "from jsonb_array_elements(h.changes) c) f "
            + "left join idx i on i.policy_id = h.policy_id and h.rule_key = 'uuid:' || i.uid "
            + "where not h.initial_capture and " + TIME + " >= {0}::timestamptz "
            + "and (h.change_type in ('added', 'removed') or h.changes @> {1}::jsonb)" + scope;
        var args = new ArrayList<Object>(List.of(from.toString(), "[{\"field\":\"enabled\"}]"));
        if (!ids.isEmpty()) args.add(ids.toArray(String[]::new));
        return transactions.inTransaction(db -> db.fetch(sql, args.toArray()).map(r -> new Event(
            r.get("policy_id", String.class), r.get("rule_key", String.class), r.get("rule_id", String.class), r.get("revision_id", Long.class),
            r.get("change_type", String.class), instant(r.get("time", String.class)), instant(r.get("collected_at", String.class)),
            Boolean.TRUE.equals(r.get("observed", Boolean.class)), r.get("changed_by", String.class),
            bool(r.get("before", String.class)), bool(r.get("after", String.class)),
            r.get("container", String.class), r.get("section", String.class), number(r.get("number", String.class)))));
    }

    /** The "changes" documents of these history rows, by revision. */
    public Map<Long, String> changes(Collection<Long> revisions) {
        var out = new HashMap<Long, String>();
        if (revisions.isEmpty()) return out;
        transactions.inTransaction(db -> {
            db.fetch("select revision_id, changes::text as changes from policy_rule_history where revision_id = any({0})",
                    (Object) revisions.toArray(Long[]::new))
                .forEach(r -> out.put(r.get("revision_id", Long.class), r.get("changes", String.class)));
            return null;
        });
        return out;
    }

    /** The collection before the one that found a change, by policy and collection time; absent when it is not recorded. */
    public Map<String, Instant> previousReads(Collection<Event> events) {
        var want = new LinkedHashSet<Map<String, String>>();
        events.forEach(e -> want.add(Map.of("p", e.policyId(), "t", e.collectedAt().toString())));
        var out = new HashMap<String, Instant>();
        if (want.isEmpty()) return out;
        transactions.inTransaction(db -> {
            db.fetch("select w.p, " + utc("w.t") + " as t, " + utc("l.previous_baseline_at") + " as previous "
                    + "from jsonb_to_recordset({0}::jsonb) as w(p text, t timestamptz) "
                    + "join lateral (select previous_baseline_at from policy_capture_ledger where policy_id = w.p and collected_at = w.t "
                    + "order by previous_baseline_at limit 1) l on true", json(want))
                .forEach(r -> {
                    Instant previous = instant(r.get("previous", String.class));
                    if (previous != null) out.put(readKey(r.get("p", String.class), instant(r.get("t", String.class))), previous);
                });
            return null;
        });
        return out;
    }

    public static String readKey(String policyId, Instant collectedAt) { return policyId + "\n" + collectedAt; }
    public static String ruleKey(String policyId, String ruleKey) { return policyId + "\n" + ruleKey; }

    /** When each already disabled rule was last disabled before the given revision; absent when the history does not say. */
    public Map<String, Instant> disabledSince(Collection<RuleRef> rules) {
        var out = new HashMap<String, Instant>();
        if (rules.isEmpty()) return out;
        transactions.inTransaction(db -> {
            db.fetch("select w.p, w.k, " + utc("d.at") + " as at from jsonb_to_recordset({0}::jsonb) as w(p text, k text, r bigint) "
                    + "join lateral (select " + TIME + " as at from policy_rule_history h where h.policy_id = w.p and h.rule_key = w.k "
                    + "and h.revision_id < w.r and not h.initial_capture and h.changes @> {1}::jsonb order by h.revision_id desc limit 1) d on true",
                    refs(rules), DISABLE)
                .forEach(r -> out.put(ruleKey(r.get("p", String.class), r.get("k", String.class)), instant(r.get("at", String.class))));
            return null;
        });
        return out;
    }

    /** The first removal of each rule after the given revision (a rule disabled in the period and deleted later). */
    public Map<String, RemovedRow> removedAfter(Collection<RuleRef> rules) {
        var out = new HashMap<String, RemovedRow>();
        if (rules.isEmpty()) return out;
        transactions.inTransaction(db -> {
            db.fetch("select w.p, w.k, d.revision_id, d.changes from jsonb_to_recordset({0}::jsonb) as w(p text, k text, r bigint) "
                    + "join lateral (select h.revision_id, h.changes::text as changes from policy_rule_history h where h.policy_id = w.p "
                    + "and h.rule_key = w.k and h.revision_id > w.r and h.change_type = 'removed' order by h.revision_id limit 1) d on true", refs(rules))
                .forEach(r -> out.put(ruleKey(r.get("p", String.class), r.get("k", String.class)),
                    new RemovedRow(r.get("revision_id", Long.class), r.get("changes", String.class))));
            return null;
        });
        return out;
    }

    /** The named rules as they stand in the current snapshots, keyed by {@link #ruleKey}; a rule no longer there is absent. */
    public Map<String, CurrentRule> currentRules(Collection<RuleRef> rules) {
        var out = new HashMap<String, CurrentRule>();
        if (rules.isEmpty()) return out;
        String names = "coalesce((select jsonb_agg(coalesce(s.objects -> ref.value ->> 'name', 'Unresolved object') order by ref.n) "
            + "from jsonb_array_elements_text(x.rule -> '%s' -> 'refs') with ordinality as ref(value, n)), '[]'::jsonb)::text as %s, "
            + "coalesce(x.rule -> '%s' ->> 'negated', 'false') as %s_negated";
        String sql = "with want as materialized (select p, k from jsonb_to_recordset({0}::jsonb) as w(p text, k text, r bigint)), "
            + "s as materialized (select policy_id, snapshot -> 'objects' as objects, jsonb_build_object('sections', snapshot -> 'sections') as payload "
            + "from policy_snapshot where policy_id in (select p from want)) "
            + "select s.policy_id, x.rule_key, x.rule ->> 'number' as number, x.rule ->> 'name' as name, x.rule ->> 'section' as section, "
            + "x.rule ->> 'comment' as comment, "
            + names.formatted("source", "source", "source", "source") + ", "
            + names.formatted("destination", "destination", "destination", "destination") + ", "
            + names.formatted("service", "service", "service", "service") + " "
            + "from s cross join lateral fn_policy_history_rules(s.payload) x join want w on w.p = s.policy_id and w.k = x.rule_key";
        transactions.inTransaction(db -> {
            db.fetch(sql, refs(rules)).forEach(r -> out.putIfAbsent(ruleKey(r.get("policy_id", String.class), r.get("rule_key", String.class)),
                new CurrentRule(number(r.get("number", String.class)), r.get("name", String.class), r.get("section", String.class),
                    r.get("comment", String.class), strings(r.get("source", String.class)), "true".equals(r.get("source_negated", String.class)),
                    strings(r.get("destination", String.class)), "true".equals(r.get("destination_negated", String.class)),
                    strings(r.get("service", String.class)), "true".equals(r.get("service_negated", String.class)))));
            return null;
        });
        return out;
    }

    private static String refs(Collection<RuleRef> rules) {
        return json(rules.stream().map(r -> Map.of("p", r.policyId(), "k", r.ruleKey(), "r", r.revision())).toList());
    }
    private static String json(Object value) {
        try { return JSON.writeValueAsString(value); } catch (JsonProcessingException impossible) { throw new IllegalStateException(impossible); }
    }
    private static List<String> strings(String json) {
        try { return Arrays.asList(JSON.readValue(json, String[].class)); }
        catch (JsonProcessingException invalid) { throw new IllegalStateException("Stored policy is invalid"); }
    }
    private static String utc(String expression) { return "to_char((" + expression + ") at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"; }
    private static Instant instant(String text) { return text == null ? null : Instant.parse(text); }
    private static Boolean bool(String text) { return text == null ? null : Boolean.valueOf(text); }
    private static Integer number(String text) {
        try { return text == null ? null : Integer.valueOf(text); } catch (NumberFormatException invalid) { return null; }
    }
}

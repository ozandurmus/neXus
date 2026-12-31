package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Finds the stored Check Point and Palo Alto rules whose comment contains a text, or whose UID starts with it. The
 * database reads the current {@code policy_snapshot} documents and only the matching rules leave it; nothing is written.
 */
public final class PolicyRuleActivityRepository {

    public record Policy(String policyId, String vendor, String name, String containerName, String collectedAt) {
    }

    /** One matching rule as stored; a value the snapshot does not hold is null, never 0 or false. */
    public record Rule(String policyId, String ruleId, String uid, Integer number, String name, String section,
            String action, Boolean enabled, String comment, Long hits, String lastHit, String counterState) {
    }

    /** {@code total} counts every listable match, also beyond the limit; {@code excluded} the matches that are never listed. */
    public record Found(List<Policy> policies, List<Rule> rules, int total, int excluded) {
    }

    /** Turkish letters and both I's become their ASCII letter before {@code lower}, so the collation has no say. */
    private static final String LETTERS = "'ıİIşŞğĞüÜöÖçÇ', 'iiissgguuoocc'";

    /** A UID or its start: at least the first 8 hex digits and the dash, so a plain number never matches a UID. */
    private static final Pattern UID_START = Pattern.compile("[0-9a-f]{8}-[0-9a-f-]*");

    /** {@code {3}} is the UID start in lower case, or null. A rule found by its UID is never excluded and comes first. */
    private static final String SEARCH = """
            with hit as materialized (
                select p.policy_id, s.n as section_n, r.n as rule_n, u.by_uid,
                       strpos(c.folded, {1}::text) > 0 and not u.by_uid as excluded,
                       r.value->>'id' as rule_id, r.value->>'uuid' as uid,
                       case when jsonb_typeof(r.value->'number') = 'number' then (r.value->>'number')::int end as number,
                       r.value->>'name' as name, s.value->>'name' as section, r.value->>'action' as action,
                       case when jsonb_typeof(r.value->'enabled') = 'boolean' then (r.value->>'enabled')::boolean end as enabled,
                       case when jsonb_typeof(r.value->'comment') = 'string' then r.value->>'comment' end as comment,
                       case when jsonb_typeof(r.value->'hitCounts'->'hits') = 'number'
                            then (r.value->'hitCounts'->>'hits')::bigint end as hits,
                       r.value->'hitCounts'->>'lastHit' as last_hit,
                       r.value->'hitCounts'->>'counterState' as counter_state
                from policy_snapshot p
                cross join lateral jsonb_array_elements(case when jsonb_typeof(p.snapshot->'sections') = 'array'
                        then p.snapshot->'sections' else '[]'::jsonb end) with ordinality as s(value, n)
                cross join lateral jsonb_array_elements(case when jsonb_typeof(s.value->'rules') = 'array'
                        then s.value->'rules' else '[]'::jsonb end) with ordinality as r(value, n)
                cross join lateral (select lower(translate(case when jsonb_typeof(r.value->'comment') = 'string'
                        then r.value->>'comment' else '' end, LETTERS)) as folded) c
                cross join lateral (select coalesce(jsonb_typeof(r.value->'uuid') = 'string'
                        and starts_with(lower(r.value->>'uuid'), {3}::text), false) as by_uid) u
                where p.metadata->>'vendor' in ('CP', 'PAN')
                  and (u.by_uid or strpos(c.folded, lower(translate({0}::text, LETTERS))) > 0)
            )
            select t.total, t.excluded as excluded_count, h.*
            from (select count(*) filter (where not excluded)::int as total,
                         count(*) filter (where excluded)::int as excluded from hit) t
            left join lateral (select * from hit where not excluded
                    order by not by_uid, case when enabled then 0 when enabled is null then 1 else 2 end, policy_id, section_n, rule_n
                    limit {2}) h on true
            order by h.policy_id, h.section_n, h.rule_n
            """.replace("LETTERS", LETTERS);

    private final TransactionBoundary transactions;

    public PolicyRuleActivityRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions);
    }

    /**
     * {@code text} is plain text (no wildcard); {@code excludedWord} is given folded, in lower case ASCII. Over the limit,
     * rules found by UID are kept first, then enabled rules, those of unknown state, and disabled ones; the rules stay in
     * policy order.
     */
    public Found search(String text, String excludedWord, int limit) {
        String lower = text.toLowerCase(Locale.ROOT);
        String uidStart = UID_START.matcher(lower).matches() ? lower : null;
        return transactions.inTransaction(db -> {
            var rules = new ArrayList<Rule>();
            var ids = new LinkedHashSet<String>();
            int total = 0, excluded = 0;
            for (var row : db.fetch(SEARCH, text, excludedWord, limit, uidStart)) {
                total = row.get("total", Integer.class);
                excluded = row.get("excluded_count", Integer.class);
                String policyId = row.get("policy_id", String.class);
                if (policyId == null) continue;
                ids.add(policyId);
                rules.add(new Rule(policyId, row.get("rule_id", String.class), row.get("uid", String.class),
                        row.get("number", Integer.class), row.get("name", String.class), row.get("section", String.class),
                        row.get("action", String.class), row.get("enabled", Boolean.class),
                        row.get("comment", String.class), row.get("hits", Long.class),
                        row.get("last_hit", String.class), row.get("counter_state", String.class)));
            }
            var policies = db.fetch("select policy_id, metadata->>'vendor' as vendor, metadata->>'name' as name, "
                    + "metadata->>'containerName' as container_name, collected_at from policy_snapshot "
                    + "where policy_id = any({0}::text[]) order by container_name, name, policy_id",
                    (Object) ids.toArray(String[]::new)).map(row -> new Policy(
                            row.get("policy_id", String.class), row.get("vendor", String.class),
                            row.get("name", String.class), row.get("container_name", String.class),
                            row.get("collected_at", OffsetDateTime.class).toInstant().toString()));
            return new Found(policies, rules, total, excluded);
        });
    }
}

package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Instant;
import java.util.*;

/** Indexed history reads; snapshots and collection paths are never modified. */
public final class PolicyChangeRepository {
    /** includeInitial=false leaves out a policy's initial baseline capture (V150), which is not a change anybody made. */
    public record Filter(Instant from, Instant to, String policy, String device, String changeType, String field, boolean includeInitial) {
        public Filter(Instant from, Instant to, String policy, String device, String changeType, String field) {
            this(from, to, policy, device, changeType, field, true);
        }
    }
    public record Position(Instant time, long revision) {}
    public record Row(long revision, String policy, String ruleId, String ruleKey, String changeType, String time,
                      boolean observed, String actor, String changes, String metadata, String name, Integer number, boolean currentLabel,
                      String collectedAt, boolean initialCapture, String actorState, int actorCandidates, String actorReason) {
        public Row(long revision, String policy, String ruleId, String ruleKey, String changeType, String time,
                   boolean observed, String actor, String changes, String metadata, String name, Integer number, boolean currentLabel,
                   String collectedAt, boolean initialCapture, String actorState, int actorCandidates) {
            this(revision, policy, ruleId, ruleKey, changeType, time, observed, actor, changes, metadata, name, number, currentLabel,
                    collectedAt, initialCapture, actorState, actorCandidates, null);
        }
        public Row(long revision, String policy, String ruleId, String ruleKey, String changeType, String time,
                   boolean observed, String actor, String changes, String metadata, String name, Integer number, boolean currentLabel) {
            this(revision, policy, ruleId, ruleKey, changeType, time, observed, actor, changes, metadata, name, number, currentLabel, time, false);
        }
        public Row(long revision, String policy, String ruleId, String ruleKey, String changeType, String time,
                   boolean observed, String actor, String changes, String metadata, String name, Integer number, boolean currentLabel,
                   String collectedAt, boolean initialCapture) {
            this(revision, policy, ruleId, ruleKey, changeType, time, observed, actor, changes, metadata, name, number, currentLabel,
                    collectedAt, initialCapture, null, 0, null);
        }
        /** The same row with the actor the Panorama config-log join resolved (V208): a name, or the AMBIGUOUS text. */
        public Row withResolvedActor(String resolvedActor, String state, int candidates) {
            return new Row(revision, policy, ruleId, ruleKey, changeType, time, observed, resolvedActor, changes, metadata, name,
                    number, currentLabel, collectedAt, initialCapture, state, candidates, actorReason);
        }
        /** The same row carrying the stored link state and closed reason of an unresolved attribution (no actor change). */
        public Row withAttribution(String state, String reason) {
            return new Row(revision, policy, ruleId, ruleKey, changeType, time, observed, actor, changes, metadata, name,
                    number, currentLabel, collectedAt, initialCapture, state, actorCandidates, reason);
        }
    }
    /**
     * First appearance of a Palo Alto NAT or default-rules section kind in a policy (device group). The history trigger
     * has no way to tell "the rule was added" from "the collector began parsing this rulebase", so every NAT and
     * default rule would otherwise be reported as added once, after the release that started parsing them. An 'added'
     * revision of such a section is treated as initial capture when no earlier revision of the same policy carries that
     * section name. A later addition finds the earlier batch and is reported normally. Section names are fixed by the
     * mapper and only trusted on Palo Alto policies; a Check Point section name is user text and is never classified.
     * Evaluated at read time, so no history row is rewritten and no migration is needed.
     *
     * <p>Whether an earlier revision exists depends only on (policy, collected_at, kind), not on the row, so the probe
     * runs once per distinct triple among the candidate rows (non-initial 'added' revisions of a Palo Alto policy)
     * instead of once per row: the {@code fresh} CTE holds the triples with no earlier revision and {@code first_rev}
     * the candidate revisions that belong to them. Requires a {@code cand(revision_id, policy_id, collected_at, kind)}
     * CTE, where kind is {@link #CANDIDATE_KIND}.
     */
    private static final String KIND = "(select c->>'after' from jsonb_array_elements(h.changes) c where c->>'field' = 'section' limit 1)";
    /** The section kind of a revision that could be a first appearance; null for every other row, so no jsonb work is done for them. */
    static final String CANDIDATE_KIND = "case when h.change_type = 'added' and s.metadata->>'vendor' = 'PAN' then " + KIND + " end";
    static final String FIRST_APPEARANCES;
    static {
        String names = String.join(", ", java.util.stream.Stream.of(PolicySnapshot.PAN_PRE_NAT, PolicySnapshot.PAN_POST_NAT,
            PolicySnapshot.PAN_PRE_DEFAULT, PolicySnapshot.PAN_POST_DEFAULT).map(n -> "'" + n + "'").toList());
        // The probe document is built once per triple, and the existence check is a per-triple index probe that stops at the first earlier match.
        FIRST_APPEARANCES = "triples as materialized (select policy_id, collected_at, kind, "
            + "jsonb_build_array(jsonb_build_object('field'::text, 'section'::text, 'after', kind)) as probe from "
            + "(select distinct policy_id, collected_at, kind from cand where kind in (" + names + ")) d), "
            + "fresh as materialized (select t.policy_id, t.collected_at, t.kind from triples t "
            + "left join lateral (select 1 as earlier from policy_rule_history e where e.policy_id = t.policy_id and e.collected_at < t.collected_at "
            + "and e.changes @> t.probe limit 1) x on true where x.earlier is null), "
            + "first_rev as materialized (select c.revision_id from cand c "
            + "join fresh f on f.policy_id = c.policy_id and f.collected_at = c.collected_at and f.kind = c.kind)";
    }
    private static final String TIME = "coalesce(fn_policy_change_time(h.changed_on), h.collected_at)";
    private static final String UTC_ISO = " at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')";
    private final TransactionBoundary transactions;
    public PolicyChangeRepository(TransactionBoundary transactions) { this.transactions = transactions; }
    public long ceiling() {
        return transactions.inTransaction(db -> db.fetchOne("select coalesce(max(revision_id), 0)::bigint as ceiling from policy_rule_history").get("ceiling", Long.class));
    }
    public List<Row> rows(Filter filter, long ceiling, Position position) {
        var args = new ArrayList<Object>();
        var where = predicates(filter, ceiling, position, args);
        String selection, initial, firstJoin;
        if (filter.includeInitial()) {
            // The newest 500 rows by index order; only those 500 are checked for being a first appearance.
            selection = "page as materialized (select h.revision_id, " + TIME + " as ts from policy_rule_history h join policy_snapshot s on s.policy_id=h.policy_id where "
                + where + " order by " + TIME + " desc, h.revision_id desc limit 500), "
                + "cand as materialized (select h.revision_id, h.policy_id, h.collected_at, " + CANDIDATE_KIND + " as kind from page p "
                + "join policy_rule_history h on h.revision_id = p.revision_id join policy_snapshot s on s.policy_id = h.policy_id where not h.initial_capture), "
                + FIRST_APPEARANCES + " ";
            initial = "(h.initial_capture or fr.revision_id is not null)";
            firstJoin = "left join first_rev fr on fr.revision_id = h.revision_id ";
        } else {
            // Initial captures are left out by the (partial-index) marker before any per-row work; the few remaining
            // candidate rows are narrow, and the probe for first appearances runs once per distinct (policy, batch, kind).
            selection = "cand as materialized (select h.revision_id, h.policy_id, h.collected_at, " + TIME + " as ts, " + CANDIDATE_KIND + " as kind "
                + "from policy_rule_history h join policy_snapshot s on s.policy_id = h.policy_id where " + where + " and not h.initial_capture), "
                + FIRST_APPEARANCES + ", "
                + "page as materialized (select c.revision_id, c.ts from cand c where not exists (select 1 from first_rev fr where fr.revision_id = c.revision_id) "
                + "order by c.ts desc, c.revision_id desc limit 500) ";
            initial = "false";
            firstJoin = "";
        }
        // Labels come from the rule's own history, for the page's rows only (after the limit). A row still missing a label falls
        // back to the policy's current snapshot (currentLabels): the snapshot is expanded once per policy and snapshot version
        // and kept, and the first rule in expansion order wins exactly as "limit 1" over the expansion did.
        String sql = "with " + selection + ", "
            + "lab as materialized (select p.ts, h.revision_id, h.policy_id, h.rule_key, labels.name, labels.number from page p "
            + "join policy_rule_history h on h.revision_id = p.revision_id "
            + "left join lateral (select "
            + "(select coalesce(c->>'after', c->>'before') from policy_rule_history r, jsonb_array_elements(r.changes) c "
            + "where r.policy_id=h.policy_id and r.rule_key=h.rule_key and r.revision_id<=h.revision_id and c->>'field'='name' order by r.revision_id desc limit 1) as name, "
            + "(select coalesce(nullif(c->'after', 'null'::jsonb), c->'before') from policy_rule_history r, jsonb_array_elements(r.changes) c "
            + "where r.policy_id=h.policy_id and r.rule_key=h.rule_key and r.revision_id<=h.revision_id and c->>'field'='number' order by r.revision_id desc limit 1) as number) labels on true) "
            + "select h.revision_id, h.policy_id, h.rule_id, h.rule_key, h.change_type, "
            + "to_char(" + TIME + UTC_ISO + " as time, "
            + "to_char(h.collected_at" + UTC_ISO + " as collected_at, " + initial + " as initial_capture, "
            + "fn_policy_change_time(h.changed_on) is null as observed, h.changed_by, h.changes::text as changes, s.metadata::text as metadata, "
            + "l.name, l.number::text as number, (l.name is null or l.number is null) as label_missing, " + SNAPSHOT_VERSION + " as snapshot_version "
            + "from lab l join policy_rule_history h on h.revision_id = l.revision_id join policy_snapshot s on s.policy_id=h.policy_id " + firstJoin
            + "order by l.ts desc, h.revision_id desc";
        return transactions.inTransaction(db -> {
            var records = db.fetch(sql, args.toArray());
            Map<String, String> versionsMissing = new java.util.LinkedHashMap<>();
            for (var r : records) {
                if (Boolean.TRUE.equals(r.get("label_missing", Boolean.class))) {
                    versionsMissing.put(r.get("policy_id", String.class), r.get("snapshot_version", String.class));
                }
            }
            Map<String, Map<String, String[]>> current = new HashMap<>();
            versionsMissing.forEach((policy, version) -> current.put(policy, currentLabels(db, policy, version)));
            return records.map(r -> {
                String name = r.get("name", String.class);
                String number = r.get("number", String.class);
                boolean currentLabel = false;
                if (Boolean.TRUE.equals(r.get("label_missing", Boolean.class))) {
                    String[] rule = current.getOrDefault(r.get("policy_id", String.class), Map.of()).get(r.get("rule_key", String.class));
                    if (rule != null) {
                        name = name != null ? name : rule[0];
                        number = number != null ? number : rule[1];
                        currentLabel = true;
                    }
                }
                return new Row(
                    r.get("revision_id", Long.class), r.get("policy_id", String.class), r.get("rule_id", String.class), r.get("rule_key", String.class),
                    r.get("change_type", String.class), r.get("time", String.class), r.get("observed", Boolean.class), r.get("changed_by", String.class),
                    r.get("changes", String.class), r.get("metadata", String.class), name, number(number), currentLabel,
                    r.get("collected_at", String.class), Boolean.TRUE.equals(r.get("initial_capture", Boolean.class)));
            });
        });
    }

    /**
     * What the history holds for one rule key: how many revisions of it exist ({@code seen}, 0 = none), when its baseline
     * capture was collected ({@code firstCollectedAt}, null when none of its revisions is an initial capture) and its newest
     * revision that is not an initial capture ({@code newest}, null when there is none). The row carries no label.
     */
    public record RuleTrace(int seen, String firstCollectedAt, Row newest) {}

    /**
     * The newest recorded change of each requested rule of one policy, in a single statement (Policy Insights S9). The
     * keys are history rule keys, matched by exact equality on the {@code (policy_id, rule_key, revision_id)} index; no
     * other row of the policy is read. A revision counts as a baseline capture when it is marked so or is the first
     * appearance of a Palo Alto NAT or default-rules section ({@link #FIRST_APPEARANCES}); neither is a change anybody made.
     * "Newest" is the highest revision id, which only grows with each collection. A key with no revision is absent from the map.
     */
    public Map<String, RuleTrace> latestPerRule(String policyId, Collection<String> ruleKeys) {
        var keys = new ArrayList<>(new LinkedHashSet<>(ruleKeys));
        if (keys.isEmpty()) return Map.of();
        String json;
        try { json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(keys); }
        catch (com.fasterxml.jackson.core.JsonProcessingException impossible) { throw new IllegalStateException(impossible); }
        String sql = "with req as materialized (select k as rule_key from jsonb_array_elements_text({1}::jsonb) k), "
            + "cand as materialized (select h.revision_id, h.policy_id, h.collected_at, h.rule_key, h.initial_capture, "
            + "case when h.initial_capture then null else " + CANDIDATE_KIND + " end as kind "
            + "from req join policy_rule_history h on h.policy_id = {0} and h.rule_key = req.rule_key "
            + "join policy_snapshot s on s.policy_id = h.policy_id), "
            + FIRST_APPEARANCES + ", "
            + "cls as materialized (select c.revision_id, c.rule_key, c.collected_at, (c.initial_capture or f.revision_id is not null) as baseline "
            + "from cand c left join first_rev f on f.revision_id = c.revision_id), "
            + "newest as materialized (select distinct on (c.rule_key) c.rule_key, c.revision_id from cls c where not c.baseline "
            + "order by c.rule_key, c.revision_id desc), "
            + "seen as materialized (select c.rule_key, count(*)::int as n, min(c.collected_at) filter (where c.baseline) as first_at from cls c group by c.rule_key) "
            + "select sn.rule_key as req_key, sn.n as seen, to_char(sn.first_at" + UTC_ISO + " as first_at, "
            + "h.revision_id, h.policy_id, h.rule_id, h.rule_key, h.change_type, "
            + "to_char(" + TIME + UTC_ISO + " as time, to_char(h.collected_at" + UTC_ISO + " as collected_at, "
            + "fn_policy_change_time(h.changed_on) is null as observed, h.changed_by, h.changes::text as changes, s.metadata::text as metadata "
            + "from seen sn left join newest nw on nw.rule_key = sn.rule_key "
            + "left join policy_rule_history h on h.revision_id = nw.revision_id left join policy_snapshot s on s.policy_id = h.policy_id";
        return transactions.inTransaction(db -> {
            Map<String, RuleTrace> out = new LinkedHashMap<>();
            for (var r : db.fetch(sql, policyId, json)) {
                Row row = r.get("revision_id", Long.class) == null ? null : new Row(
                    r.get("revision_id", Long.class), r.get("policy_id", String.class), r.get("rule_id", String.class), r.get("rule_key", String.class),
                    r.get("change_type", String.class), r.get("time", String.class), Boolean.TRUE.equals(r.get("observed", Boolean.class)),
                    r.get("changed_by", String.class), r.get("changes", String.class), r.get("metadata", String.class), null, null, false,
                    r.get("collected_at", String.class), false);
                Integer seen = r.get("seen", Integer.class);
                out.put(r.get("req_key", String.class), new RuleTrace(seen == null ? 0 : seen, r.get("first_at", String.class), row));
            }
            return out;
        });
    }

    /** The snapshot row's version without reading the document (collected_at only grows on replace; the size comes from the TOAST pointer). */
    private static final String SNAPSHOT_VERSION = "to_char(s.collected_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US') "
        + "|| '|' || pg_column_size(s.snapshot)::text";
    /** A policy's current rule labels (rule key -> {name, number as jsonb text}) and the snapshot version they were read from. */
    private record CurrentLabels(String version, Map<String, String[]> byRuleKey) {}
    /**
     * Current-snapshot labels by policy. Expanding a snapshot costs about 33 ms per policy (2026-11-14: 14 policies, 471 ms
     * of every 7-day change-feed read); the expansion is kept until the policy's snapshot version changes.
     */
    private final Map<String, CurrentLabels> currentLabels = new java.util.concurrent.ConcurrentHashMap<>();

    private Map<String, String[]> currentLabels(org.jooq.DSLContext db, String policy, String version) {
        CurrentLabels cached = currentLabels.get(policy);
        if (cached != null && cached.version().equals(version)) {
            return cached.byRuleKey();
        }
        Map<String, String[]> byRuleKey = new HashMap<>();
        String[] readVersion = {version};
        db.fetch("select " + SNAPSHOT_VERSION + " as version, x.rule_key, x.rule->>'name' as name, (x.rule->'number')::text as number "
                + "from policy_snapshot s cross join lateral fn_policy_history_rules(s.snapshot) with ordinality as x(rule_key, rule, ordinal) "
                + "where s.policy_id = {0} order by x.ordinal", policy)
            .forEach(r -> {
                readVersion[0] = r.get("version", String.class);
                // a null key never matched a history row's rule key in the SQL join either
                if (r.get("rule_key", String.class) != null) byRuleKey.putIfAbsent(r.get("rule_key", String.class), new String[] {r.get("name", String.class), r.get("number", String.class)});
            });
        Map<String, String[]> labels = Map.copyOf(byRuleKey);
        currentLabels.put(policy, new CurrentLabels(readVersion[0], labels));
        return labels;
    }
    public Map<String, Object> summary(Filter filter, long ceiling) {
        var args = new ArrayList<Object>();
        var where = predicates(filter, ceiling, null, args);
        // Every non-initial revision in range, narrow; the first-appearance probe runs once per distinct (policy, batch, kind).
        String candidates = "with cand as materialized (select h.revision_id, h.policy_id, h.rule_key, h.change_type, h.changed_by, h.collected_at, "
            + CANDIDATE_KIND + " as kind from policy_rule_history h join policy_snapshot s on s.policy_id = h.policy_id where " + where + " and not h.initial_capture), "
            + FIRST_APPEARANCES + " ";
        String sql;
        if (filter.includeInitial()) {
            // Everything counts, initial captures included; first appearances are only needed for the initial_captures figure.
            sql = candidates + "select count(*)::bigint as total, "
                + "count(distinct case when h.changed_by !~ '^[[:space:]]*$' then h.changed_by end)::bigint as actors, "
                + "count(distinct (h.policy_id, h.rule_key))::bigint as rules, "
                + "count(*) filter (where h.change_type='added')::bigint as added, "
                + "count(*) filter (where h.change_type='modified')::bigint as modified, "
                + "count(*) filter (where h.change_type='removed')::bigint as removed, "
                + "count(*) filter (where h.initial_capture or fr.revision_id is not null)::bigint as initial_captures "
                + "from policy_rule_history h join policy_snapshot s on s.policy_id=h.policy_id left join first_rev fr on fr.revision_id = h.revision_id where " + where;
        } else {
            // Counted rows are the non-initial candidates that are not a first appearance; the (hidden) initial captures
            // are one plain count of the marked rows, so the report can still say what it hides.
            sql = candidates + "select count(*) filter (where fr.revision_id is null)::bigint as total, "
                + "count(distinct case when fr.revision_id is null and c.changed_by !~ '^[[:space:]]*$' then c.changed_by end)::bigint as actors, "
                + "count(distinct (c.policy_id, c.rule_key)) filter (where fr.revision_id is null)::bigint as rules, "
                + "count(*) filter (where fr.revision_id is null and c.change_type='added')::bigint as added, "
                + "count(*) filter (where fr.revision_id is null and c.change_type='modified')::bigint as modified, "
                + "count(*) filter (where fr.revision_id is null and c.change_type='removed')::bigint as removed, "
                + "(count(*) filter (where fr.revision_id is not null) + (select count(*) from policy_rule_history h join policy_snapshot s on s.policy_id=h.policy_id "
                + "where " + where + " and h.initial_capture))::bigint as initial_captures "
                + "from cand c left join first_rev fr on fr.revision_id = c.revision_id";
        }
        return transactions.inTransaction(db -> {
            var r = db.fetchOne(sql, args.toArray());
            return Map.of("total", r.get("total", Long.class), "actors", r.get("actors", Long.class), "rules", r.get("rules", Long.class),
                "counts", Map.of("added", r.get("added", Long.class), "modified", r.get("modified", Long.class), "removed", r.get("removed", Long.class)),
                "initialCaptures", r.get("initial_captures", Long.class), "initialCapturesIncluded", filter.includeInitial());
        });
    }
    /** Range, ceiling, user filters and keyset position; initial-capture handling is the caller's, so the same text serves both scans. */
    private static StringBuilder predicates(Filter filter, long ceiling, Position position, List<Object> args) {
        var where = new StringBuilder(TIME + " >= {0}::timestamptz and " + TIME + " < {1}::timestamptz and h.revision_id <= {2}");
        args.add(filter.from().toString()); args.add(filter.to().toString()); args.add(ceiling);
        if (!filter.policy().isEmpty()) add(where, args, "h.policy_id = {%d}", filter.policy());
        if (!filter.device().isEmpty()) add(where, args, "s.metadata->'targets' @> jsonb_build_array(jsonb_build_object('deviceId', {%d}::text))", filter.device());
        if (!filter.changeType().isEmpty()) add(where, args, "h.change_type = {%d}", filter.changeType());
        if (!filter.field().isEmpty()) add(where, args, "h.changes @> jsonb_build_array(jsonb_build_object('field', {%d}::text))", filter.field());
        if (position != null) {
            int n = args.size(); args.add(position.time().toString()); args.add(position.revision());
            where.append(" and (" + TIME + ", h.revision_id) < ({").append(n).append("}::timestamptz, {").append(n + 1).append("})");
        }
        return where;
    }
    // ---------------------------------------------------------------- Policy Change Investigation (contract 2026-12-16, FROZEN)

    /**
     * One history row of the investigation read (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md sections 6 and 7).
     * {@code vendorTime} is set only when {@code fn_policy_change_time(changed_on)} parses a zoned instant (V145);
     * {@code previousBatchAt} is the {@code collected_at} of the previous history batch of the same policy (the conservative
     * lower bound L of section 6.3; null = none recorded); {@code previousVendorTime} is the newest parseable vendor stamp of an
     * earlier revision of the same {@code (policy_id, rule_key)} (section 6.2 b). {@code initialCapture} includes the Palo
     * Alto NAT/default first appearances ({@link #FIRST_APPEARANCES}). Identifiers are returned exactly as stored.
     * {@code exactLowerBound} (slice 2, section 10.1) is the capture ledger's {@code previous_baseline_at} of the capture that wrote
     * the row: set only when every DIFFED ledger row of that {@code (policy_id, collected_at)} carries one (the earliest is taken);
     * null when the capture predates the ledger (V403) or its baseline time is UNKNOWN.
     */
    public record InvestigationRow(long revision, String policy, String ruleId, String ruleKey, boolean identityFallback,
            String changeType, boolean initialCapture, String collectedAt, String changedOn, String vendorTime, String changedBy,
            String changes, String previousBatchAt, String previousVendorTime, String exactLowerBound, Recorded recorded) {
        /** A row without recorded columns (slice 2 part 1 shape). */
        public InvestigationRow(long revision, String policy, String ruleId, String ruleKey, boolean identityFallback,
                String changeType, boolean initialCapture, String collectedAt, String changedOn, String vendorTime, String changedBy,
                String changes, String previousBatchAt, String previousVendorTime, String exactLowerBound) {
            this(revision, policy, ruleId, ruleKey, identityFallback, changeType, initialCapture, collectedAt, changedOn, vendorTime,
                changedBy, changes, previousBatchAt, previousVendorTime, exactLowerBound, Recorded.NONE);
        }
        /** A row without a ledger bound (slice 1 shape). */
        public InvestigationRow(long revision, String policy, String ruleId, String ruleKey, boolean identityFallback,
                String changeType, boolean initialCapture, String collectedAt, String changedOn, String vendorTime, String changedBy,
                String changes, String previousBatchAt, String previousVendorTime) {
            this(revision, policy, ruleId, ruleKey, identityFallback, changeType, initialCapture, collectedAt, changedOn, vendorTime,
                changedBy, changes, previousBatchAt, previousVendorTime, null, Recorded.NONE);
        }
        public InvestigationRow { recorded = recorded == null ? Recorded.NONE : recorded; }
    }

    /**
     * The columns V405 adds to a history row (contract sections 10.2 and 10.4), exactly as stored, each null = "not recorded".
     * {@code beforeChangedOn}/{@code beforeChangedBy} are the rule's last-modified/last-modifier stamps before the change (removed and
     * modified rows only; {@code beforeVendorTime} is the former parsed as a zoned instant by {@code fn_policy_change_time}, null when it
     * does not parse); the remaining fields are the rule's context at capture ({@code layerRef} is opaque).
     */
    public record Recorded(String beforeChangedOn, String beforeVendorTime, String beforeChangedBy, String layerRef, String container,
            String sectionName, String parentRuleId, String layerName) {
        public static final Recorded NONE = new Recorded(null, null, null, null, null, null, null, null);
        /** True when the capture recorded any context column (a row written before V405 has none). */
        public boolean hasContext() {
            return layerRef != null || container != null || sectionName != null || parentRuleId != null || layerName != null;
        }
    }

    /**
     * The candidate rows of one policy: {@code total} counts the candidates the filter keeps, also beyond {@code limit};
     * {@code initialCaptures} counts the initial captures (and Palo Alto first appearances) among all candidates.
     */
    public record InvestigationRead(List<InvestigationRow> rows, long total, long initialCaptures) {}

    /**
     * The candidate rows of one policy for a half-open range {@code [start, end)} (section 6.2): every row whose stored
     * time ({@code coalesce(vendor instant, collected_at)}) lies in the range, plus every row collected in
     * {@code (start, upper]}, where {@code upper} is the later of the first batch at or after {@code end} and
     * {@code end + horizon} (a row collected later can only have a lower bound at or after {@code end}, or none and lie past
     * the fallback horizon). Placement and grading are the caller's; this read only bounds the set. Initial captures are
     * read only when {@code includeInitial}; {@code total} counts the candidates before the limit.
     */
    public InvestigationRead investigationRows(String policyId, Instant start, Instant end, Instant horizonEnd, boolean includeInitial, int limit) {
        String marked = "with inrange as materialized (select h.revision_id from policy_rule_history h where h.policy_id = {0} "
            + "and " + TIME + " >= {1}::timestamptz and " + TIME + " < {2}::timestamptz "
            + "union select h.revision_id from policy_rule_history h where h.policy_id = {0} and h.collected_at > {1}::timestamptz "
            + "and h.collected_at <= greatest({3}::timestamptz, coalesce((select min(f.collected_at) from policy_rule_history f "
            + "where f.policy_id = {0} and f.collected_at >= {2}::timestamptz), {3}::timestamptz))), "
            + "cand as materialized (select h.revision_id, h.policy_id, h.collected_at, " + CANDIDATE_KIND + " as kind "
            + "from inrange i join policy_rule_history h on h.revision_id = i.revision_id join policy_snapshot s on s.policy_id = h.policy_id "
            + "where not h.initial_capture), " + FIRST_APPEARANCES + ", "
            + "marked as materialized (select h.revision_id, (h.initial_capture or fr.revision_id is not null) as initial "
            + "from inrange i join policy_rule_history h on h.revision_id = i.revision_id left join first_rev fr on fr.revision_id = h.revision_id) ";
        String rowsSql = marked + "select h.revision_id, h.policy_id, h.rule_id, h.rule_key, h.identity_fallback, h.change_type, m.initial, "
            + "to_char(h.collected_at" + UTC_ISO + " as collected_at, h.changed_on, "
            + "to_char(fn_policy_change_time(h.changed_on)" + UTC_ISO + " as vendor_time, h.changed_by, h.changes::text as changes, "
            + "to_char((select max(p.collected_at) from policy_rule_history p where p.policy_id = h.policy_id and p.collected_at < h.collected_at)"
            + UTC_ISO + " as previous_batch, "
            + "to_char((select fn_policy_change_time(p.changed_on) from policy_rule_history p where p.policy_id = h.policy_id "
            + "and p.rule_key = h.rule_key and p.revision_id < h.revision_id and fn_policy_change_time(p.changed_on) is not null "
            + "order by p.revision_id desc limit 1)" + UTC_ISO + " as previous_vendor_time, "
            + "to_char((select case when bool_or(l.previous_baseline_at is null) then null else min(l.previous_baseline_at) end "
            + "from policy_capture_ledger l where l.policy_id = h.policy_id and l.collected_at = h.collected_at and l.outcome = 'DIFFED')"
            + UTC_ISO + " as exact_lower_bound, "
            + "h.before_changed_on, to_char(fn_policy_change_time(h.before_changed_on)" + UTC_ISO + " as before_vendor_time, "
            + "h.before_changed_by, h.layer_ref, h.container, h.section_name, h.parent_rule_id, h.layer_name "
            + "from marked m join policy_rule_history h on h.revision_id = m.revision_id where {4}::boolean or not m.initial "
            + "order by h.revision_id limit {5}::int";
        String countSql = marked + "select count(*) filter (where {4}::boolean or not m.initial)::bigint as total, "
            + "count(*) filter (where m.initial)::bigint as initial from marked m";
        return transactions.inTransaction(db -> {
            List<InvestigationRow> rows = new ArrayList<>();
            for (var r : db.fetch(rowsSql, policyId, start.toString(), end.toString(), horizonEnd.toString(), includeInitial, limit)) {
                rows.add(new InvestigationRow(r.get("revision_id", Long.class), r.get("policy_id", String.class), r.get("rule_id", String.class),
                    r.get("rule_key", String.class), Boolean.TRUE.equals(r.get("identity_fallback", Boolean.class)), r.get("change_type", String.class),
                    Boolean.TRUE.equals(r.get("initial", Boolean.class)), r.get("collected_at", String.class), r.get("changed_on", String.class),
                    r.get("vendor_time", String.class), r.get("changed_by", String.class), r.get("changes", String.class),
                    r.get("previous_batch", String.class), r.get("previous_vendor_time", String.class), r.get("exact_lower_bound", String.class),
                    new Recorded(r.get("before_changed_on", String.class), r.get("before_vendor_time", String.class), r.get("before_changed_by", String.class), r.get("layer_ref", String.class),
                        r.get("container", String.class), r.get("section_name", String.class), r.get("parent_rule_id", String.class),
                        r.get("layer_name", String.class))));
            }
            var counts = db.fetchOne(countSql, policyId, start.toString(), end.toString(), horizonEnd.toString(), includeInitial);
            return new InvestigationRead(rows, counts.get("total", Long.class), counts.get("initial", Long.class));
        });
    }

    /**
     * One stored object row of a revision (V409, contract section 10.3): the definition of an object referenced by a changed cell, as
     * the snapshot document carried it at the change. {@code definition} is the closed-key JSON text ({@code {}} unless RESOLVED);
     * {@code resolution} is RESOLVED, UNRESOLVED, NOT_EXPANDED or CAP_REACHED; {@code objectType} is a closed type word or null.
     */
    public record ObjectRow(long revision, String side, String objectId, String objectType, String definition, String resolution) {}

    /** Revisions read per statement by {@link #objects}. */
    public static final int OBJECT_READ_BATCH = 500;

    /**
     * The object rows of the given revisions (V409), by revision id, ordered by side and object id; a revision with no row is absent
     * (it was captured before V409, or nothing it changed referenced an object). One read per {@link #OBJECT_READ_BATCH} revisions
     * over the table's primary key.
     */
    public Map<Long, List<ObjectRow>> objects(Collection<Long> revisions) {
        if (revisions.isEmpty()) return Map.of();
        List<Long> ids = new ArrayList<>(new LinkedHashSet<>(revisions));
        return transactions.inTransaction(db -> {
            Map<Long, List<ObjectRow>> out = new LinkedHashMap<>();
            for (int from = 0; from < ids.size(); from += OBJECT_READ_BATCH) {
                String json = jsonArray(ids.subList(from, Math.min(ids.size(), from + OBJECT_READ_BATCH)).stream().map(String::valueOf).toList());
                for (var r : db.fetch("select o.revision_id, o.side, o.object_id, o.object_type, o.definition::text as definition, o.resolution "
                        + "from policy_rule_history_object o where o.revision_id in (select (jsonb_array_elements_text({0}::jsonb))::bigint) "
                        + "order by o.revision_id, o.side, o.object_id", json)) {
                    long revision = r.get("revision_id", Long.class);
                    out.computeIfAbsent(revision, k -> new ArrayList<>()).add(new ObjectRow(revision, r.get("side", String.class),
                        r.get("object_id", String.class), r.get("object_type", String.class), r.get("definition", String.class),
                        r.get("resolution", String.class)));
                }
            }
            return out;
        });
    }

    /** One revision of a rule chain, oldest first (section 7.1 replay). */
    public record ChainRevision(long revision, String changeType, boolean initialCapture, String changes) {}

    /**
     * Every revision of the given rule keys of one policy, oldest first, keyed by rule key (section 7.1): one read over the
     * {@code (policy_id, rule_key, revision_id)} index. Keys are matched by exact equality; a key with no revision is absent.
     */
    public Map<String, List<ChainRevision>> ruleChains(String policyId, Collection<String> ruleKeys) {
        if (ruleKeys.isEmpty()) return Map.of();
        String json = jsonArray(ruleKeys);
        return transactions.inTransaction(db -> {
            Map<String, List<ChainRevision>> out = new LinkedHashMap<>();
            for (var r : db.fetch("select h.rule_key, h.revision_id, h.change_type, h.initial_capture, h.changes::text as changes "
                    + "from policy_rule_history h where h.policy_id = {0} and h.rule_key in (select jsonb_array_elements_text({1}::jsonb)) "
                    + "order by h.rule_key, h.revision_id", policyId, json)) {
                out.computeIfAbsent(r.get("rule_key", String.class), k -> new ArrayList<>()).add(new ChainRevision(r.get("revision_id", Long.class),
                    r.get("change_type", String.class), Boolean.TRUE.equals(r.get("initial_capture", Boolean.class)), r.get("changes", String.class)));
            }
            return out;
        });
    }

    /**
     * The comparison baseline's fields of the given rule keys of one policy, as the history trigger diffs them
     * ({@code fn_policy_history_fields} over {@code policy_rule_history_baseline}, never {@code policy_snapshot}; section 7.1).
     * A key present more than once in the baseline maps to null (the trigger never guesses a unique identity for it); a key
     * absent from the baseline is absent from the map.
     */
    public Map<String, String> baselineFields(String policyId, Collection<String> ruleKeys) {
        if (ruleKeys.isEmpty()) return Map.of();
        String json = jsonArray(ruleKeys);
        return transactions.inTransaction(db -> {
            Map<String, String> out = new LinkedHashMap<>();
            for (var r : db.fetch("with r as materialized (select x.rule_key, count(*) as n, min(x.rule::text) as rule "
                    + "from policy_rule_history_baseline b cross join lateral fn_policy_history_rules(b.snapshot) as x(rule_key, rule) "
                    + "where b.policy_id = {0} and x.rule_key in (select jsonb_array_elements_text({1}::jsonb)) group by x.rule_key) "
                    + "select r.rule_key, case when r.n = 1 then fn_policy_history_fields(r.rule::jsonb, "
                    + "(select b.snapshot->'objects' from policy_rule_history_baseline b where b.policy_id = {0}))::text end as fields from r",
                    policyId, json)) {
                out.put(r.get("rule_key", String.class), r.get("fields", String.class));
            }
            return out;
        });
    }

    /**
     * Coverage facts of one policy (section 11): its snapshot metadata and collection time, whether the stored snapshot misses
     * rules ({@link PolicySnapshotRepository#gap}), its failure reason codes, the first and last history batch, and how many
     * collection runs of its container in {@code [start, end)} were incomplete or UNKNOWN ({@code policy_revision}), and the outcome
     * of the capture ledger row (V403) of the stored snapshot's write (null when that write predates the ledger). Null when the policy
     * has no stored snapshot.
     */
    public record Coverage(String policyId, String metadata, String snapshotAt, boolean gapped, List<String> failureReasons,
            String historyStart, String lastBatchAt, long incompleteRuns, String snapshotCaptureOutcome) {
        /** Coverage without a ledger row for the stored snapshot (slice 1 shape). */
        public Coverage(String policyId, String metadata, String snapshotAt, boolean gapped, List<String> failureReasons,
                String historyStart, String lastBatchAt, long incompleteRuns) {
            this(policyId, metadata, snapshotAt, gapped, failureReasons, historyStart, lastBatchAt, incompleteRuns, null);
        }
    }

    public Map<String, Coverage> coverage(Collection<String> policyIds, Instant start, Instant end) {
        if (policyIds.isEmpty()) return Map.of();
        String json = jsonArray(policyIds);
        return transactions.inTransaction(db -> {
            Map<String, Coverage> out = new LinkedHashMap<>();
            for (var r : db.fetch("select s.policy_id, s.metadata::text as metadata, to_char(s.collected_at" + UTC_ISO + " as snapshot_at, "
                    + PolicySnapshotRepository.gap("s.snapshot") + " as gapped, "
                    + "(select coalesce(jsonb_agg(distinct f->>'reason') filter (where f->>'reason' is not null), '[]'::jsonb) "
                    + "from jsonb_array_elements(coalesce(s.snapshot->'failures', '[]'::jsonb)) f)::text as reasons, "
                    + "to_char((select min(h.collected_at) from policy_rule_history h where h.policy_id = s.policy_id)" + UTC_ISO + " as history_start, "
                    + "to_char((select max(h.collected_at) from policy_rule_history h where h.policy_id = s.policy_id)" + UTC_ISO + " as last_batch, "
                    + "(select count(*) from policy_revision v where v.source_id = s.metadata->>'sourceId' and v.container_ref = s.metadata->>'containerId' "
                    + "and v.observed_at >= {1}::timestamptz and v.observed_at < {2}::timestamptz and (not v.complete or v.change_state = 'UNKNOWN'))::bigint as incomplete, "
                    + "(select l.outcome from policy_capture_ledger l where l.policy_id = s.policy_id and l.collected_at = s.collected_at "
                    + "order by l.capture_id desc limit 1) as snapshot_capture "
                    + "from policy_snapshot s where s.policy_id in (select jsonb_array_elements_text({0}::jsonb))", json, start.toString(), end.toString())) {
                List<String> reasons;
                try { reasons = new com.fasterxml.jackson.databind.ObjectMapper().readValue(r.get("reasons", String.class),
                        new com.fasterxml.jackson.core.type.TypeReference<List<String>>() {}); }
                catch (com.fasterxml.jackson.core.JsonProcessingException invalid) { reasons = List.of("UNREADABLE"); }
                out.put(r.get("policy_id", String.class), new Coverage(r.get("policy_id", String.class), r.get("metadata", String.class),
                    r.get("snapshot_at", String.class), Boolean.TRUE.equals(r.get("gapped", Boolean.class)), reasons,
                    r.get("history_start", String.class), r.get("last_batch", String.class), r.get("incomplete", Long.class),
                    r.get("snapshot_capture", String.class)));
            }
            return out;
        });
    }

    /**
     * One capture ledger row (V403, contract section 10.1). {@code failureReasons} are closed reason codes; {@code ambiguousUuidKeys}
     * holds only {@code uuid:} keys (name keys are counted, never stored). Instants are UTC ISO-8601 text.
     */
    public record LedgerEntry(long captureId, String collectedAt, String previousBaselineAt, String outcome, List<String> failureReasons,
            int rowsWritten, int ambiguousKeysBefore, int ambiguousKeysAfter, List<String> ambiguousUuidKeys) {}

    /**
     * The ledger of one policy for a range: {@code ledgerStart}/{@code ledgerStartOutcome} are the policy's first ledger row ever
     * (null when the ledger has none); {@code entries} are the rows collected in {@code (start, first capture at or after end]},
     * oldest first, at most {@code limit}; {@code truncated} says more rows exist in that span.
     */
    public record LedgerRead(String ledgerStart, String ledgerStartOutcome, List<LedgerEntry> entries, boolean truncated) {}

    /** Maximum ledger rows read per policy and run. */
    public static final int MAX_LEDGER_ROWS = 5000;

    /**
     * The capture ledger rows that span {@code [start, end)} for each policy (section 10.1 completeness statement): every row
     * collected after {@code start} up to and including the first capture at or after {@code end} (all rows of that instant).
     */
    public Map<String, LedgerRead> ledger(Collection<String> policyIds, Instant start, Instant end) {
        if (policyIds.isEmpty()) return Map.of();
        return transactions.inTransaction(db -> {
            Map<String, LedgerRead> out = new LinkedHashMap<>();
            for (String policyId : new LinkedHashSet<>(policyIds)) {
                var first = db.fetch("select to_char(l.collected_at" + UTC_ISO + " as collected_at, l.outcome from policy_capture_ledger l "
                    + "where l.policy_id = {0} order by l.collected_at, l.capture_id limit 1", policyId).stream().findFirst();
                List<LedgerEntry> entries = new ArrayList<>();
                boolean truncated = false;
                if (first.isPresent()) {
                    var rows = db.fetch("select l.capture_id, to_char(l.collected_at" + UTC_ISO + " as collected_at, "
                        + "to_char(l.previous_baseline_at" + UTC_ISO + " as previous_baseline_at, l.outcome, "
                        + "array_to_json(coalesce(l.failure_reasons, array[]::text[]))::text as reasons, l.rows_written, "
                        + "l.ambiguous_keys_before, l.ambiguous_keys_after, "
                        + "array_to_json(coalesce(l.ambiguous_uuid_keys, array[]::text[]))::text as uuid_keys "
                        + "from policy_capture_ledger l where l.policy_id = {0} and l.collected_at > {1}::timestamptz "
                        + "and ((select min(n.collected_at) from policy_capture_ledger n where n.policy_id = {0} and n.collected_at >= {2}::timestamptz) is null "
                        + "or l.collected_at <= (select min(n.collected_at) from policy_capture_ledger n where n.policy_id = {0} and n.collected_at >= {2}::timestamptz)) "
                        + "order by l.collected_at, l.capture_id limit {3}::int", policyId, start.toString(), end.toString(), MAX_LEDGER_ROWS + 1);
                    for (var r : rows) {
                        if (entries.size() == MAX_LEDGER_ROWS) { truncated = true; break; }
                        entries.add(new LedgerEntry(r.get("capture_id", Long.class), r.get("collected_at", String.class),
                            r.get("previous_baseline_at", String.class), r.get("outcome", String.class), strings(r.get("reasons", String.class)),
                            r.get("rows_written", Integer.class), r.get("ambiguous_keys_before", Integer.class),
                            r.get("ambiguous_keys_after", Integer.class), strings(r.get("uuid_keys", String.class))));
                    }
                }
                out.put(policyId, new LedgerRead(first.map(r -> r.get("collected_at", String.class)).orElse(null),
                    first.map(r -> r.get("outcome", String.class)).orElse(null), List.copyOf(entries), truncated));
            }
            return out;
        });
    }

    private static List<String> strings(String json) {
        try { return json == null ? List.of() : new com.fasterxml.jackson.databind.ObjectMapper().readValue(json,
                new com.fasterxml.jackson.core.type.TypeReference<List<String>>() {}); }
        catch (com.fasterxml.jackson.core.JsonProcessingException invalid) { return List.of("UNREADABLE"); }
    }

    private static String jsonArray(Collection<String> values) {
        try { return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(new ArrayList<>(new LinkedHashSet<>(values))); }
        catch (com.fasterxml.jackson.core.JsonProcessingException impossible) { throw new IllegalStateException(impossible); }
    }

    private static Integer number(String value) {
        if (value == null || value.equals("null")) return null;
        try { return Integer.valueOf(value); } catch (NumberFormatException invalid) { return null; }
    }
    private static void add(StringBuilder sql, List<Object> args, String predicate, Object value) {
        sql.append(" and ").append(predicate.formatted(args.size())); args.add(value);
    }
}

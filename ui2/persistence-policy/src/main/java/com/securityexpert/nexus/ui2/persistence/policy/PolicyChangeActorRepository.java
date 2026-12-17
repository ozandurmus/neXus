package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Reads and writes for the Palo Alto change-actor join (V208; PO decision record 2026-11-12; design
 * {@code PAN_CHANGE_ACTOR_FROM_PANORAMA_CONFIG_LOG_2026_11_11.md} sections 4 and 6). {@code policy_rule_history} is only
 * read: the link rows are the join's result and cascade with the history row they explain.
 */
public class PolicyChangeActorRepository {
    public static final String MATCHED = "MATCHED";
    public static final String AMBIGUOUS = "AMBIGUOUS";
    public static final String UNKNOWN = "UNKNOWN";
    /** UNKNOWN reason: no stored entry names the rule in the window. Re-evaluated when stored evidence can answer more. */
    public static final String NO_ENTRY = "NO_ENTRY";
    /**
     * UNKNOWN reason: an entry names the rule, but the name of (one of) its administrator(s) is not stored (design section 15:
     * entries stored before the fix keep the keyed administrator reference only). Re-evaluated like {@link #NO_ENTRY}.
     */
    public static final String ADMIN_NAME_UNAVAILABLE = "ADMIN_NAME_UNAVAILABLE";
    /** SQL list of the UNKNOWN reasons that later stored evidence can still turn into an answer. */
    private static final String REEVALUABLE = "('" + NO_ENTRY + "', '" + ADMIN_NAME_UNAVAILABLE + "')";
    public static final String PENDING_OUTCOME_PREFIX = "submitted by ";
    public static final String PENDING_OUTCOME_SUFFIX = ", outcome pending";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Shown when a rule change is anchored only by a Submitted commit whose completion entry has not yet arrived. */
    public static String pendingOutcomeActor(String adminName) {
        return PENDING_OUTCOME_PREFIX + adminName + PENDING_OUTCOME_SUFFIX;
    }

    public static boolean isPendingOutcomeActor(String actor) {
        return actor != null && actor.startsWith(PENDING_OUTCOME_PREFIX) && actor.endsWith(PENDING_OUTCOME_SUFFIX)
            && actor.length() > PENDING_OUTCOME_PREFIX.length() + PENDING_OUTCOME_SUFFIX.length();
    }

    public static String extractPendingOutcomeAdmin(String actor) {
        return isPendingOutcomeActor(actor)
            ? actor.substring(PENDING_OUTCOME_PREFIX.length(), actor.length() - PENDING_OUTCOME_SUFFIX.length())
            : actor;
    }

    /** A history row without a final link. {@code removedChangesJson} is the field diff, read only for a removed rule. */
    public record Pending(long revisionId, String policyId, String ruleKey, String changeType, Instant collectedAt,
            String containerRef, String removedChangesJson) {}

    /** The scope, section and name of a rule as the snapshot stores them (raw; hashed by the caller, never logged). */
    public record RuleIdentity(String scope, String section, String name) {}

    /** One commit config-log entry. {@code time} is {@code yyyy-MM-dd HH:mm:ss}, device-local; {@code jobRef} is {@code path_hmac} when present. */
    public record Commit(String entryRef, String time, String adminRef, String resultClass, String jobRef) {
        public Commit(String entryRef, String time, String adminRef, String resultClass) {
            this(entryRef, time, adminRef, resultClass, null);
        }
    }

    /**
     * One successful change-class config-log entry. {@code time} is {@code yyyy-MM-dd HH:mm:ss}, device-local. {@code ruleRefHmac}
     * is null for an entry stored before its rule reference could be derived; {@code pathHmac} is the keyed hash of its path.
     */
    public record Edit(String evidenceId, String ruleRefHmac, String adminRef, String adminName, String commandClass, String time,
            String pathHmac) {
        public Edit(String evidenceId, String ruleRefHmac, String adminRef, String adminName, String commandClass, String time) {
            this(evidenceId, ruleRefHmac, adminRef, adminName, commandClass, time, null);
        }
    }

    /** The result for one history row. {@code names} are the candidate administrator names (one, two or more, or none). */
    public record Link(long revisionId, String state, String reason, List<String> names) {
        public Link { names = List.copyOf(names); }
    }

    private final TransactionBoundary tx;

    public PolicyChangeActorRepository(TransactionBoundary tx) { this.tx = tx; }

    /**
     * Non-initial history rows of the source's policies, collected since {@code since}, that have no link yet or whose link is
     * still pending a Submitted commit's outcome; newest first, so rows deferred for missing evidence cannot starve newer ones.
     */
    public List<Pending> pending(String sourceId, Instant since, int limit) {
        return pending(sourceId, since, limit, false, Long.MAX_VALUE);
    }

    /**
     * As {@link #pending(String, Instant, int)}; with {@code reevaluate} the rows whose link is {@code UNKNOWN / NO_ENTRY} are
     * returned too (the one-time backfill, after the config log was read again), and only rows with a revision id below
     * {@code beforeRevisionId} so a caller can page through them without meeting a row that stays UNKNOWN twice. A
     * {@code MATCHED} or {@code AMBIGUOUS} link is never returned (apart from the pending-outcome kind).
     */
    public List<Pending> pending(String sourceId, Instant since, int limit, boolean reevaluate, long beforeRevisionId) {
        return tx.inTransaction(db -> db.fetch("select h.revision_id, h.policy_id, h.rule_key, h.change_type, h.collected_at, "
            + "s.metadata->>'containerId' as container, case when h.change_type = 'removed' then h.changes::text end as removed_changes "
            + "from policy_rule_history h join policy_snapshot s on s.policy_id = h.policy_id "
            + "left join policy_change_actor_link l on l.revision_id = h.revision_id "
            + "where s.metadata->>'sourceId' = {0} and (l.revision_id is null or (l.state = 'MATCHED' and l.candidate_names->>0 like 'submitted by %, outcome pending') "
            + "or ({4} and l.state = 'UNKNOWN' and l.reason in " + REEVALUABLE + ")) "
            + "and not h.initial_capture and h.collected_at >= {1}::timestamptz and h.revision_id < {3} order by h.revision_id desc limit {2}",
            sourceId, since.toString(), limit, beforeRevisionId, reevaluate)
            .map(r -> new Pending(r.get("revision_id", Long.class), r.get("policy_id", String.class), r.get("rule_key", String.class),
                r.get("change_type", String.class), r.get("collected_at", java.time.OffsetDateTime.class).toInstant(),
                r.get("container", String.class), r.get("removed_changes", String.class))));
    }

    /**
     * Collection time of the oldest non-initial history row of the source that has no final answer: no link, or an
     * {@code UNKNOWN / NO_ENTRY} link. Where the one-time backfill starts reading the config log again.
     */
    public Optional<Instant> firstUnresolved(String sourceId) {
        return tx.inTransaction(db -> db.fetch("select min(h.collected_at) as t from policy_rule_history h "
            + "join policy_snapshot s on s.policy_id = h.policy_id left join policy_change_actor_link l on l.revision_id = h.revision_id "
            + "where s.metadata->>'sourceId' = {0} and not h.initial_capture and (l.revision_id is null or (l.state = 'UNKNOWN' and l.reason in " + REEVALUABLE + "))",
            sourceId).stream().findFirst().map(r -> r.get("t", java.time.OffsetDateTime.class)).map(java.time.OffsetDateTime::toInstant));
    }

    /** Rule identities for rule keys in the policy's current snapshot (added and modified rules are there; removed ones are not). */
    public Map<String, RuleIdentity> identities(String policyId, List<String> ruleKeys) {
        if (ruleKeys.isEmpty()) return Map.of();
        return tx.inTransaction(db -> {
            Map<String, RuleIdentity> out = new LinkedHashMap<>();
            for (var r : db.fetch("select x.rule_key, x.rule->>'container' as scope, x.rule->>'section' as section, x.rule->>'name' as name "
                + "from policy_snapshot ps cross join lateral fn_policy_history_rules(ps.snapshot) x "
                + "where ps.policy_id = {0} and x.rule_key in (select jsonb_array_elements_text({1}::jsonb))", policyId, json(ruleKeys)))
                out.putIfAbsent(r.get("rule_key", String.class), new RuleIdentity(r.get("scope", String.class), r.get("section", String.class), r.get("name", String.class)));
            return out;
        });
    }

    /** The newest revision observation of the container strictly before {@code before}: the previous collection. */
    public Optional<Instant> previousObservation(String sourceId, String containerRef, Instant before) {
        return tx.inTransaction(db -> db.fetch("select max(observed_at) as t from policy_revision where source_id = {0} "
            + "and container_ref = {1} and observed_at < {2}::timestamptz", sourceId, containerRef, before.toString())
            .stream().findFirst().map(r -> r.get("t", java.time.OffsetDateTime.class)).map(java.time.OffsetDateTime::toInstant));
    }

    /** Commit entries of one source (Submitted, Succeeded, Failed), ordered by device time and entry ref. */
    public List<Commit> commits(String sourceId) {
        return tx.inTransaction(db -> db.fetch("select entry_ref, to_char(change_time, 'YYYY-MM-DD HH24:MI:SS') as t, admin_ref, "
            + "result_class, path_hmac from policy_change_evidence where source_id = {0} and evidence_kind = 'PAN_CONFIG_LOG' "
            + "and command_class = 'commit' and change_time is not null and result_class in ('Submitted', 'Succeeded', 'Failed') "
            + "order by change_time, entry_ref", sourceId)
            .map(r -> new Commit(r.get("entry_ref", String.class), r.get("t", String.class), r.get("admin_ref", String.class),
                r.get("result_class", String.class), r.get("path_hmac", String.class))));
    }

    /** Successful commit entries with device time in {@code (from, to]}, ascending; times are {@code yyyy-MM-dd HH:mm:ss}. */
    public List<String> commitTimes(String sourceId, String from, String to) {
        return tx.inTransaction(db -> db.fetch("select to_char(change_time, 'YYYY-MM-DD HH24:MI:SS') as t from policy_change_evidence "
            + "where source_id = {0} and evidence_kind = 'PAN_CONFIG_LOG' and command_class = 'commit' and result_class = 'Succeeded' "
            + "and change_time > {1}::timestamp and change_time <= {2}::timestamp order by change_time", sourceId, from, to)
            .map(r -> r.get("t", String.class)));
    }

    /** The newest successful commit strictly before {@code before} (device time), if the evidence holds one. */
    public Optional<String> commitBefore(String sourceId, String before) {
        return tx.inTransaction(db -> db.fetch("select to_char(max(change_time), 'YYYY-MM-DD HH24:MI:SS') as t from policy_change_evidence "
            + "where source_id = {0} and evidence_kind = 'PAN_CONFIG_LOG' and command_class = 'commit' and result_class = 'Succeeded' "
            + "and change_time < {1}::timestamp", sourceId, before).stream().findFirst().map(r -> r.get("t", String.class)));
    }

    /**
     * Successful configuration-change entries that name a rule or carry a path hash, device time in {@code (from, to]}, ascending
     * by time. An entry without a stored name is returned too: the resolver must see that a candidate exists even when its
     * administrator cannot be named (design section 15).
     */
    public List<Edit> edits(String sourceId, String from, String to) {
        return tx.inTransaction(db -> db.fetch("select evidence_id, rule_ref_hmac, admin_ref, admin_name, command_class, path_hmac, "
            + "to_char(change_time, 'YYYY-MM-DD HH24:MI:SS') as t from policy_change_evidence where source_id = {0} "
            + "and evidence_kind = 'PAN_CONFIG_LOG' and (rule_ref_hmac is not null or path_hmac is not null) and result_class = 'Succeeded' "
            + "and command_class in ('add', 'clone', 'delete', 'edit', 'move', 'rename', 'set') "
            + "and change_time > {1}::timestamp and change_time <= {2}::timestamp order by change_time, evidence_id", sourceId, from, to)
            .map(r -> new Edit(r.get("evidence_id", String.class), r.get("rule_ref_hmac", String.class), r.get("admin_ref", String.class),
                r.get("admin_name", String.class), r.get("command_class", String.class), r.get("t", String.class),
                r.get("path_hmac", String.class))));
    }

    /**
     * Stored administrator names by keyed administrator reference ({@code admin_ref}, 64 hex): the same keyed hash means the
     * same administrator text, so a name stored on one entry names every entry with that reference. In memory only; never
     * logged. Names cleared by {@link #clearExpiredNames} are not returned.
     */
    public Map<String, String> adminNames(String sourceId) {
        return tx.inTransaction(db -> {
            Map<String, String> out = new LinkedHashMap<>();
            for (var r : db.fetch("select distinct on (admin_ref) admin_ref, admin_name from policy_change_evidence where source_id = {0} "
                + "and evidence_kind = 'PAN_CONFIG_LOG' and admin_name is not null and char_length(admin_ref) = 64 and admin_ref !~ '[^0-9a-f]' "
                + "order by admin_ref, change_time desc nulls last, evidence_id", sourceId))
                out.put(r.get("admin_ref", String.class), r.get("admin_name", String.class));
            return out;
        });
    }

    /**
     * History rows of the source whose link is {@code UNKNOWN} for a reason later evidence can answer ({@code NO_ENTRY},
     * {@code ADMIN_NAME_UNAVAILABLE}) and was written before the newest stored evidence row that carries an administrator name:
     * only then can the stored evidence answer more than it did. Newest first. A re-evaluated link gets a new
     * {@code resolved_at} ({@link #saveLinks} or {@link #touchLinks}), so it is not returned again until a newer named entry
     * is stored.
     */
    public List<Pending> relinkCandidates(String sourceId, int limit) {
        return tx.inTransaction(db -> db.fetch("select h.revision_id, h.policy_id, h.rule_key, h.change_type, h.collected_at, "
            + "s.metadata->>'containerId' as container, case when h.change_type = 'removed' then h.changes::text end as removed_changes "
            + "from policy_rule_history h join policy_snapshot s on s.policy_id = h.policy_id "
            + "join policy_change_actor_link l on l.revision_id = h.revision_id "
            + "where s.metadata->>'sourceId' = {0} and l.state = 'UNKNOWN' and l.reason in " + REEVALUABLE + " and not h.initial_capture "
            + "and l.resolved_at < (select max(e.observed_at) from policy_change_evidence e where e.source_id = {0} "
            + "and e.evidence_kind = 'PAN_CONFIG_LOG' and e.admin_name is not null) "
            + "order by h.revision_id desc limit {1}", sourceId, limit)
            .map(r -> new Pending(r.get("revision_id", Long.class), r.get("policy_id", String.class), r.get("rule_key", String.class),
                r.get("change_type", String.class), r.get("collected_at", java.time.OffsetDateTime.class).toInstant(),
                r.get("container", String.class), r.get("removed_changes", String.class))));
    }

    /** Marks re-evaluable UNKNOWN links as looked at now without changing their answer (a re-evaluation that was deferred). */
    public int touchLinks(String jobId, List<Long> revisionIds) {
        if (revisionIds.isEmpty()) return 0;
        return tx.inTransaction(db -> db.execute("update policy_change_actor_link set resolved_at = now(), resolved_job_id = {1} "
            + "where revision_id in (select jsonb_array_elements_text({0}::jsonb)::bigint) and state = 'UNKNOWN' and reason in " + REEVALUABLE,
            jsonLongs(revisionIds), jobId));
    }

    /** The links of the given history rows (rows without a link are absent from the map). */
    public Map<Long, Link> links(List<Long> revisionIds) {
        if (revisionIds.isEmpty()) return Map.of();
        return tx.inTransaction(db -> {
            Map<Long, Link> out = new LinkedHashMap<>();
            for (var r : db.fetch("select revision_id, state, reason, candidate_names::text as names from policy_change_actor_link "
                + "where revision_id in (select jsonb_array_elements_text({0}::jsonb)::bigint)", jsonLongs(revisionIds))) {
                long id = r.get("revision_id", Long.class);
                out.put(id, new Link(id, r.get("state", String.class), r.get("reason", String.class), names(r.get("names", String.class))));
            }
            return out;
        });
    }

    /** The candidate administrator names of one history row (empty when none or not linked). For authorised roles only. */
    public List<String> candidates(long revisionId) {
        return links(List.of(revisionId)).getOrDefault(revisionId, new Link(revisionId, UNKNOWN, "NOT_LINKED", List.of())).names();
    }

    /**
     * Stores the results; a history row with a final MATCHED or AMBIGUOUS link keeps its link, while a pending-outcome link is
     * updated once the outcome arrives and an {@code UNKNOWN / NO_ENTRY} link may be re-evaluated (the backfill, after the log was read again).
     */
    public int saveLinks(String jobId, List<Link> links) {
        return tx.inTransaction(db -> {
            int stored = 0;
            for (Link l : links)
                stored += db.execute("insert into policy_change_actor_link(revision_id, state, reason, admin_count, candidate_names, resolved_job_id) "
                    + "values ({0},{1},{2},{3},{4}::jsonb,{5}) on conflict (revision_id) do update set "
                    + "state = excluded.state, reason = excluded.reason, admin_count = excluded.admin_count, "
                    + "candidate_names = excluded.candidate_names, resolved_job_id = excluded.resolved_job_id, resolved_at = now() "
                    + "where (policy_change_actor_link.state = 'MATCHED' and policy_change_actor_link.candidate_names->>0 like 'submitted by %, outcome pending') "
                    + "or (policy_change_actor_link.state = 'UNKNOWN' and policy_change_actor_link.reason in " + REEVALUABLE + ")",
                    l.revisionId(), l.state(), l.reason(), l.names().size(), json(l.names()), jobId);
            return stored;
        });
    }

    /** Clears pending-outcome links whose Submitted commit later resolved to Failed (leaving the history row deferred). */
    public int deletePendingOutcomeLinks(List<Long> revisionIds) {
        if (revisionIds.isEmpty()) return 0;
        return tx.inTransaction(db -> db.execute("delete from policy_change_actor_link "
            + "where revision_id in (select jsonb_array_elements_text({0}::jsonb)::bigint) "
            + "and state = 'MATCHED' and candidate_names->>0 like 'submitted by %, outcome pending'", jsonLongs(revisionIds)));
    }

    /**
     * PO D5: the name lives as long as the history row it explains. A name on an evidence row that no link row can still use
     * (older than the edit lookback) is cleared; a name that a link row copied stays on the link row only.
     */
    public int clearExpiredNames(String sourceId, String olderThanDeviceTime) {
        return tx.inTransaction(db -> db.execute("update policy_change_evidence set admin_name = null where source_id = {0} "
            + "and admin_name is not null and change_time < {1}::timestamp", sourceId, olderThanDeviceTime));
    }

    private static List<String> names(String json) {
        try {
            List<String> out = new ArrayList<>();
            JSON.readTree(json).forEach(n -> out.add(n.asText()));
            return out;
        } catch (java.io.IOException invalid) { return List.of(); }
    }

    private static String jsonLongs(List<Long> values) {
        try { return JSON.writeValueAsString(values); }
        catch (JsonProcessingException impossible) { return "[]"; }
    }

    private static String json(List<String> values) {
        try { return JSON.writeValueAsString(new ArrayList<>(values)); }
        catch (JsonProcessingException impossible) { return "[]"; }
    }
}

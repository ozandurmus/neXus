package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.Row;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.RuleTrace;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The last recorded change of each rule an insight names (Policy Insights next-phase design step S9). Stored history only:
 * one read for all involved rules, projected through {@link PolicyChangesService} (its actor resolution and closed reason
 * words), nothing computed from the clock and nothing stored.
 *
 * <p>The trace never says a change caused a finding. A finding also depends on objects, rule order and other rules that
 * the rule history does not cover; the screen says so in one fixed sentence.
 *
 * <p>Identity: a rule is joined to its history by the history rule key (the Java twin of {@code fn_policy_history_rules}),
 * by exact equality, and only when that key and the rule id occur once in the snapshot. A rule that fails this reads
 * {@link #ID_NOT_COMPARABLE}, never a guess. The history writer skips a duplicated key, so there is no row to read for it.
 */
final class PolicyInsightChangeTrace {
    private static final Logger LOG = LoggerFactory.getLogger(PolicyInsightChangeTrace.class);

    /** At most this many rules are traced; the rest are counted in {@code moreRules}. */
    static final int RULE_CAP = 20;
    /** Whole-trace states: the history was read, or it could not be and nothing is claimed. */
    static final String READ = "READ";
    static final String UNKNOWN = "UNKNOWN";
    /** Per-rule states. */
    static final String CHANGE_RECORDED = "CHANGE_RECORDED";
    static final String NO_CHANGE_SINCE_FIRST_COLLECTION = "NO_CHANGE_SINCE_FIRST_COLLECTION";
    static final String NO_HISTORY = "NO_HISTORY";
    static final String ID_NOT_COMPARABLE = "ID_NOT_COMPARABLE";
    static final Set<String> TRACE_STATES = Set.of(READ, UNKNOWN);
    static final Set<String> RULE_STATES = Set.of(CHANGE_RECORDED, NO_CHANGE_SINCE_FIRST_COLLECTION, NO_HISTORY, ID_NOT_COMPARABLE);

    private PolicyInsightChangeTrace() {}

    /** The answer when no history reader is wired (unit tests without a database): not read, so UNKNOWN, never an empty list. */
    static Map<String, Object> unknown() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("traceState", UNKNOWN);
        out.put("rules", List.of());
        out.put("moreRules", 0);
        return out;
    }

    static Map<String, Object> build(PolicyChangesService changes, PolicySnapshot snapshot, List<PolicyInsights.RuleRef> refs) {
        if (changes == null || snapshot == null || snapshot.metadata() == null) return unknown();
        String policyId = snapshot.metadata().id();
        if (policyId == null || policyId.isBlank() || !PolicyInsights.VENDORS.contains(snapshot.metadata().vendor())) return unknown();
        var wanted = new LinkedHashSet<String>();
        for (var ref : refs) wanted.add(ref.ruleId());
        List<String> ids = new ArrayList<>(wanted);
        List<String> traced = ids.subList(0, Math.min(RULE_CAP, ids.size()));

        // The history key of each rule id, only where the key and the id are each unique in the snapshot.
        Map<String, Integer> keyOccurrences = new HashMap<>();
        Map<String, Integer> idOccurrences = new HashMap<>();
        Map<String, String> keyById = new HashMap<>();
        for (var section : snapshot.sections()) {
            for (var rule : section.rules()) {
                String key = PolicyDisabledRuleFacts.historyRuleKey(section, rule);
                keyOccurrences.merge(key, 1, Integer::sum);
                if (rule.id() != null) { idOccurrences.merge(rule.id(), 1, Integer::sum); keyById.put(rule.id(), key); }
            }
        }
        Map<String, String> comparable = new LinkedHashMap<>();
        for (String id : traced) {
            String key = keyById.get(id);
            if (key != null && !id.isEmpty() && keyOccurrences.getOrDefault(key, 0) == 1 && idOccurrences.getOrDefault(id, 0) == 1) comparable.put(id, key);
        }

        Map<String, RuleTrace> history;
        Map<Long, Map<String, Object>> projected = new HashMap<>();
        try {
            history = comparable.isEmpty() ? Map.of() : changes.latestPerRule(policyId, comparable.values());
            // The actor of each newest row, resolved by the same path as the change feed.
            var rows = new ArrayList<Row>();
            for (var trace : history.values()) if (trace.newest() != null) rows.add(trace.newest());
            for (Row row : changes.enrich(rows)) projected.put(row.revision(), changes.project(row, false));
        } catch (RuntimeException unreadable) {
            LOG.warn("Policy rule history could not be read for the insight change trace; the trace stays UNKNOWN ({})", unreadable.getClass().getSimpleName());
            return unknown();
        }

        List<Map<String, Object>> entries = new ArrayList<>();
        for (String id : traced) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("ruleId", id);
            String key = comparable.get(id);
            RuleTrace trace = key == null ? null : history.get(key);
            if (key == null) entry.put("ruleTraceState", ID_NOT_COMPARABLE);
            else if (trace == null || trace.seen() == 0) entry.put("ruleTraceState", NO_HISTORY);
            else if (trace.newest() == null) {
                entry.put("ruleTraceState", NO_CHANGE_SINCE_FIRST_COLLECTION);
                entry.put("firstCollectionAt", trace.firstCollectedAt());
            } else {
                Map<String, Object> view = projected.get(trace.newest().revision());
                if (view == null) return unknown();
                entry.put("ruleTraceState", CHANGE_RECORDED);
                entry.put("changeType", view.get("changeType"));
                // changedAt is the stored time: the vendor's stamp, or the collection time when changedAtBasis says so.
                entry.put("changedAt", trace.newest().time());
                entry.put("changedAtBasis", view.get("changedAtBasis"));
                entry.put("changedFields", view.get("changedFields"));
                entry.put("actorName", view.get("actorName"));
                entry.put("attributionState", view.get("attributionState"));
                entry.put("actorReason", view.get("actorReason"));
            }
            entries.add(entry);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("traceState", READ);
        out.put("rules", entries);
        out.put("moreRules", ids.size() - traced.size());
        return out;
    }
}

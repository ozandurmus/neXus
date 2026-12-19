package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * How long Overwatch has observed a policy package and each of its rules (cleanup design Q19, section 4.2): the lower bound the
 * Unused queue needs before it offers a rule. Read only from what Overwatch itself stored:
 * <ul>
 *   <li><b>Package observation start:</b> the earliest stored evidence that the package was collected: the earliest
 *       {@code policy_rule_history} revision and, when readable, the earliest {@code policy_capture_ledger} row of the package. A
 *       lower bound, never an invented start. No evidence at all is UNKNOWN.</li>
 *   <li><b>Rule observation start:</b> the instant of the rule's latest {@code added} revision that is not the initial capture (a rule
 *       created after the first collection), else the package start (the rule was there from the first collection). A rule whose
 *       history key is not unique in the snapshot is UNKNOWN.</li>
 * </ul>
 * Instants are ISO-8601 UTC. Ages are measured against the collection time of the evidence, never the wall clock.
 */
final class PolicyObservationFacts {
    private static final Logger LOG = LoggerFactory.getLogger(PolicyObservationFacts.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ISO = "YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"";

    private PolicyObservationFacts() {}

    /**
     * @param wired        false when no history store is wired (unit tests): the observation gate is then not applied
     * @param readable     false when the history store could not be read: every start is UNKNOWN (fail closed)
     * @param packageStart earliest stored evidence of the package's collection, or null (UNKNOWN)
     * @param ruleStart    rule id to the rule's observation start; absent or null is UNKNOWN
     */
    record Result(boolean wired, boolean readable, String packageStart, Map<String, String> ruleStart) {
        static final Result NOT_WIRED = new Result(false, true, null, Map.of());
        static Result unreadable() { return new Result(true, false, null, Map.of()); }
    }

    /** The rule ids of {@code hygiene} that carry an {@code unused} finding: the only rules whose observation the gate needs. */
    static Set<String> unusedCandidates(PolicyHygiene.Result hygiene) {
        java.util.HashSet<String> ids = new java.util.HashSet<>();
        hygiene.rules().forEach((id, a) -> {
            if (a.findings().stream().anyMatch(f -> "unused".equals(f.findingClass()))) ids.add(id);
        });
        return ids;
    }

    static Result read(TransactionBoundary transactions, PolicySnapshot snapshot, Set<String> candidateIds) {
        if (transactions == null || snapshot == null || snapshot.metadata() == null) return Result.NOT_WIRED;
        String policyId = snapshot.metadata().id();
        if (policyId == null || policyId.isBlank()) return Result.unreadable();
        String packageStart;
        try {
            Optional<String> start = packageStart(transactions, policyId);
            if (start == null) return Result.NOT_WIRED; // a boundary that runs nothing (a test double) is not a store that answered
            packageStart = start.orElse(null);
        } catch (RuntimeException unavailable) {
            LOG.warn("Policy observation start could not be read; the Unused observation gate fails closed ({})", unavailable.getClass().getSimpleName());
            return Result.unreadable();
        }
        Map<String, Integer> occurrences = new HashMap<>();
        for (Section section : snapshot.sections()) {
            for (Rule rule : section.rules()) occurrences.merge(PolicyDisabledRuleFacts.historyRuleKey(section, rule), 1, Integer::sum);
        }
        Map<String, String> starts = new LinkedHashMap<>();
        List<Map<String, String>> items = new ArrayList<>();
        for (Section section : snapshot.sections()) {
            if (PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), section)) continue;
            for (Rule rule : section.rules()) {
                if (rule.id() == null || rule.id().isEmpty() || !candidateIds.contains(rule.id())) continue;
                if (occurrences.getOrDefault(PolicyDisabledRuleFacts.historyRuleKey(section, rule), 0) != 1) { starts.put(rule.id(), null); continue; }
                Map<String, String> item = new LinkedHashMap<>();
                item.put("id", rule.id());
                item.put("uuid", rule.uuid() == null ? "" : rule.uuid());
                item.put("source", section.source());
                item.put("section", section.name());
                item.put("name", rule.name());
                items.add(item);
                starts.put(rule.id(), packageStart);
            }
        }
        if (!items.isEmpty()) {
            Map<String, String> added;
            try {
                added = addedAfterBaseline(transactions, policyId, items);
            } catch (RuntimeException unavailable) {
                LOG.warn("Policy rule creation times could not be read; the Unused observation gate fails closed ({})", unavailable.getClass().getSimpleName());
                return Result.unreadable();
            }
            if (added != null) added.forEach(starts::put);
        }
        return new Result(true, true, packageStart, Map.copyOf(withNullsAllowed(starts)));
    }

    // Map.copyOf refuses null values; an UNKNOWN start is an empty-string marker in the copy and read back as null.
    private static Map<String, String> withNullsAllowed(Map<String, String> in) {
        Map<String, String> out = new LinkedHashMap<>();
        in.forEach((k, v) -> out.put(k, v == null ? "" : v));
        return out;
    }

    /** The earliest stored evidence of the package's collection; null when the boundary ran nothing, empty when no evidence exists. */
    private static Optional<String> packageStart(TransactionBoundary transactions, String policyId) {
        Optional<String> history = transactions.inTransaction(db -> Optional.ofNullable(db.fetchOptional(
                "select to_char(min(collected_at) at time zone 'UTC', '" + ISO + "') as t from policy_rule_history where policy_id = {0}", policyId)
                .map(r -> r.get("t", String.class)).orElse(null)));
        if (history == null) return null;
        Optional<String> ledger = Optional.empty();
        try {
            Optional<String> read = transactions.inTransaction(db -> Optional.ofNullable(db.fetchOptional(
                    "select to_char(min(collected_at) at time zone 'UTC', '" + ISO + "') as t from policy_capture_ledger where policy_id = {0}", policyId)
                    .map(r -> r.get("t", String.class)).orElse(null)));
            if (read != null) ledger = read;
        } catch (RuntimeException ledgerUnavailable) { /* the history alone is a sound lower bound */ }
        if (history.isEmpty()) return ledger;
        if (ledger.isEmpty()) return history;
        return history.get().compareTo(ledger.get()) <= 0 ? history : ledger; // fixed-width ISO strings sort as instants
    }

    private static Map<String, String> addedAfterBaseline(TransactionBoundary transactions, String policyId, List<Map<String, String>> items) {
        String itemsJson;
        try {
            itemsJson = JSON.writeValueAsString(items);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
        String sql = "with req as ("
                + "select item->>'id' as rule_id, "
                + "case when coalesce(item->>'uuid', '') <> '' then 'uuid:' || (item->>'uuid') "
                + "else 'name:' || jsonb_build_array(item->>'source', item->>'section', item->>'name')::text end as rule_key "
                + "from jsonb_array_elements({1}::jsonb) item) "
                + "select req.rule_id, a.collected_at as added_at, a.initial_capture as added_initial "
                + "from req join lateral ("
                + "select to_char(h.collected_at at time zone 'UTC', '" + ISO + "') as collected_at, h.initial_capture "
                + "from policy_rule_history h where h.policy_id = {0} and h.rule_key = req.rule_key and h.change_type = 'added' "
                + "order by h.collected_at desc, h.revision_id desc limit 1) a on true";
        return transactions.inTransaction(db -> {
            Map<String, String> out = new LinkedHashMap<>();
            for (var r : db.fetch(sql, policyId, itemsJson)) {
                String id = r.get("rule_id", String.class);
                if (id == null || Boolean.TRUE.equals(r.get("added_initial", Boolean.class))) continue; // initial capture: the package start applies
                String at = r.get("added_at", String.class);
                if (at != null) out.put(id, at);
            }
            return out;
        });
    }

    /** The rule's start instant from a result, or null when UNKNOWN. */
    static String startOf(Result result, String ruleId) {
        String s = result.ruleStart().get(ruleId);
        return s == null || s.isEmpty() ? null : s;
    }
}

package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The newest real change of each rule in the stored policy change history, for {@link RuleReferenceDates} (PO 2026-12-25).
 * The first capture is not a change. An entry that only changes the rule number, or only fills a field that was empty before,
 * is not a change either. The time of an entry is the collection that saw it. Read only; no field value leaves this class.
 */
final class PolicyRuleChangeFacts {
    private static final Logger LOG = LoggerFactory.getLogger(PolicyRuleChangeFacts.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    /** How far back entries are read: well past the oldest window a mark or a group asks about. */
    static final Duration READ_BACK = Duration.ofDays(400);
    /** The history's placeholder for an object name the snapshot could not resolve. */
    private static final String UNRESOLVED = "Unresolved object";

    private PolicyRuleChangeFacts() {}

    static RuleReferenceDates.History read(TransactionBoundary transactions, PolicySnapshot snapshot) {
        if (transactions == null) return RuleReferenceDates.History.NONE;
        String policyId = snapshot.metadata().id();
        try {
            Instant collected;
            try { collected = Instant.parse(snapshot.metadata().collectedAt()); }
            catch (RuntimeException undated) { collected = Instant.EPOCH.plus(READ_BACK); }
            String since = collected.minus(READ_BACK).toString();
            RuleReferenceDates.History read = transactions.inTransaction(db -> {
                Map<String, RuleReferenceDates.Change> newest = new LinkedHashMap<>();
                var rows = db.fetch("select rule_key, change_type, to_char(collected_at at time zone 'UTC', "
                        + "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') as at, changes::text as changes from policy_rule_history "
                        + "where policy_id = {0} and not initial_capture and change_type in ('added', 'modified') "
                        + "and collected_at >= {1}::timestamptz order by collected_at desc, revision_id desc", policyId, since);
                for (var row : rows) {
                    String key = row.get("rule_key", String.class);
                    if (newest.containsKey(key)) continue;
                    boolean added = "added".equals(row.get("change_type", String.class));
                    if (!added && !realChange(row.get("changes", String.class))) continue;
                    newest.put(key, new RuleReferenceDates.Change(Instant.parse(row.get("at", String.class)), added));
                }
                return new RuleReferenceDates.History(true, newest);
            });
            // A boundary that runs nothing (a test double) is not a store that answered.
            return read == null ? RuleReferenceDates.History.NONE : read;
        } catch (RuntimeException unavailable) {
            LOG.warn("Policy rule change history could not be read; stamped rules stay without a last change ({})",
                    unavailable.getClass().getSimpleName());
            return RuleReferenceDates.History.UNREADABLE;
        }
    }

    /** True when a modified entry's {@code changes} hold more than a renumbering or the filling of empty fields. */
    static boolean realChange(String changes) {
        JsonNode entries;
        try { entries = JSON.readTree(changes); }
        catch (java.io.IOException unreadable) { return true; /* Fail safe: an unreadable entry counts as a change. */ }
        for (JsonNode entry : entries) {
            if ("number".equals(entry.path("field").asText())) continue;
            if (!onlyFills(entry.get("before"), entry.get("after"))) return true;
        }
        return false;
    }

    private static boolean onlyFills(JsonNode before, JsonNode after) {
        if (empty(before) || before.equals(after)) return true;
        if (after == null) return false;
        if (before.isObject() && after.isObject()) {
            Set<String> keys = new TreeSet<>();
            before.fieldNames().forEachRemaining(keys::add);
            after.fieldNames().forEachRemaining(keys::add);
            return keys.stream().allMatch(k -> onlyFills(before.get(k), after.get(k)));
        }
        if (before.isArray() && after.isArray() && before.size() == after.size()) {
            for (int i = 0; i < before.size(); i++) if (!onlyFills(before.get(i), after.get(i))) return false;
            return true;
        }
        return false;
    }

    private static boolean empty(JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) return true;
        if (value.isTextual()) return value.asText().isEmpty() || UNRESOLVED.equals(value.asText());
        return value.isContainerNode() && value.isEmpty();
    }
}

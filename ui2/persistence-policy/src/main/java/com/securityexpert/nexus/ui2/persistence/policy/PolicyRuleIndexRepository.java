package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.Collection;
import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Reads the rule list index of V460: one narrow row per stored Check Point and Palo Alto rule, derived from the current
 * {@code policy_snapshot} rows by a database trigger. No snapshot document is read and nothing is written here.
 */
public final class PolicyRuleIndexRepository {

    /**
     * One indexed policy. {@code complete} false: the stored snapshot is missing rules, so a rule that is not found may
     * still exist. {@code collectedAt} is the age of the evidence (UTC, ISO-8601).
     */
    public record Policy(String policyId, String vendor, String sourceId, String sourceName, String containerId,
            String containerName, String name, boolean complete, int ruleCount, String collectedAt) {
    }

    /** One stored rule; {@code sectionSource} is the Palo Alto scope that owns it, the Check Point rulebase word otherwise. */
    public record Rule(String policyId, int ordinal, String uid, String name, int number, Boolean enabled, String action,
            String sectionName, String sectionSource) {
    }

    public record Found(List<Policy> policies, List<Rule> rules) {
    }

    private static final String RULE_COLUMNS = "i.policy_id, i.ordinal, i.uid, i.name, i.number, i.enabled, i.action, "
            + "i.section_name, i.section_source";

    private final TransactionBoundary transactions;

    public PolicyRuleIndexRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions);
    }

    /**
     * Every indexed policy, and every rule whose UID or name equals one of {@code keys} (exact text; surrounding ASCII
     * white space of a stored name is representation only) or whose number is one of {@code numbers} inside
     * {@code numberPolicyId} (null: no number search).
     */
    public Found search(Collection<String> keys, String numberPolicyId, Collection<Integer> numbers) {
        String[] wanted = keys.toArray(String[]::new);
        Integer[] wantedNumbers = numberPolicyId == null ? new Integer[0] : numbers.toArray(Integer[]::new);
        String numberPolicy = numberPolicyId == null ? "" : numberPolicyId;
        return transactions.inTransaction(db -> {
            var policies = db.fetch("select policy_id, vendor, source_id, source_name, container_id, container_name, "
                    + "policy_name, complete, rule_count, "
                    + "to_char(collected_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') as collected "
                    + "from policy_rule_index_policy order by policy_id").map(row -> new Policy(
                            row.get("policy_id", String.class), row.get("vendor", String.class),
                            row.get("source_id", String.class), row.get("source_name", String.class),
                            row.get("container_id", String.class), row.get("container_name", String.class),
                            row.get("policy_name", String.class), Boolean.TRUE.equals(row.get("complete", Boolean.class)),
                            row.get("rule_count", Integer.class), row.get("collected", String.class)));
            // UNION: a row found by its UID, its name and its number is one row.
            var rules = db.fetch("with wanted as (select distinct unnest({0}::text[]) as k) "
                    + "select " + RULE_COLUMNS + " from policy_rule_index i join wanted w on i.uid = w.k "
                    + "union select " + RULE_COLUMNS + " from policy_rule_index i "
                    + "join wanted w on btrim(i.name, E' \\t\\r\\n') = w.k where i.name <> '' "
                    + "union select " + RULE_COLUMNS + " from policy_rule_index i "
                    + "where i.policy_id = {1} and i.number = any({2}::int[]) "
                    + "order by 1, 2", wanted, numberPolicy, wantedNumbers).map(row -> new Rule(
                            row.get("policy_id", String.class), row.get("ordinal", Integer.class),
                            row.get("uid", String.class), row.get("name", String.class), row.get("number", Integer.class),
                            row.get("enabled", Boolean.class), row.get("action", String.class),
                            row.get("section_name", String.class), row.get("section_source", String.class)));
            return new Found(policies, rules);
        });
    }
}

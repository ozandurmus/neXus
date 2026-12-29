package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Where a job's configuration lock may still stand, from its ledger alone ({@code RULE_CHANGE_JOBS_CONTRACT} 6.1): a
 * device group whose last accepted lock request of this job is an add. The service offers the release by it and the change
 * program sends it for exactly these batches.
 */
public final class RuleChangeLeftLock {

    /** One ledger row, in ledger order; {@code outcome} is null while the request has no answer. */
    public record Entry(int batch, String step, String outcome) {
    }

    private RuleChangeLeftLock() {
    }

    /**
     * @param groupOfBatch the device group of every batch of the job
     * @return for each such group the batch of the accepted add, in ascending order; empty when no lock is left on record
     */
    public static List<Integer> batches(Map<Integer, String> groupOfBatch, List<Entry> ledger) {
        Map<String, Integer> standing = new LinkedHashMap<>();
        for (Entry entry : ledger) {
            String group = groupOfBatch.get(entry.batch());
            if (group == null || !"ACCEPTED".equals(entry.outcome())) {
                continue;
            }
            if ("LOCK_ADD".equals(entry.step())) {
                standing.put(group, entry.batch());
            } else if ("LOCK_REMOVE".equals(entry.step())) {
                standing.remove(group);
            }
        }
        return standing.values().stream().sorted().toList();
    }
}

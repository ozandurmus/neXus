package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.HashSet;
import java.util.List;

/**
 * What a merge preview is asked for: the finding of the merge analysis and the request number. It is planned only; writing a
 * merge has no approved request list.
 *
 * @param ruleIds       the stored ids of the rules to merge, at least two
 * @param differingCell the one cell the merge analysis says the rules differ in: source, destination or service
 */
public record MergeOrder(List<String> ruleIds, String differingCell, String requestNumber) {

    public MergeOrder {
        ruleIds = List.copyOf(Checks.present(ruleIds, "ruleIds"));
        if (ruleIds.size() < 2 || new HashSet<>(ruleIds).size() != ruleIds.size()) {
            throw new IllegalArgumentException("a merge has at least two different rules");
        }
        Checks.present(differingCell, "differingCell");
        Checks.matching(requestNumber, Checks.REQUEST_NUMBER, EditRefusal.BAD_REQUEST_NUMBER, "requestNumber");
    }
}

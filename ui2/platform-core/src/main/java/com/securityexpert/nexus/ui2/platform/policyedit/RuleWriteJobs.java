package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Makes a rule change job from an edit order (RULE_CHANGE_JOBS_CONTRACT_V2 sections 4 and 5). The Policy screens ask
 * through this; the change module implements it, so that the two service modules do not depend on each other. Nothing is
 * read from or sent to a manager.
 */
public interface RuleWriteJobs {

    /**
     * @param name      the job's name; blank takes one from the request number
     * @param level     the narrowing level the rules were chosen from
     * @param rehearsal the run discards before publish
     */
    record Settings(String name, String level, boolean rehearsal, String actor) {
    }

    /** @param status 201 and the job, or a refusal status with {@code error} and {@code message} */
    record Answer(int status, Map<String, Object> body) {
    }

    Answer create(EditOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories, NameFormats formats,
            Map<String, String> labels, Settings settings);
}

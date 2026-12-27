package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/**
 * Plans an edit order on a stored policy, without writing or storing anything. The Policy screens ask through this; the
 * editing engine implements it, so that the two service modules do not depend on each other.
 */
public interface EditPlanner {

    /**
     * @param labels the label texts by their key
     * @return the plan as plain values: {@code policyCollectedAt}, {@code objectsCollectedAt}, {@code rules},
     *         {@code labels}, {@code newObjects}, {@code warnings}, {@code refusals}
     */
    Map<String, Object> plan(EditOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, Map<String, String> labels);
}

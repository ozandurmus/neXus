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

    /**
     * The same plan for a rule of a Panorama device group, in the same shape. It only plans: writing to Palo Alto is not
     * switched on.
     */
    Map<String, Object> planPanorama(EditOrder order, PolicySnapshot snapshot, PanoramaObjects objects,
            NameFormats formats, Map<String, String> labels);

    /**
     * The merged rule of one finding of the merge analysis, the old rules it would replace, its place and both proofs. It only
     * plans; {@link RuleWriteJobs#createMerge} makes a job from the same plan.
     *
     * @return the plan as plain values: {@code state}, {@code rule}, {@code oldRules}, {@code place}, {@code notWider},
     *         {@code nothingLost}, {@code warnings}, {@code refusals} and the two ages
     */
    Map<String, Object> planMerge(MergeOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats);
}

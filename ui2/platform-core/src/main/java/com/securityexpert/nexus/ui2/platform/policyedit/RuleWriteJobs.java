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

    /**
     * A job that writes the merge of one finding: the merged rule is created, then the old rules are disabled
     * (docs/design/RULE_MERGE_WRITE_CONTRACT_2026_12_30.md). Only a proven plan becomes a job. {@code Settings.level} is not
     * used: a merge has none. An implementation that writes no merge refuses it.
     */
    default Answer createMerge(MergeOrder order, PolicySnapshot snapshot, List<CpObjectInventory> inventories,
            NameFormats formats, Settings settings) {
        return new Answer(409, Map.of("code", "MERGE_WRITING_OFF", "error", "MERGE_WRITING_OFF",
                "message", "Writing a merge is not available here."));
    }

    /**
     * Why no job for a merge of this domain can be made and approved as things stand, as a code word for the screen; null
     * when nothing is in the way. It only tells the preview what to offer: every check of the job and of its approval
     * stays where it is.
     */
    default String whyNoMerge(String managerId, String domain) {
        return "MERGE_WRITING_OFF";
    }

    /**
     * The same for a policy of a Panorama device group (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md): only
     * its rehearsal can be made while the real run is switched off. An implementation that writes no Panorama policy
     * refuses it.
     */
    default Answer createPanorama(EditOrder order, PolicySnapshot snapshot, PanoramaObjects objects, NameFormats formats,
            Map<String, String> labels, Settings settings) {
        return new Answer(409, Map.of("error", "PAN_WRITING_OFF",
                "message", "Writing to Palo Alto policies is not available here."));
    }
}

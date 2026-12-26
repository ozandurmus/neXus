package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.List;

/** Names shared by the rule change module, the service and the job records ({@code RULE_CHANGE_JOBS_CONTRACT} 2). */
public final class RuleChangeJob {

    /** Module name in {@code module_runtime_control}, process role and worker ID prefix. */
    public static final String MODULE = "change";

    public static final String PAN = "rule_change_pan";
    public static final String CP = "rule_change_cp";

    /** The only job types the module claims; no other module claims them. */
    public static final List<String> CAPABILITIES = List.of(PAN, CP);

    /** {@code jobs.target_kind}; {@code jobs.target_ref} names the rule change job. */
    public static final String TARGET_KIND = "rule_change";

    private RuleChangeJob() {
    }
}

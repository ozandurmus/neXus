package com.securityexpert.nexus.ui2.platform.rulechange;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

/**
 * Switch 1 of {@code RULE_CHANGE_JOBS_CONTRACT} 3: the process lock of the change module and the service. Off unless the
 * variable says {@code true}; a change needs a restart.
 */
public record RuleChangeLock(boolean enabled) {

    public static final String ENVIRONMENT_VARIABLE = "NEXUS_RULE_CHANGE_ENABLED";

    public static RuleChangeLock fromEnvironment() {
        return fromValue(OverwatchEnv.get(ENVIRONMENT_VARIABLE));
    }

    public static RuleChangeLock fromValue(String value) {
        return new RuleChangeLock("true".equalsIgnoreCase(value));
    }
}

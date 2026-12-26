package com.securityexpert.nexus.ui2.platform.rulechange;

/** Why a rule change request or run was refused; the name is the word shown to the person. */
public enum RuleChangeRefusal {
    RULE_CHANGE_LOCKED,
    VENDOR_SWITCH_OFF,
    MANAGER_READS_PAUSED,
    TARGET_NOT_PERMITTED,
    CREDENTIAL_NOT_PERMITTED,
    COMMAND_GATE_UNAVAILABLE,
    MANAGER_CERTIFICATE_NOT_ACCEPTED,
    MANAGER_CERTIFICATE_CHANGED,
    RULE_CHANGE_RUN_NOT_BUILT
}

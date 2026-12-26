package com.securityexpert.nexus.ui2.worker.rulechange.cp;

/** The lock of a rule as {@code meta-info.lock} says it; anything not understood is {@code UNKNOWN}, never unlocked. */
public enum CpLockState {
    UNLOCKED,
    LOCKED_BY_CURRENT_SESSION,
    LOCKED_BY_OTHER_SESSION,
    UNKNOWN;

    static CpLockState of(String value) {
        if (value == null) {
            return UNKNOWN;
        }
        return switch (value) {
            case "unlocked" -> UNLOCKED;
            case "locked by current session" -> LOCKED_BY_CURRENT_SESSION;
            case "locked by other session" -> LOCKED_BY_OTHER_SESSION;
            default -> UNKNOWN;
        };
    }
}

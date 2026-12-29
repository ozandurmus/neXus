package com.securityexpert.nexus.ui2.testsupport.rulechange;

/**
 * The requests of section 7 of {@code docs/design/RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md}, of section 3 of
 * {@code RULE_CHANGE_JOBS_CONTRACT_V2} and of {@code docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md}; the
 * simulators answer these and nothing else. A new rule (A4) and its move (A5) are the requests of {@code PAN_CREATE} and
 * {@code PAN_MOVE}. {@link #line()} is the contract's line. {@link #changes()} is true for the lines the contract puts in
 * {@code CLASS_3_CONFIGURATION_WRITE} apart from sign-in and sign-out: locks, rule writes, commit, publish and discard.
 */
public enum RuleChangeRequestKind {
    PAN_KEYGEN("P1", false),
    PAN_SYSTEM_INFO("P2", false),
    PAN_PENDING_CHANGES("P2", false),
    PAN_CHANGE_SUMMARY("P2", false),
    PAN_CONFIG_LOCKS("P2", false),
    PAN_COMMIT_LOCKS("P2", false),
    PAN_JOB("P2", false),
    PAN_RULES_CANDIDATE("P3", false),
    PAN_RULES_RUNNING("P3", false),
    PAN_LOCK_ADD("P4", true),
    PAN_LOCK_REMOVE("P4", true),
    PAN_DISABLE("P5", true),
    PAN_ENABLE("P6", true),
    PAN_REMOVE_DESCRIPTION("P6", true),
    PAN_DELETE("P7", true),
    PAN_CREATE("P8", true),
    PAN_MOVE("P8", true),
    PAN_COMMIT("P9", true),
    PAN_COMMIT_ALL("P10", true),
    PAN_HIERARCHY("Q1", false),
    PAN_ADDRESSES("Q2", false),
    PAN_ADDRESS_GROUPS("Q3", false),
    PAN_SERVICES("Q4", false),
    PAN_SERVICE_GROUPS("Q5", false),
    PAN_ADD_ADDRESS("A1", true),
    PAN_ADD_RANGE("A2", true),
    PAN_ADD_SERVICE("A3", true),
    /** A6 and the take back of it (P6) are one request: a set of the description alone. */
    PAN_SET_DESCRIPTION("A6", true),
    PAN_DELETE_OBJECT("A7", true),
    PAN_REVERT("V1", true),
    PAN_VALIDATE("V2", false),
    CP_LOGIN("C1", false),
    CP_LOGOUT("C1", false),
    CP_SHOW_RULE("C2", false),
    CP_SHOW_RULEBASE("C2", false),
    CP_SHOW_PACKAGE("C2", false),
    CP_SHOW_TASK("C2", false),
    CP_DISABLE("C3", true),
    CP_ENABLE("C4", true),
    CP_DELETE("C5", true),
    CP_ADD("C6", true),
    CP_PUBLISH("C7", true),
    CP_DISCARD("C7", true),
    CP_SHOW_OBJECTS("W1", false),
    CP_SHOW_OBJECT("W2", false),
    CP_ADD_HOST("W3", true),
    CP_ADD_NETWORK("W4", true),
    CP_ADD_RANGE("W5", true),
    CP_ADD_TCP("W6", true),
    CP_ADD_UDP("W7", true),
    CP_SET_COMMENT("W9", true),
    CP_SHOW_SESSIONS("W10", false);

    private final String line;
    private final boolean changes;

    RuleChangeRequestKind(String line, boolean changes) {
        this.line = line;
        this.changes = changes;
    }

    public String line() {
        return line;
    }

    public boolean changes() {
        return changes;
    }
}

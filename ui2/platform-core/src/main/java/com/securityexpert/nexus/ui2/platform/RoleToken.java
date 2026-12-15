package com.securityexpert.nexus.ui2.platform;

public final class RoleToken {
    public static final String VIEWER = "role:viewer";
    public static final String OPERATOR = "role:operator";
    public static final String ONBOARDING_ADMIN = "role:onboarding_admin";
    public static final String BACKUP_ADMIN = "role:backup_admin";
    public static final String COMPLIANCE_ADMIN = "role:compliance_admin";
    public static final String SECURITY_ADMIN = "role:security_admin";
    public static final String OPERATION_ADMIN = "role:operation_admin";
    public static final String REPLAY_VIEWER = "role:replay_viewer";
    /**
     * Policy Engineer (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4, Option P1, PO 2026-12-07): owns the policy reads,
     * policy collection, offline rule-usage uploads, cutover writes and zone-matrix edits that role:onboarding_admin held.
     */
    public static final String POLICY_ENGINEER = "role:policy_engineer";
    /**
     * Script Executor (PO 2026-12-15, Mythos M-01): the selectively granted permission to run a script, now or on a schedule.
     * It is bound to one user or one directory group like any role, and only {@code role:security_admin} runs a script
     * without it ({@code role:operator} alone no longer does). It is deliberately <b>not</b> one of the nine roles of
     * {@link #values()} (the ratified module matrix of OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4): it adds a
     * grant on top of an Operations role and holds no module of its own; see {@link #bindable()}.
     */
    public static final String SCRIPT_EXECUTOR = "role:script_executor";

    private RoleToken() {}

    /** The nine roles of the ratified module matrix (the closed set the module-structure contract and its tests pin). */
    public static String[] values() {
        return new String[] {
            VIEWER, OPERATOR, ONBOARDING_ADMIN, BACKUP_ADMIN, COMPLIANCE_ADMIN, SECURITY_ADMIN, OPERATION_ADMIN, REPLAY_VIEWER,
            POLICY_ENGINEER
        };
    }

    /** Roles that exist only as an explicit grant on top of a base role; outside the module matrix of {@link #values()}. */
    public static String[] selective() {
        return new String[] { SCRIPT_EXECUTOR };
    }

    /** Every role token a role binding may name: {@link #values()} plus {@link #selective()}. */
    public static String[] bindable() {
        String[] base = values();
        String[] extra = selective();
        String[] all = java.util.Arrays.copyOf(base, base.length + extra.length);
        System.arraycopy(extra, 0, all, base.length, extra.length);
        return all;
    }
}

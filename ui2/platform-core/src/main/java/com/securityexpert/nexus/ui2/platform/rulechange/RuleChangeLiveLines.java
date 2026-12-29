package com.securityexpert.nexus.ui2.platform.rulechange;

/** Words the worker writes into a job's live lines and the service recognises when it reads them. */
public final class RuleChangeLiveLines {

    /**
     * A live note that starts with this carries the manager's own text, which may name rules, objects or accounts in any
     * form: a masked person gets the words only, never what follows them.
     */
    public static final String MANAGER_WARNING = "the manager's warning: ";

    /** The operation of a warning whose target is the account that holds a lock. */
    public static final String LOCK_HOLDER = "lock holder";

    private RuleChangeLiveLines() {
    }
}

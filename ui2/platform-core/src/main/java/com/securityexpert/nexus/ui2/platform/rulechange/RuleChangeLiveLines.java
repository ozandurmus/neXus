package com.securityexpert.nexus.ui2.platform.rulechange;

/** Words the worker writes into a job's live lines and the service recognises when it reads them. */
public final class RuleChangeLiveLines {

    /**
     * A live note that starts with this carries the manager's own text, which may name rules, objects or accounts in any
     * form: a masked person gets the words only, never what follows them.
     */
    public static final String MANAGER_WARNING = "the manager's warning: ";

    /** A live note that starts with this carries one detail line of a validation job: the manager's own text, as above. */
    public static final String VALIDATION_DETAIL = "the manager's validation detail: ";

    /**
     * A live note that starts with this says, in fixed words without a name, what a warning line of a validation job
     * names; the line itself is the {@link #MANAGER_WARNING} note that follows.
     */
    public static final String VALIDATION_WARNING_ABOUT = "validation warning ";

    /** The operation of a warning whose target is the account that holds a lock. */
    public static final String LOCK_HOLDER = "lock holder";

    /** The operation of the line whose target is the person who answered a validation warning. */
    public static final String VALIDATION_ANSWER = "answer to the validation warning";

    /** A live note that starts with this carries a person's free text: a masked person gets the words only. */
    public static final String DECISION_REASON = "the reason given: ";

    private RuleChangeLiveLines() {
    }
}

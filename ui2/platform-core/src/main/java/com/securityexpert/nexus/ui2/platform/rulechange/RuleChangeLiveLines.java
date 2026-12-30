package com.securityexpert.nexus.ui2.platform.rulechange;

import java.util.Optional;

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

    /**
     * A live note that starts with this carries what the manager said when it refused a changing request: its own text, as
     * {@link #MANAGER_WARNING}, after the ledger subject of the request in brackets ({@code item-3}, a rule's UID, or
     * nothing for a publish or a discard).
     */
    public static final String MANAGER_REFUSAL = "the manager's words: ";

    /** The kept text is at most this long. */
    public static final int REFUSAL_TEXT = 500;

    /** What a refused request was about and what the manager said. */
    public record Refusal(String subject, String text) {
    }

    public static String refusal(String subject, String text) {
        return MANAGER_REFUSAL + "[" + subject + "] " + text;
    }

    /** The parts of a note {@link #refusal} wrote; empty for any other note. */
    public static Optional<Refusal> refusalOf(String note) {
        if (note == null || !note.startsWith(MANAGER_REFUSAL + "[")) return Optional.empty();
        int from = MANAGER_REFUSAL.length() + 1, to = note.indexOf("] ", from);
        return to < 0 ? Optional.empty() : Optional.of(new Refusal(note.substring(from, to), note.substring(to + 2)));
    }

    private RuleChangeLiveLines() {
    }
}

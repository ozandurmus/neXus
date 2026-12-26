package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * An F5 SSH login that ended on a question before the password was sent. It is not a refused login: it opens no credential
 * alert and counts for no hold. The transport reports {@code LOGIN_QUESTION_NOT_ANSWERED <word>} (the step ledger keeps
 * that); the job's reason is the same as one closed code, and the screen and the CLI show it in words.
 */
public final class F5LoginQuestion {
    public static final String REASON_PREFIX = "LOGIN_QUESTION_NOT_ANSWERED";
    private static final String SENTENCE = "the unit asked a question that is not answered; no password was sent";
    private static final Pattern TRANSPORT_CLASS = Pattern.compile(
            REASON_PREFIX + " (prompts=[0-9]{1,3}|echo|change_question|change_text|second_question)");
    private static final Pattern JOB_REASON = Pattern.compile(
            REASON_PREFIX + "_(PROMPTS_[0-9]{1,3}|ECHO|CHANGE_QUESTION|CHANGE_TEXT|SECOND_QUESTION)");

    private F5LoginQuestion() {
    }

    /** The job reason of a transport class of this kind; every other class is returned as it is. */
    public static String jobReason(String loginClass) {
        Matcher matched = TRANSPORT_CLASS.matcher(loginClass);
        if (!matched.matches()) return loginClass;
        return REASON_PREFIX + "_" + matched.group(1).replace('=', '_').toUpperCase(Locale.ROOT);
    }

    /** The job reason in words; empty for every other reason. */
    public static Optional<String> words(String jobReason) {
        if (jobReason == null) return Optional.empty();
        Matcher matched = JOB_REASON.matcher(jobReason);
        if (!matched.matches()) return Optional.empty();
        String why = switch (matched.group(1)) {
            case "ECHO" -> "visible answer";
            case "CHANGE_QUESTION", "CHANGE_TEXT" -> "password change";
            default -> "more than one question";
        };
        return Optional.of(SENTENCE + " (" + why + ")");
    }
}

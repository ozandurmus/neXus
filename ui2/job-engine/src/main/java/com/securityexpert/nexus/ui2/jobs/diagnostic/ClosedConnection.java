package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.List;
import java.util.Optional;

/**
 * An SSH connection the device ended and that is not a refused login: before any credential was submitted (the login was
 * never made), or with a DISCONNECT message after it that does not refuse the login. It opens no credential alert, counts
 * for no hold and is not retried by itself. The three codes are the whole set; the screen and the CLI show them in words.
 */
public final class ClosedConnection {
    /** Ended before the host key was accepted. */
    public static final String BEFORE_LOGIN = "CONNECTION_CLOSED_BEFORE_LOGIN";
    /** Ended after the host key was accepted and before a credential was submitted. */
    public static final String BEFORE_PASSWORD = "CONNECTION_CLOSED_BEFORE_PASSWORD";
    /** Ended by a DISCONNECT message after the password was sent, without saying that the login is refused. */
    public static final String AFTER_PASSWORD = "CONNECTION_CLOSED_AFTER_PASSWORD";
    private static final String SENTENCE =
            "The device closed the connection before the login. The password was not sent.";
    private static final String AFTER_PASSWORD_SENTENCE =
            "The device closed the connection after the password was sent. Whether the login was accepted is not known.";
    /** RFC 4253 section 11.1 reason numbers 1 to 15, in order; 4 is reserved there. */
    private static final List<String> DISCONNECT_WORDS = List.of("HOST_NOT_ALLOWED_TO_CONNECT", "PROTOCOL_ERROR",
            "KEY_EXCHANGE_FAILED", "OTHER", "MAC_ERROR", "COMPRESSION_ERROR", "SERVICE_NOT_AVAILABLE",
            "PROTOCOL_VERSION_NOT_SUPPORTED", "HOST_KEY_NOT_VERIFIABLE", "CONNECTION_LOST", "BY_APPLICATION",
            "TOO_MANY_CONNECTIONS", "AUTH_CANCELLED_BY_USER", "NO_MORE_AUTH_METHODS_AVAILABLE", "ILLEGAL_USER_NAME");

    private ClosedConnection() {
    }

    /** The job reason in words; empty for every other reason. */
    public static Optional<String> words(String jobReason) {
        if (AFTER_PASSWORD.equals(jobReason)) return Optional.of(AFTER_PASSWORD_SENTENCE);
        return BEFORE_LOGIN.equals(jobReason) || BEFORE_PASSWORD.equals(jobReason)
                ? Optional.of(SENTENCE) : Optional.empty();
    }

    /**
     * What the step ledger and the log keep of a DISCONNECT message: its reason number as a closed word (else
     * {@code OTHER}) and whether a credential had been sent. The device's text is not part of it.
     */
    public static String disconnectNote(int reason, boolean credentialSent) {
        String word = reason >= 1 && reason <= DISCONNECT_WORDS.size() ? DISCONNECT_WORDS.get(reason - 1) : "OTHER";
        return "disconnect=" + word + " credential_sent=" + (credentialSent ? "yes" : "no");
    }
}

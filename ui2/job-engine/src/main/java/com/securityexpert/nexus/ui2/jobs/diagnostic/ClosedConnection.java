package com.securityexpert.nexus.ui2.jobs.diagnostic;

import java.util.Optional;

/**
 * An SSH connection the device ended before any credential was submitted. The login was never made, so it is not a
 * refused one: it opens no credential alert, counts for no hold and is not retried by itself. The two codes are the whole
 * set; the screen and the CLI show them in words.
 */
public final class ClosedConnection {
    /** Ended before the host key was accepted. */
    public static final String BEFORE_LOGIN = "CONNECTION_CLOSED_BEFORE_LOGIN";
    /** Ended after the host key was accepted and before a credential was submitted. */
    public static final String BEFORE_PASSWORD = "CONNECTION_CLOSED_BEFORE_PASSWORD";
    private static final String SENTENCE =
            "The device closed the connection before the login. The password was not sent.";

    private ClosedConnection() {
    }

    /** The job reason in words; empty for every other reason. */
    public static Optional<String> words(String jobReason) {
        return BEFORE_LOGIN.equals(jobReason) || BEFORE_PASSWORD.equals(jobReason)
                ? Optional.of(SENTENCE) : Optional.empty();
    }
}

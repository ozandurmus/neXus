package com.securityexpert.nexus.ui2.jobs.transport;

/**
 * A {@code connect} outcome. A host-key mismatch is always {@link
 * #hostKeyRejected}, never {@link #timedOut} or a generic failure, and it
 * is always a <b>definite</b> failure (contract §5: "never OUTCOME_UNKNOWN,
 * since no mutation boundary was approached") -- this type has no
 * "ambiguous" variant by construction, matching that rule at the type
 * level rather than only in prose.
 */
public sealed interface ConnectResult {

    record Authenticated(TransportSession session) implements ConnectResult {
    }

    /** {@code ledgerNote} is empty unless a DISCONNECT message ended the login; see {@link #ledgerNote()}. */
    record AuthenticationFailed(String reason, String ledgerNote) implements ConnectResult {
        public AuthenticationFailed(String reason) {
            this(reason, "");
        }
    }

    record HostKeyRejected(String reason) implements ConnectResult {
    }

    record TimedOut(String reason) implements ConnectResult {
        public TimedOut() {
            this("timed_out");
        }
    }

    /**
     * The other side ended the connection and that is not a refused login: before any credential was submitted, or with
     * a DISCONNECT message after it that refuses nothing. Not an {@link AuthenticationFailed} and not a
     * {@link TimedOut}, so nothing counts it against the account or retries it.
     * {@code reason} is one code of {@link com.securityexpert.nexus.ui2.jobs.diagnostic.ClosedConnection}.
     */
    record ConnectionClosed(String reason, String ledgerNote) implements ConnectResult {
        public ConnectionClosed(String reason) {
            this(reason, "");
        }
    }

    /** The closed words a DISCONNECT message left ({@code ClosedConnection.disconnectNote}); empty without one. */
    default String ledgerNote() {
        return "";
    }

    /** A step-ledger detail with the note behind it. */
    default String withLedgerNote(String detail) {
        return ledgerNote().isEmpty() ? detail : detail + " " + ledgerNote();
    }

    default boolean isSuccess() {
        return this instanceof Authenticated;
    }
}

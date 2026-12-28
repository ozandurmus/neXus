package com.securityexpert.nexus.ui2.worker.rulechange.pan;

/**
 * What one Panorama request came to ({@code RULE_CHANGE_JOBS_CONTRACT} sections 6 and 7).
 *
 * <p>Only an explicit error of the manager is {@link Refused}. An answer that is late, lost, cut off or not understood is
 * {@link Unclear}: the request may have changed something and is settled by a read, never by sending it again.
 * {@link NotSent} is this client's own refusal: no byte of the request left.</p>
 */
public sealed interface PanResult<T> {

    record Accepted<T>(T value) implements PanResult<T> {
        @Override
        public String toString() {
            return "Accepted";
        }
    }

    /** {@code code} is Panorama's own error code. */
    record Refused<T>(String code) implements PanResult<T> {
    }

    /** @param shape what an unreadable answer looked like ({@link PanAnswerShape}); empty when there is none */
    record Unclear<T>(UnclearReason reason, String shape) implements PanResult<T> {
        public Unclear(UnclearReason reason) {
            this(reason, "");
        }
    }

    record NotSent<T>(NotSentReason reason) implements PanResult<T> {
    }

    enum UnclearReason {
        TIMEOUT,
        CONNECTION,
        HTTP_STATUS,
        UNREADABLE_ANSWER,
        ANSWER_TOO_LARGE,
        /** The manager answered a commit with success and named no job. */
        NO_JOB_NUMBER,
        INTERRUPTED
    }

    enum NotSentReason {
        SWITCHED_OFF,
        COMMAND_GATE_UNAVAILABLE,
        MANAGER_CERTIFICATE_NOT_ACCEPTED,
        MANAGER_CERTIFICATE_CHANGED,
        MANAGER_CERTIFICATE_UNAVAILABLE,
        /** A name or text that cannot be written into the request without changing it. */
        TEXT_NOT_SENDABLE
    }
}

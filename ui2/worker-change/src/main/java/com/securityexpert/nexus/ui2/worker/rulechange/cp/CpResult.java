package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;
import java.util.Optional;

/**
 * What became of one request. {@code Accepted}: the manager answered and the answer was understood. {@code Refused}: nothing
 * was changed by this request (our own code did not send it, no connection was made, or the manager said no with its error
 * code). {@code Unclear}: the request may have been carried out; only a read can settle it and it is never sent again.
 */
public sealed interface CpResult<T> {

    record Accepted<T>(T value) implements CpResult<T> {
        public Accepted {
            Objects.requireNonNull(value, "value");
        }

        @Override
        public String toString() {
            return "Accepted";
        }
    }

    /**
     * {@code code} is one of our words (a {@code RuleChangeRefusal}, {@code NOT_CONNECTED}, ...) or the manager's code word.
     * {@code sent} is true only when the manager itself refused.
     */
    record Refused<T>(String code, String message, boolean sent) implements CpResult<T> {
        public Refused {
            Objects.requireNonNull(code, "code");
            message = message == null ? "" : message;
        }

        @Override
        public String toString() {
            return "Refused[" + code + ", sent=" + sent + "]";
        }
    }

    /** The request left, or may have left, and no understood answer came back. */
    record Unclear<T>(String reason) implements CpResult<T> {
        public Unclear {
            Objects.requireNonNull(reason, "reason");
        }
    }

    default Optional<T> accepted() {
        return this instanceof Accepted<T> done ? Optional.of(done.value()) : Optional.empty();
    }
}

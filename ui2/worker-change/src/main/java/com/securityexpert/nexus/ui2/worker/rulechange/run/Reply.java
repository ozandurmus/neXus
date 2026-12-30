package com.securityexpert.nexus.ui2.worker.rulechange.run;

/** What one request to a manager came to, the same for both vendors. */
public sealed interface Reply<T> {

    record Accepted<T>(T value) implements Reply<T> {
    }

    /** {@code text}: the manager's own words, bounded and cleaned, or empty; never in a log line. */
    record Refused<T>(String code, String text) implements Reply<T> {
        public Refused(String code) {
            this(code, "");
        }

        @Override
        public String toString() {
            return "Refused[code=" + code + "]";
        }
    }

    /** Lost, late or not understood: a change may have been made. */
    record Unclear<T>(String reason) implements Reply<T> {
    }

    /** No byte of the request left. */
    record NotSent<T>(String reason) implements Reply<T> {
    }
}

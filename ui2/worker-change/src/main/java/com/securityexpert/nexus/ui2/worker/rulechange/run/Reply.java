package com.securityexpert.nexus.ui2.worker.rulechange.run;

/** What one request to a manager came to, the same for both vendors. */
public sealed interface Reply<T> {

    record Accepted<T>(T value) implements Reply<T> {
    }

    record Refused<T>(String code) implements Reply<T> {
    }

    /** Lost, late or not understood: a change may have been made. */
    record Unclear<T>(String reason) implements Reply<T> {
    }

    /** No byte of the request left. */
    record NotSent<T>(String reason) implements Reply<T> {
    }
}

package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

import java.util.Objects;

/** One parsed value: either a value, or UNKNOWN with a closed reason. Never a default and never a guess. */
public record NitroValue<T>(T value, Unknown reason) {

    public enum Unknown {
        /** The key is absent, null or blank. */
        MISSING,
        /** The key is of another JSON type. */
        WRONG_TYPE,
        /** A word outside the listed vocabulary. */
        UNKNOWN_WORD,
        /** The type is right but the shape, length or range is not. */
        BAD_VALUE,
        /** Two values that must agree do not. */
        CONFLICT,
        /** Several objects answer where one is needed. */
        AMBIGUOUS,
        /** No object that would answer is listed; that is not "none". */
        NOT_LISTED,
        /** The class that would answer was not read. */
        NOT_READ,
        /** The server is defined by a domain name, so it has no fixed address. */
        DNS_NAMED
    }

    public NitroValue {
        if ((value == null) == (reason == null)) throw new IllegalArgumentException("exactly one of value and reason");
    }

    public static <T> NitroValue<T> of(T value) {
        return new NitroValue<>(Objects.requireNonNull(value), null);
    }

    public static <T> NitroValue<T> unknown(Unknown reason) {
        return new NitroValue<>(null, Objects.requireNonNull(reason));
    }

    public boolean known() {
        return value != null;
    }
}

package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.util.Objects;

/** One value of an answer: known, or UNKNOWN with a closed reason. Never a default and never a guess. */
public record AciValue<T>(T value, Unknown reason) {

    public enum Unknown {
        /** The property is not in the object, or is empty. */
        MISSING,
        /** The property is not a JSON string. */
        NOT_TEXT,
        /** A word outside the documented vocabulary. */
        UNKNOWN_WORD,
        /** Not the documented shape (address, number, range). */
        MALFORMED,
        /** Longer than the reader accepts. */
        TOO_LONG,
        /** The child class that would answer is not there; "not seen" is not "none". */
        NOT_SEEN,
        /** Several children where the model has one. */
        AMBIGUOUS,
        /** The documented word {@code unspecified}: no value is set. */
        UNSPECIFIED,
        /** The read that holds the join target is not complete. */
        TARGET_NOT_READ,
        /** No object of the complete target read has that {@code dn}. */
        TARGET_NOT_FOUND
    }

    public AciValue {
        if ((value == null) == (reason == null)) throw new IllegalArgumentException("exactly one of value and reason");
    }

    public static <T> AciValue<T> of(T value) { return new AciValue<>(Objects.requireNonNull(value), null); }

    public static <T> AciValue<T> unknown(Unknown reason) { return new AciValue<>(null, Objects.requireNonNull(reason)); }

    public boolean known() { return value != null; }
}

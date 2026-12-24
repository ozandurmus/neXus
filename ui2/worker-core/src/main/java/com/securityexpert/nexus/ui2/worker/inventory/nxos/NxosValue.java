package com.securityexpert.nexus.ui2.worker.inventory.nxos;

/** One parsed value: either a value, or UNKNOWN with a closed reason. Never both, never a guess. */
public record NxosValue<T>(T value, Unknown unknown) {

    public enum Unknown {
        /** The field is absent or blank. */
        MISSING,
        /** The field is of another JSON type. */
        WRONG_TYPE,
        /** A word outside the documented vocabulary. */
        UNKNOWN_WORD,
        /** The type is right but the shape, length or range is not. */
        BAD_VALUE,
        /** Two fields that must agree do not. */
        CONFLICT,
        /** The answer does not list the item; that is not "off" or "none". */
        NOT_LISTED
    }

    public NxosValue {
        if ((value == null) == (unknown == null)) throw new IllegalArgumentException("value or reason, not both");
    }

    static <T> NxosValue<T> of(T value) {
        return new NxosValue<>(value, null);
    }

    static <T> NxosValue<T> unknown(Unknown reason) {
        return new NxosValue<>(null, reason);
    }

    public boolean known() {
        return value != null;
    }
}

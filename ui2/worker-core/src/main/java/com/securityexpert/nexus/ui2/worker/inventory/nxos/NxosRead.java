package com.securityexpert.nexus.ui2.worker.inventory.nxos;

/**
 * The result of reading one answer: the parsed class, or "not read" with a closed reason. A refused answer yields nothing;
 * it is never shown as an empty class.
 */
public record NxosRead<T>(T value, NotRead notRead) {

    public enum NotRead {
        EMPTY,
        COMMAND_REFUSED,
        OVER_LIMIT,
        /** Cut off, several values, trailing text, not one object, too deeply nested or a duplicate key. */
        NOT_ONE_OBJECT,
        SECRET_SHAPED,
        TABLE_SHAPE,
        TABLE_MISSING,
        IDENTITY_MISSING,
        AMBIGUOUS,
        TOO_MANY,
        /** A text header or line that does not match the documented columns. */
        LAYOUT_MISMATCH
    }

    public NxosRead {
        if ((value == null) == (notRead == null)) throw new IllegalArgumentException("value or reason, not both");
    }

    static <T> NxosRead<T> of(T value) {
        return new NxosRead<>(value, null);
    }

    static <T> NxosRead<T> notRead(NotRead reason) {
        return new NxosRead<>(null, reason);
    }

    public boolean read() {
        return value != null;
    }
}

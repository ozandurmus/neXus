package com.securityexpert.nexus.ui2.worker.inventory.netscaler;

/**
 * The result of reading one answer: the parsed class, or why there is none, as a closed state. Only {@link State#READ} carries a
 * value; every other state is "not read" and is never shown as zero, none or OK.
 */
public record NitroRead<T>(State state, T value) {

    public enum State {
        READ,
        /** {@code errorcode} 0 and no object under the resource key: not confirmed empty (contract 3.4). */
        NO_OBJECTS_RETURNED,
        /** A non-zero {@code errorcode}. */
        ERROR_CODE,
        /** Empty, cut off, not one object, trailing text or a duplicate key. */
        NOT_JSON,
        /** Too many bytes, too deep, too long or too many objects. */
        OVER_LIMIT,
        /** A key name shaped like a secret: the whole answer is discarded. */
        SECRET_SHAPED,
        /** No integer {@code errorcode}, another resource shape, or two objects with one name. */
        MALFORMED
    }

    public NitroRead {
        if ((state == State.READ) != (value != null)) throw new IllegalArgumentException("a value exactly when read");
    }

    static <T> NitroRead<T> of(T value) {
        return new NitroRead<>(State.READ, value);
    }

    static <T> NitroRead<T> notRead(State state) {
        return new NitroRead<>(state, null);
    }

    public boolean read() {
        return state == State.READ;
    }
}
